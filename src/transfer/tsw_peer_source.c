/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_peer_source.c
 * @brief Implementation of downloading the piece layer and pieces from one peer.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_peer_source.h"
#include "../wire/tsw_peer_id.h"
#include "../net/tsw_clock.h"
#include "../wire/tsw_pex_message.h"

#include <arpa/inet.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define PEER_CONNECT_TIMEOUT_MS   10000
#define PEER_MESSAGE_TIMEOUT_MS   60000
#define PEER_OPEN_WAIT_MS         5000    /* opening messages; a choked peer is kept after this */
#define PEER_KEEPALIVE_MS         60000
#define PEER_PIECE_LEVEL          8u
#define PEER_DEFAULT_QUEUE        64u

/* Peers a `ut_pex` message adds go to the pool (a malformed one is ignored, as BEP 11 allows). */
static void take_pex(tsw_peer_source *source, const tsw_wire_message *message) {
    tsw_pex_message *pex = malloc(sizeof *pex);
    if (pex && tsw_pex_decode(message->payload, message->payload_length, pex) == 0) {
        for (int i = 0; i < pex->added_count; i++) {
            char host[INET6_ADDRSTRLEN], endpoint[128];
            const tsw_pex_peer *peer = &pex->added[i];
            inet_ntop(peer->is_v6 ? AF_INET6 : AF_INET, peer->is_v6 ? peer->ip : peer->ip + 12, host, sizeof host);
            snprintf(endpoint, sizeof endpoint, peer->is_v6 ? "[%s]:%u" : "%s:%u", host, peer->port);
            if (peer->flags & TSW_PEX_FLAG_HOLEPUNCH) tsw_peer_pool_add_via(source->pex_pool, endpoint, source->endpoint);
            else tsw_peer_pool_add(source->pex_pool, endpoint, 0);
        }
    }
    free(pex);
}

/* Applies have / bitfield / choke / unchoke; returns 0, or -1 on a bad bitfield. */
static int apply_state_message(tsw_peer_source *source, const tsw_wire_message *message) {
    if (message->type == TSW_WIRE_CHOKE) source->unchoked = 0;
    else if (message->type == TSW_WIRE_UNCHOKE) source->unchoked = 1;
    else if (message->type == TSW_WIRE_HAVE && message->piece_index < source->piece_count)
        source->bitfield[message->piece_index / 8] |= (uint8_t)(0x80 >> (message->piece_index % 8));
    else if (message->type == TSW_WIRE_BITFIELD) {
        if (message->payload_length != source->bitfield_bytes) return -1;
        memcpy(source->bitfield, message->payload, source->bitfield_bytes);
    } else if (message->type == TSW_WIRE_EXTENDED && message->extended_id == 0) {
        tsw_extended_handshake_decode(message->payload, message->payload_length, &source->remote);
    } else if (message->type == TSW_WIRE_EXTENDED && message->extended_id == TSW_PEX_LOCAL_EXTENSION_ID && source->pex_pool) {
        take_pex(source, message);
    } else if (message->type == TSW_WIRE_EXTENDED && message->extended_id == TSW_HOLEPUNCH_LOCAL_EXTENSION_ID) {
        source->holepunch_received = tsw_holepunch_parse(message->payload, message->payload_length, &source->holepunch) == 0;
    }
    return 0;
}

/* Reads messages until unchoked or the time is up, sending a keep-alive each minute. @return 0 unchoked, 1 still
 * choked, -1 error. */
static int read_until_unchoked(tsw_peer_source *source, int timeout_ms) {
    int64_t deadline = tsw_clock_ms() + timeout_ms;
    while (!source->unchoked) {
        int64_t now = tsw_clock_ms();
        if (now >= deadline) return 1;
        if (now >= source->next_keepalive_ms) {
            static const uint8_t keepalive[4] = { 0 };
            if (tsw_tcp_send_all(source->fd, keepalive, sizeof keepalive, PEER_MESSAGE_TIMEOUT_MS) != 0) return -1;
            source->next_keepalive_ms = now + PEER_KEEPALIVE_MS;
        }
        int64_t wait = deadline - now < 1000 ? deadline - now : 1000;
        int ready = tsw_peer_stream_wait(&source->stream, (int)wait);
        tsw_wire_message message;
        if (ready < 0) return -1;
        if (ready > 0 && (tsw_peer_stream_next(&source->stream, source->bitfield_bytes, PEER_MESSAGE_TIMEOUT_MS, &message) != 0 ||
                          apply_state_message(source, &message) != 0)) return -1;
    }
    return 0;
}

int tsw_peer_source_wait_unchoked(tsw_peer_source *source, int timeout_ms) {
    return read_until_unchoked(source, timeout_ms);
}

int tsw_peer_source_poll(tsw_peer_source *source, int timeout_ms) {
    int64_t now = tsw_clock_ms();
    if (now >= source->next_keepalive_ms) {
        static const uint8_t keepalive[4] = { 0 };
        if (tsw_tcp_send_all(source->fd, keepalive, sizeof keepalive, PEER_MESSAGE_TIMEOUT_MS) != 0) return -1;
        source->next_keepalive_ms = now + PEER_KEEPALIVE_MS;
    }
    for (int ready; (ready = tsw_peer_stream_wait(&source->stream, timeout_ms)) != 0; timeout_ms = 0) {
        tsw_wire_message message;
        if (ready < 0 || tsw_peer_stream_next(&source->stream, source->bitfield_bytes, PEER_MESSAGE_TIMEOUT_MS, &message) != 0 ||
            apply_state_message(source, &message) != 0) return -1;
    }
    return 0;
}

static int exchange_handshakes(tsw_peer_source *source, const uint8_t key[20], uint16_t listen_port) {
    uint8_t peer_id[20], ours[TSW_WIRE_HANDSHAKE_SIZE], theirs[TSW_WIRE_HANDSHAKE_SIZE];
    tsw_wire_handshake handshake;
    if (tsw_peer_id_generate(peer_id) != 0) return -1;
    tsw_wire_handshake_encode(key, peer_id, ours);
    if (tsw_tcp_send_all(source->fd, ours, sizeof ours, PEER_CONNECT_TIMEOUT_MS) != 0) return -1;
    if (tsw_tcp_receive_exact(source->fd, theirs, sizeof theirs, PEER_CONNECT_TIMEOUT_MS) != 0) return -1;
    if (tsw_wire_handshake_decode(theirs, &handshake) != 0 || memcmp(handshake.infohash, key, 20) != 0) return -1;
    if (!tsw_wire_handshake_supports_extensions(&handshake)) return 0;
    tsw_byte_buffer body, out;   /* our BEP 10 handshake: `p` and m.ut_pex let the peer tell others about us */
    tsw_byte_buffer_init(&body);
    tsw_byte_buffer_init(&out);
    int result = tsw_extended_handshake_encode(NULL, 0, NULL, 0, listen_port, &body);
    if (result == 0) tsw_wire_append_extended(&out, 0, body.bytes, body.length);
    if (result == 0) result = out.out_of_memory ? -1 : tsw_tcp_send_all(source->fd, out.bytes, out.length, PEER_CONNECT_TIMEOUT_MS);
    tsw_byte_buffer_free(&body);
    tsw_byte_buffer_free(&out);
    return result;
}

/* The rendezvous for host:port, sent to the introducer; waits for its connect or error. @return 0 on connect, with
 * the endpoint to connect to (the target's address as the relay sees it: a NAT may have changed the port). */
static int ask_introduction(tsw_peer_source *introducer, const char *host, uint16_t port, char *connect_host, size_t capacity,
                            uint16_t *connect_port) {
    tsw_holepunch_message rendezvous = { .type = TSW_HOLEPUNCH_RENDEZVOUS, .port = port };
    if (inet_pton(AF_INET, host, rendezvous.ip) != 1) {
        if (inet_pton(AF_INET6, host, rendezvous.ip) != 1) return -1;
        rendezvous.is_v6 = 1;
    }
    uint8_t body[TSW_HOLEPUNCH_MAX_SIZE];
    int length = tsw_holepunch_encode(&rendezvous, body, sizeof body);
    tsw_byte_buffer out;
    tsw_byte_buffer_init(&out);
    tsw_wire_append_extended(&out, introducer->remote.holepunch_id, body, (size_t)length);
    int sent = out.out_of_memory ? -1 : tsw_tcp_send_all(introducer->fd, out.bytes, out.length, PEER_CONNECT_TIMEOUT_MS);
    tsw_byte_buffer_free(&out);
    for (int64_t deadline = tsw_clock_ms() + PEER_OPEN_WAIT_MS; sent == 0 && !introducer->holepunch_received; ) {
        int64_t left = deadline - tsw_clock_ms();
        tsw_wire_message message;
        if (left <= 0 || tsw_peer_stream_wait(&introducer->stream, (int)left) <= 0 ||
            tsw_peer_stream_next(&introducer->stream, introducer->bitfield_bytes, PEER_MESSAGE_TIMEOUT_MS, &message) != 0 ||
            apply_state_message(introducer, &message) != 0) return -1;
    }
    const tsw_holepunch_message *answer = &introducer->holepunch;
    if (sent != 0 || !introducer->holepunch_received) return -1;
    if (answer->type == TSW_HOLEPUNCH_ERROR) {
        fprintf(stderr, "tswarm: relay %s cannot introduce us to %s:%u (error %u)\n", introducer->endpoint, host, port, answer->error_code);
        return -1;
    }
    if (answer->type != TSW_HOLEPUNCH_CONNECT || answer->is_v6 != rendezvous.is_v6 ||
        memcmp(answer->ip, rendezvous.ip, rendezvous.is_v6 ? 16 : 4) != 0) return -1;   /* only ever the address we named */
    *connect_port = answer->port;
    return inet_ntop(answer->is_v6 ? AF_INET6 : AF_INET, answer->ip, connect_host, (socklen_t)capacity) ? 0 : -1;
}

/* BEP 55: the relay introduces us (both sides then send uTP SYNs: the target's opens its NAT to us). @return fd, -1. */
static int connect_through_relay(const char *relay, const char *host, uint16_t port, const uint8_t key[20], uint64_t piece_count,
                                 tsw_utp *utp) {
    tsw_peer_source introducer;
    tsw_peer_source_options over_utp = { .utp = utp, .utp_only = 1 };   /* so the relay sees our UDP endpoint */
    char connect_host[INET6_ADDRSTRLEN];
    uint16_t connect_port = 0;
    int introduced = tsw_peer_source_open(&introducer, relay, key, piece_count, &over_utp) == 0 && introducer.remote.holepunch_id &&
                     ask_introduction(&introducer, host, port, connect_host, sizeof connect_host, &connect_port) == 0;
    tsw_peer_source_close(&introducer);
    return introduced ? tsw_utp_connect(utp, connect_host, connect_port, PEER_CONNECT_TIMEOUT_MS) : -1;
}

int tsw_peer_source_open(tsw_peer_source *source, const char *endpoint, const uint8_t key[20], uint64_t piece_count,
                         const tsw_peer_source_options *options) {
    return tsw_peer_source_open_via(source, endpoint, NULL, key, piece_count, options);
}

int tsw_peer_source_open_via(tsw_peer_source *source, const char *endpoint, const char *relay, const uint8_t key[20],
                             uint64_t piece_count, const tsw_peer_source_options *options) {
    memset(source, 0, sizeof *source);
    source->pex_pool = options ? options->pex_pool : NULL;
    snprintf(source->endpoint, sizeof source->endpoint, "%s", endpoint);
    source->piece_count = piece_count;
    source->bitfield_bytes = (size_t)((piece_count + 7) / 8);
    source->bitfield = calloc(source->bitfield_bytes, 1);
    char host[100];
    uint16_t port;
    if (!source->bitfield || tsw_tcp_parse_endpoint(endpoint, host, sizeof host, &port) != 0) {
        fprintf(stderr, "tswarm: bad peer address %s\n", endpoint);
        return -1;
    }
    int utp_only = options && options->utp && options->utp_only;
    source->fd = utp_only ? -1 : tsw_tcp_connect(host, port, PEER_CONNECT_TIMEOUT_MS);
    if (source->fd < 0 && options && options->utp) source->fd = tsw_utp_connect(options->utp, host, port, PEER_CONNECT_TIMEOUT_MS);
    if (source->fd < 0 && relay && options && options->utp) {
        source->fd = connect_through_relay(relay, host, port, key, piece_count, options->utp);
        source->through_relay = source->fd >= 0;
    }
    if (source->fd < 0 || exchange_handshakes(source, key, options ? options->listen_port : 0) != 0) {
        fprintf(stderr, "tswarm: peer %s: no connection or handshake refused\n", endpoint);
        return -1;
    }
    tsw_peer_stream_init(&source->stream, source->fd);
    tsw_byte_buffer out;
    tsw_byte_buffer_init(&out);
    tsw_wire_append_simple(&out, TSW_WIRE_INTERESTED);
    int sent = tsw_tcp_send_all(source->fd, out.bytes, out.length, PEER_CONNECT_TIMEOUT_MS);
    tsw_byte_buffer_free(&out);
    source->next_keepalive_ms = tsw_clock_ms() + PEER_KEEPALIVE_MS;
    if (sent != 0 || (read_until_unchoked(source, PEER_OPEN_WAIT_MS) != 0 && !source->remote.has_record &&
                      !source->remote.manifest_count)) {
        fprintf(stderr, "tswarm: peer %s: no opening messages\n", endpoint);
        return -1;
    }
    source->queue_depth = source->remote.request_queue_depth ? source->remote.request_queue_depth : PEER_DEFAULT_QUEUE;
    if (source->queue_depth > 256) source->queue_depth = 256;
    return 0;
}

void tsw_peer_source_close(tsw_peer_source *source) {
    if (source->fd > 0) close(source->fd);
    tsw_peer_stream_free(&source->stream);
    free(source->bitfield);
    source->bitfield = NULL;
    source->fd = -1;
}

static uint32_t hash_request_length(uint64_t remaining) {
    uint32_t length = 2;
    while (length < remaining && length < TSW_WIRE_MAX_HASHES) length *= 2;
    return length;
}

static int fetch_one_hash_range(tsw_peer_source *source, const tsw_wire_hash_request *request, uint64_t take, uint8_t *out) {
    tsw_byte_buffer outgoing;
    tsw_byte_buffer_init(&outgoing);
    tsw_wire_append_hash_message(&outgoing, TSW_WIRE_HASH_REQUEST, request, NULL, 0);
    int sent = tsw_tcp_send_all(source->fd, outgoing.bytes, outgoing.length, PEER_MESSAGE_TIMEOUT_MS);
    tsw_byte_buffer_free(&outgoing);
    if (sent != 0) return -1;
    tsw_wire_message message;
    while (tsw_peer_stream_next(&source->stream, source->bitfield_bytes, PEER_MESSAGE_TIMEOUT_MS, &message) == 0) {
        if (apply_state_message(source, &message) != 0) return -1;
        if (message.type == TSW_WIRE_HASH_REJECT && message.hash_request.index == request->index) return -1;
        if (message.type != TSW_WIRE_HASHES || message.hash_request.index != request->index) continue;
        if (memcmp(message.hash_request.pieces_root, request->pieces_root, 32) != 0 ||
            message.payload_length < (size_t)take * 32) return -1;
        memcpy(out, message.payload, (size_t)take * 32);
        return 0;
    }
    return -1;
}

int tsw_peer_source_fetch_piece_layer(tsw_peer_source *source, const uint8_t root[32], uint64_t count, uint8_t *layer) {
    for (uint64_t index = 0; index < count; index += TSW_WIRE_MAX_HASHES) {
        tsw_wire_hash_request request = { { 0 }, PEER_PIECE_LEVEL, (uint32_t)index, hash_request_length(count - index), 0 };
        memcpy(request.pieces_root, root, 32);
        uint64_t take = count - index < TSW_WIRE_MAX_HASHES ? count - index : TSW_WIRE_MAX_HASHES;
        if (fetch_one_hash_range(source, &request, take, layer + index * 32) != 0) return -1;
    }
    return 0;
}

static int send_block_requests(tsw_peer_source *source, uint32_t piece_index, size_t first, size_t last, size_t piece_bytes) {
    tsw_byte_buffer out;
    tsw_byte_buffer_init(&out);
    for (size_t block = first; block < last; block++) {
        size_t begin = block * TSW_WIRE_BLOCK_SIZE;
        size_t length = piece_bytes - begin < TSW_WIRE_BLOCK_SIZE ? piece_bytes - begin : TSW_WIRE_BLOCK_SIZE;
        tsw_wire_append_request(&out, TSW_WIRE_REQUEST, piece_index, (uint32_t)begin, (uint32_t)length);
    }
    int result = out.out_of_memory ? -1 : tsw_tcp_send_all(source->fd, out.bytes, out.length, PEER_MESSAGE_TIMEOUT_MS);
    tsw_byte_buffer_free(&out);
    return result;
}

int tsw_peer_source_fetch_piece(tsw_peer_source *source, uint32_t piece_index, uint8_t *buffer, size_t piece_bytes) {
    if (piece_bytes == 0 || piece_bytes > TSW_CANONICAL_PIECE_LENGTH) return -1;
    if (!source->unchoked) return -3;
    if (piece_index >= source->piece_count || !(source->bitfield[piece_index / 8] & (0x80 >> (piece_index % 8)))) return -2;
    size_t block_count = (piece_bytes + TSW_WIRE_BLOCK_SIZE - 1) / TSW_WIRE_BLOCK_SIZE;
    size_t requested = block_count < source->queue_depth ? block_count : source->queue_depth;
    if (send_block_requests(source, piece_index, 0, requested, piece_bytes) != 0) return -1;
    size_t received = 0;
    uint8_t have_block[TSW_CANONICAL_PIECE_LENGTH / TSW_WIRE_BLOCK_SIZE] = { 0 };
    tsw_wire_message message;
    while (received < block_count) {
        if (tsw_peer_stream_next(&source->stream, source->bitfield_bytes, PEER_MESSAGE_TIMEOUT_MS, &message) != 0) return -1;
        if (apply_state_message(source, &message) != 0) return -1;
        if (!source->unchoked) return -3;   /* BEP 3: outstanding requests are dropped; the piece goes back */
        if (message.type != TSW_WIRE_PIECE || message.piece_index != piece_index) continue;
        size_t begin = message.begin;
        if (begin % TSW_WIRE_BLOCK_SIZE || begin + message.payload_length > piece_bytes) return -1;
        if (have_block[begin / TSW_WIRE_BLOCK_SIZE]) continue;   /* a late duplicate from before a choke */
        have_block[begin / TSW_WIRE_BLOCK_SIZE] = 1;
        memcpy(buffer + begin, message.payload, message.payload_length);
        tsw_rate_limiter_take(source->download_limiter, message.payload_length);
        received++;
        if (requested < block_count) {
            if (send_block_requests(source, piece_index, requested, requested + 1, piece_bytes) != 0) return -1;
            requested++;
        }
    }
    return 0;
}
