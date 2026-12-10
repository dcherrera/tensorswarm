/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_manifest_fetch.c
 * @brief Implementation of the `tsw_get` client session and the manifest fetch.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_manifest_fetch.h"
#include "../hash/tsw_sha256.h"
#include "../manifest/tsw_manifest.h"
#include "../net/tsw_tcp_socket.h"
#include "../wire/tsw_extended_handshake.h"
#include "../wire/tsw_get_message.h"
#include "../wire/tsw_peer_id.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define FETCH_CONNECT_TIMEOUT_MS 10000
#define FETCH_MESSAGE_TIMEOUT_MS 30000
#define FETCH_MAX_MESSAGES       256     /* messages read while waiting for one reply */

static int send_handshakes(int fd, const uint8_t key[20]) {
    uint8_t peer_id[20], ours[TSW_WIRE_HANDSHAKE_SIZE], theirs[TSW_WIRE_HANDSHAKE_SIZE];
    tsw_wire_handshake handshake;
    if (tsw_peer_id_generate(peer_id) != 0) return -1;
    tsw_wire_handshake_encode(key, peer_id, ours);
    if (tsw_tcp_send_all(fd, ours, sizeof ours, FETCH_CONNECT_TIMEOUT_MS) != 0) return -1;
    if (tsw_tcp_receive_exact(fd, theirs, sizeof theirs, FETCH_CONNECT_TIMEOUT_MS) != 0) return -1;
    if (tsw_wire_handshake_decode(theirs, &handshake) != 0 || memcmp(handshake.infohash, key, 20) != 0 ||
        !tsw_wire_handshake_supports_extensions(&handshake))
        return -1;
    tsw_byte_buffer body, out;
    tsw_byte_buffer_init(&body);
    tsw_byte_buffer_init(&out);
    int result = tsw_extended_handshake_encode(NULL, 0, NULL, 0, 0, &body);
    if (result == 0) tsw_wire_append_extended(&out, 0, body.bytes, body.length);
    if (result == 0) result = out.out_of_memory ? -1 : tsw_tcp_send_all(fd, out.bytes, out.length, FETCH_CONNECT_TIMEOUT_MS);
    tsw_byte_buffer_free(&body);
    tsw_byte_buffer_free(&out);
    return result;
}

static int request_piece(int fd, uint8_t remote_id, const uint8_t id[32], uint32_t piece) {
    tsw_get_message request = { .type = TSW_GET_REQUEST, .piece = piece };
    memcpy(request.id, id, 32);
    tsw_byte_buffer body, out;
    tsw_byte_buffer_init(&body);
    tsw_byte_buffer_init(&out);
    int result = tsw_get_encode(&request, &body);
    if (result == 0) tsw_wire_append_extended(&out, remote_id, body.bytes, body.length);
    if (result == 0) result = out.out_of_memory ? -1 : tsw_tcp_send_all(fd, out.bytes, out.length, FETCH_MESSAGE_TIMEOUT_MS);
    tsw_byte_buffer_free(&body);
    tsw_byte_buffer_free(&out);
    return result;
}

/* Waits for the peer's extended handshake. @return its tsw_get id, or 0. */
static uint8_t wait_remote_get_id(tsw_peer_stream *stream) {
    tsw_wire_message message;
    for (int i = 0; i < FETCH_MAX_MESSAGES; i++) {
        if (tsw_peer_stream_next(stream, 0, FETCH_MESSAGE_TIMEOUT_MS, &message) != 0) return 0;
        if (message.type != TSW_WIRE_EXTENDED || message.extended_id != 0) continue;
        tsw_extended_handshake remote;
        if (tsw_extended_handshake_decode(message.payload, message.payload_length, &remote) != 0) return 0;
        return remote.tsw_get_id;
    }
    return 0;
}

/* Waits for the reply to piece. @return 0 data, -1 reject / timeout / bad message. */
static int wait_piece(tsw_peer_stream *stream, const uint8_t id[32], uint32_t piece, tsw_get_message *reply) {
    tsw_wire_message message;
    for (int i = 0; i < FETCH_MAX_MESSAGES; i++) {
        if (tsw_peer_stream_next(stream, 0, FETCH_MESSAGE_TIMEOUT_MS, &message) != 0) return -1;
        if (message.type != TSW_WIRE_EXTENDED || message.extended_id != TSW_GET_LOCAL_EXTENSION_ID) continue;
        if (tsw_get_decode(message.payload, message.payload_length, reply) != 0) return -1;
        if (memcmp(reply->id, id, 32) != 0 || reply->piece != piece) return -1;
        return reply->type == TSW_GET_DATA ? 0 : -1;
    }
    return -1;
}

static int fetch_pieces(int fd, tsw_peer_stream *stream, uint8_t remote_id, const uint8_t id[32], uint32_t max_total,
                        tsw_byte_buffer *out) {
    uint32_t total = 0, pieces = 1;
    for (uint32_t piece = 0; piece < pieces; piece++) {
        tsw_get_message reply;
        if (request_piece(fd, remote_id, id, piece) != 0 || wait_piece(stream, id, piece, &reply) != 0) return -1;
        if (piece == 0) {
            total = reply.total_size;
            if (total > max_total) return -2;
            pieces = tsw_get_piece_count(total);
        } else if (reply.total_size != total) {
            return -2;   /* the size changed between pieces */
        }
        tsw_byte_buffer_append(out, reply.data, reply.data_length);
        if (out->out_of_memory) return -1;
    }
    return 0;
}

int tsw_get_session_open(tsw_get_session *session, const char *endpoint, const uint8_t key[20], tsw_utp *utp, int utp_only) {
    char host[100];
    uint16_t port;
    memset(session, 0, sizeof *session);
    session->fd = -1;
    if (tsw_tcp_parse_endpoint(endpoint, host, sizeof host, &port) != 0) return -1;
    int fd = utp && utp_only ? -1 : tsw_tcp_connect(host, port, FETCH_CONNECT_TIMEOUT_MS);
    if (fd < 0 && utp) fd = tsw_utp_connect(utp, host, port, FETCH_CONNECT_TIMEOUT_MS);
    if (fd < 0) return -1;
    session->fd = fd;
    tsw_peer_stream_init(&session->stream, fd);
    session->remote_get_id = send_handshakes(fd, key) == 0 ? wait_remote_get_id(&session->stream) : 0;
    if (session->remote_get_id != 0) return 0;
    tsw_get_session_close(session);
    return -1;
}

int tsw_get_session_fetch(tsw_get_session *session, const uint8_t id[32], uint32_t max_total, tsw_byte_buffer *out) {
    out->length = 0;
    int result = fetch_pieces(session->fd, &session->stream, session->remote_get_id, id, max_total, out);
    if (result != 0) out->length = 0;
    return result;
}

void tsw_get_session_close(tsw_get_session *session) {
    if (session->fd < 0) return;
    tsw_peer_stream_free(&session->stream);
    close(session->fd);
    session->fd = -1;
}

int tsw_manifest_fetch(const char *endpoint, const uint8_t id[32], tsw_utp *utp, int utp_only, tsw_byte_buffer *out) {
    uint8_t key[20];
    tsw_get_session session;
    out->length = 0;
    tsw_manifest_lookup_key(id, key);
    if (tsw_get_session_open(&session, endpoint, key, utp, utp_only) != 0) return -1;
    int result = tsw_get_session_fetch(&session, id, TSW_GET_MAX_TOTAL, out);
    tsw_get_session_close(&session);
    uint8_t digest[32];
    if (result == 0) {
        tsw_sha256_digest(out->bytes, out->length, digest);
        if (memcmp(digest, id, 32) != 0) result = -2;
    }
    if (result != 0) out->length = 0;
    return result;
}
