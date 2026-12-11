/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_seeder.c
 * @brief Implementation of the seeder: handshake routing (file or manifest), record, bitfield, blocks, piece-layer
 *        hashes with proofs, the info dict over `ut_metadata` and `tsw_get` manifest pieces.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_seeder.h"
#include "../record/tsw_record_cache.h"
#include "../hash/tsw_merkle.h"
#include "../manifest/tsw_manifest.h"
#include "../net/tsw_tcp_socket.h"
#include "../wire/tsw_extended_handshake.h"
#include "../wire/tsw_get_message.h"
#include "../wire/tsw_peer_id.h"
#include "../net/tsw_clock.h"
#include "tsw_choker.h"
#include "../wire/tsw_pex_message.h"
#include "tsw_rate_limiter.h"
#include "tsw_relay.h"
#include "../wire/tsw_holepunch_message.h"
#include "../wire/tsw_metadata_message.h"
#include "../hash/tsw_piece_tree.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define SEEDER_HANDSHAKE_TIMEOUT_MS  10000   /* whole handshake */
#define SEEDER_MESSAGE_TIMEOUT_MS    30000   /* whole message, once its first byte is in */
#define SEEDER_IDLE_TIMEOUT_MS       120000  /* no message at all (BEP 3 keep-alives come every 2 min) */
#define SEEDER_SEND_TIMEOUT_MS       60000
#define SEEDER_POLL_MS               500     /* how often a connection re-reads choke state and caps */
#define SEEDER_PIECE_LEVEL           8u      /* 4 MiB / 16 KiB = 2^8 leaves */
#define SEEDER_REQUEST_QUEUE_DEPTH   250
#define SEEDER_MAX_CONNECTIONS       TSW_CHOKER_MAX_PEERS
#define SEEDER_KNOWN_PEERS           256
#define SEEDER_KNOWN_KEEP_MS         (30 * 60 * 1000)   /* a peer is passed on for 30 min after it was last seen */
#define SEEDER_PEX_INTERVAL_MS       60000              /* BEP 11: at most one PEX message a minute */

/* A peer that told us the port it accepts connections on, for one file: what PEX passes on. */
typedef struct {
    int      used;
    int      connected;
    size_t   file_index;
    uint8_t  ip[16];
    uint16_t port;
    int64_t  last_seen_ms;
    int      holepunch;      /* it takes ut_holepunch (passed on as a PEX flag) */
} seeder_known_peer;

struct tsw_seeder {
    const volatile sig_atomic_t *stop_flag;
    tsw_seed_set       set;
    tsw_seed_caps      caps;
    pthread_mutex_t    lock;
    pthread_cond_t     changed;
    tsw_choker         choker;
    tsw_rate_limiter   upload_limiter;
    tsw_monthly_upload monthly;
    uint64_t          *file_uploaded;   /* per file, this session */
    tsw_piece_tree    *piece_trees;     /* per file: the tree above its piece layer (empty for one piece), for proofs */
    uint8_t            connection_ips[SEEDER_MAX_CONNECTIONS][16];
    int                connection_ip_used[SEEDER_MAX_CONNECTIONS];
    int                connections;
    int                handshaking;
    int                refused;
    uint64_t           uploaded;
    int                stopping;
    seeder_known_peer  known[SEEDER_KNOWN_PEERS];
    tsw_relay         *relay;
};

int tsw_served_file_open(const char *path, tsw_served_file *served) {
    return tsw_served_file_open_cached(path, NULL, served);
}

/* Record and layer of the open file: from the cache when its entry still matches, else by reading the file (and the
 * entry is refreshed when the file did not change meanwhile). @return 0, or -1 with a message. */
static int served_file_record(const char *path, const char *cache_dir, tsw_served_file *served, tsw_byte_buffer *layer) {
    struct stat before, after;
    if (fstat(served->file_descriptor, &before) != 0) return -1;
    if (cache_dir && tsw_record_cache_load(cache_dir, &before, &served->record, layer) == 0) return 0;
    layer->length = 0;
    int result = tsw_file_record_compute(path, &served->record, layer);
    if (result != 0) {
        fprintf(stderr, "tswarm: cannot hash %s (%s)\n", path, result == -2 ? "empty file" : result == -3 ? "out of memory" : "read error");
        return -1;
    }
    if (cache_dir && fstat(served->file_descriptor, &after) == 0 && tsw_record_cache_same_state(&before, &after) &&
        tsw_record_cache_store(cache_dir, &after, &served->record, layer->bytes, layer->length) != 0)
        fprintf(stderr, "tswarm: cannot cache the record of %s in %s (it is hashed again next start)\n", path, cache_dir);
    return 0;
}

int tsw_served_file_open_cached(const char *path, const char *cache_dir, tsw_served_file *served) {
    memset(served, 0, sizeof *served);
    served->file_descriptor = open(path, O_RDONLY);
    if (served->file_descriptor < 0) {
        fprintf(stderr, "tswarm: cannot open %s for serving\n", path);
        return -1;
    }
    tsw_byte_buffer layer;
    tsw_byte_buffer_init(&layer);
    if (served_file_record(path, cache_dir, served, &layer) != 0) {
        tsw_byte_buffer_free(&layer);
        tsw_served_file_close(served);
        return -1;
    }
    served->piece_layer = layer.bytes;
    served->piece_layer_count = layer.length / 32;
    uint8_t infohash[32];
    if (tsw_file_record_infohash_v2(&served->record, infohash) != 0) {
        fprintf(stderr, "tswarm: cannot open %s for serving\n", path);
        tsw_served_file_close(served);
        return -1;
    }
    memcpy(served->truncated_infohash, infohash, 20);
    tsw_file_record_lookup_key(served->record.sha256, served->lookup_key);
    return 0;
}

void tsw_served_file_close(tsw_served_file *served) {
    if (served->file_descriptor > 0) close(served->file_descriptor);
    free(served->piece_layer);
    memset(served, 0, sizeof *served);
}

void tsw_served_manifest_set(tsw_served_manifest *served, uint8_t *bytes, size_t length) {
    served->bytes = bytes;
    served->length = length;
    tsw_manifest_id(bytes, length, served->id);
    tsw_manifest_lookup_key(served->id, served->lookup_key);
    served->listed = 1;
}

void tsw_served_object_set(tsw_served_manifest *served, uint8_t *bytes, size_t length, const uint8_t id[32],
                           const uint8_t lookup_key[20]) {
    served->bytes = bytes;
    served->length = length;
    memcpy(served->id, id, 32);
    memcpy(served->lookup_key, lookup_key, 20);
    served->listed = 0;
}

typedef struct {
    tsw_seeder            *seeder;
    const tsw_seed_set    *set;
    int                    fd;
    int                    ip_slot;       /* index into seeder->connection_ips */
    int                    choker_slot;   /* -1 until the handshake routed it to a file */
    int                    sent_unchoked; /* what the peer was last told */
    size_t                 file_index;
    const tsw_served_file *file;          /* the file of this connection, or NULL (manifest connection) */
    uint8_t                peer_get_id;   /* the peer's id for tsw_get, from its extended handshake */
    uint8_t                peer_pex_id;   /* the peer's id for ut_pex; 0: it does not take PEX */
    uint8_t                peer_holepunch_id;   /* the peer's id for ut_holepunch; 0: not supported */
    uint8_t                peer_metadata_id;    /* the peer's id for ut_metadata (BEP 9); 0: not supported */
    int                    relay_slot;    /* its seeder->relay entry, or -1 */
    int                    datagram;      /* came over uTP: source_port is its UDP endpoint */
    uint16_t               source_port;
    uint8_t                ip[16];        /* the peer's address (IPv4 mapped) */
    uint16_t               listen_port;   /* the peer's `p`; 0: not told */
    int                    known_slot;    /* its seeder->known entry, or -1 */
    int64_t                next_pex_ms;
    tsw_pex_peer           pex_sent[TSW_PEX_MAX_PEERS];   /* what this peer was told and not told dropped since */
    int                    pex_sent_count;
    tsw_byte_buffer        out;
} seeder_connection;

/* Under the lock: 1 when the file met its ratio target this session. */
static int file_ratio_met(const tsw_seeder *seeder, size_t index) {
    double target = seeder->caps.ratio * (double)seeder->set.files[index].record.size;
    return seeder->caps.ratio > 0 && (double)seeder->file_uploaded[index] >= target;
}

/* Charges the upload caps for bytes about to be sent (sleeps for the rate cap). */
static void charge_upload(seeder_connection *connection, uint64_t bytes, int counts_for_file) {
    tsw_seeder *seeder = connection->seeder;
    tsw_rate_limiter_take(&seeder->upload_limiter, bytes);
    pthread_mutex_lock(&seeder->lock);
    seeder->uploaded += bytes;
    tsw_monthly_upload_add(&seeder->monthly, bytes, time(NULL));
    if (counts_for_file) {
        seeder->file_uploaded[connection->file_index] += bytes;
        tsw_choker_uploaded(&seeder->choker, connection->choker_slot, bytes);
    }
    pthread_mutex_unlock(&seeder->lock);
}

static int send_buffer(int fd, tsw_byte_buffer *out) {
    int result = out->out_of_memory ? -1 : tsw_tcp_send_all(fd, out->bytes, out->length, SEEDER_SEND_TIMEOUT_MS);
    out->length = 0;
    return result;
}

static int send_block(seeder_connection *connection, const tsw_wire_message *request) {
    const tsw_served_file *served = connection->file;
    uint64_t piece_count = tsw_file_record_piece_count(&served->record);
    uint64_t offset = (uint64_t)request->piece_index * TSW_CANONICAL_PIECE_LENGTH + request->begin;
    if (request->piece_index >= piece_count || request->length == 0 || request->length > TSW_WIRE_BLOCK_SIZE ||
        request->begin + (uint64_t)request->length > TSW_CANONICAL_PIECE_LENGTH || offset + request->length > served->record.size)
        return -1;
    if (!connection->sent_unchoked) return 0;   /* BEP 3: requests while choked are dropped */
    uint8_t block[TSW_WIRE_BLOCK_SIZE];
    ssize_t got = pread(served->file_descriptor, block, request->length, (off_t)offset);
    if (got != (ssize_t)request->length) return -1;
    charge_upload(connection, request->length, 1);
    tsw_wire_append_piece(&connection->out, request->piece_index, request->begin, block, request->length);
    return send_buffer(connection->fd, &connection->out);
}

/* BEP 52 hash request at the piece layer, with proofs up to the root when asked (a magnet client knows only the
 * root). Anything else is rejected, as BEP 52 allows for base layers other than leaf and piece. */
static int send_hashes(seeder_connection *connection, const tsw_wire_hash_request *request) {
    const tsw_served_file *served = connection->file;
    const tsw_piece_tree *tree = &connection->seeder->piece_trees[connection->file_index];
    uint8_t hashes[(TSW_WIRE_MAX_HASHES + TSW_MERKLE_MAX_LEVELS) * 32];   /* the range, then at most one uncle per layer */
    int count = -1;
    if (memcmp(request->pieces_root, served->record.pieces_root, 32) == 0 && request->base_layer == SEEDER_PIECE_LEVEL)
        count = tsw_piece_tree_answer(tree, request->index, request->length, request->proof_layers, hashes,
                                      sizeof hashes / 32);
    if (count < 0) tsw_wire_append_hash_message(&connection->out, TSW_WIRE_HASH_REJECT, request, NULL, 0);
    else tsw_wire_append_hash_message(&connection->out, TSW_WIRE_HASHES, request, hashes, (size_t)count);
    return send_buffer(connection->fd, &connection->out);
}

static const tsw_served_manifest *find_manifest(const tsw_seed_set *set, const uint8_t id[32]) {
    for (size_t i = 0; i < set->manifest_count; i++)
        if (memcmp(set->manifests[i].id, id, 32) == 0) return &set->manifests[i];
    return NULL;
}

/* Answers one tsw_get request: the piece, or a reject when the manifest is not held. */
static int answer_manifest_request(seeder_connection *connection, const tsw_wire_message *message) {
    tsw_get_message request, reply;
    if (tsw_get_decode(message->payload, message->payload_length, &request) != 0 || request.type != TSW_GET_REQUEST) return -1;
    if (connection->peer_get_id == 0) return 0;   /* the peer never told us where to send replies */
    const tsw_served_manifest *manifest = find_manifest(connection->set, request.id);
    memset(&reply, 0, sizeof reply);
    memcpy(reply.id, request.id, 32);
    reply.piece = request.piece;
    reply.type = TSW_GET_REJECT;
    if (manifest && request.piece < tsw_get_piece_count((uint32_t)manifest->length)) {
        size_t start = (size_t)request.piece * TSW_GET_PIECE_SIZE;
        reply.type = TSW_GET_DATA;
        reply.total_size = (uint32_t)manifest->length;
        reply.data = manifest->bytes + start;
        reply.data_length = manifest->length - start < TSW_GET_PIECE_SIZE ? manifest->length - start : TSW_GET_PIECE_SIZE;
    }
    tsw_byte_buffer body;
    tsw_byte_buffer_init(&body);
    int encoded = tsw_get_encode(&reply, &body);
    if (encoded == 0) charge_upload(connection, body.length, 0);
    if (encoded == 0) tsw_wire_append_extended(&connection->out, connection->peer_get_id, body.bytes, body.length);
    tsw_byte_buffer_free(&body);
    return encoded == 0 ? send_buffer(connection->fd, &connection->out) : -1;
}

/* BEP 9: answers one ut_metadata request with the canonical info dict (one piece today) or a reject. Data and reject
 * messages are ignored (we never ask), as are unknown types. */
static int answer_metadata_request(seeder_connection *connection, const tsw_wire_message *message) {
    tsw_metadata_message request, reply;
    int decoded = tsw_metadata_decode(message->payload, message->payload_length, &request);
    if (decoded < 0) return -1;
    if (decoded > 0 || request.type != TSW_METADATA_REQUEST || connection->peer_metadata_id == 0) return 0;
    tsw_byte_buffer info, body;
    tsw_byte_buffer_init(&info);
    tsw_byte_buffer_init(&body);
    int result = tsw_file_record_encode_info_dict(&connection->file->record, &info);
    memset(&reply, 0, sizeof reply);
    reply.piece = request.piece;
    reply.type = TSW_METADATA_REJECT;
    if (result == 0 && request.piece < tsw_metadata_piece_count((uint32_t)info.length)) {
        size_t start = (size_t)request.piece * TSW_METADATA_PIECE_SIZE;
        reply.type = TSW_METADATA_DATA;
        reply.total_size = (uint32_t)info.length;
        reply.data = info.bytes + start;
        reply.data_length = info.length - start < TSW_METADATA_PIECE_SIZE ? info.length - start : TSW_METADATA_PIECE_SIZE;
    }
    if (result == 0) result = tsw_metadata_encode(&reply, &body);
    if (result == 0) charge_upload(connection, body.length, 0);
    if (result == 0) tsw_wire_append_extended(&connection->out, connection->peer_metadata_id, body.bytes, body.length);
    tsw_byte_buffer_free(&info);
    tsw_byte_buffer_free(&body);
    return result == 0 ? send_buffer(connection->fd, &connection->out) : -1;
}

static int send_opening(seeder_connection *connection, int extensions) {
    const tsw_seed_set *set = connection->set;
    if (extensions) {
        uint8_t ids[TSW_HANDSHAKE_MAX_MANIFESTS][32];
        int count = 0;
        for (size_t i = 0; i < set->manifest_count && count < TSW_HANDSHAKE_MAX_MANIFESTS; i++)
            if (set->manifests[i].listed) memcpy(ids[count++], set->manifests[i].id, 32);
        tsw_byte_buffer body;
        tsw_byte_buffer_init(&body);
        int encoded = tsw_extended_handshake_encode(connection->file ? &connection->file->record : NULL,
                                                    SEEDER_REQUEST_QUEUE_DEPTH, (const uint8_t (*)[32])ids, count, 0, &body);
        if (encoded == 0) tsw_wire_append_extended(&connection->out, 0, body.bytes, body.length);
        tsw_byte_buffer_free(&body);
        if (encoded != 0) return -1;
    }
    if (connection->file) {
        uint64_t piece_count = tsw_file_record_piece_count(&connection->file->record);
        size_t bitfield_bytes = (size_t)((piece_count + 7) / 8);
        uint8_t *bits = calloc(bitfield_bytes, 1);
        if (!bits) return -1;
        for (uint64_t piece = 0; piece < piece_count; piece++) bits[piece / 8] |= (uint8_t)(0x80 >> (piece % 8));
        tsw_wire_append_bitfield(&connection->out, bits, bitfield_bytes);
        free(bits);
    }
    return send_buffer(connection->fd, &connection->out);
}

/* Routes the handshake to a held file or manifest. @return 0 (connection->file set, or NULL for a manifest), -1. */
static int route_handshake(seeder_connection *connection, const uint8_t key[20], int extensions) {
    const tsw_seed_set *set = connection->set;
    for (size_t i = 0; i < set->file_count; i++)
        if (memcmp(key, set->files[i].lookup_key, 20) == 0 || memcmp(key, set->files[i].truncated_infohash, 20) == 0) {
            pthread_mutex_lock(&connection->seeder->lock);
            int done = file_ratio_met(connection->seeder, i);
            pthread_mutex_unlock(&connection->seeder->lock);
            if (done) return -1;
            connection->file = &set->files[i];
            connection->file_index = i;
            return 0;
        }
    for (size_t i = 0; extensions && i < set->manifest_count; i++)
        if (memcmp(key, set->manifests[i].lookup_key, 20) == 0) return 0;
    return -1;
}

static int handshake_with_peer(seeder_connection *connection, int *extensions) {
    uint8_t incoming[TSW_WIRE_HANDSHAKE_SIZE], reply[TSW_WIRE_HANDSHAKE_SIZE], peer_id[20];
    tsw_wire_handshake handshake;
    if (tsw_tcp_receive_exact(connection->fd, incoming, sizeof incoming, SEEDER_HANDSHAKE_TIMEOUT_MS) != 0) return -1;
    if (tsw_wire_handshake_decode(incoming, &handshake) != 0) return -1;
    *extensions = tsw_wire_handshake_supports_extensions(&handshake);
    if (route_handshake(connection, handshake.infohash, *extensions) != 0) return -1;
    if (tsw_peer_id_generate(peer_id) != 0) return -1;
    tsw_wire_handshake_encode(handshake.infohash, peer_id, reply);
    return tsw_tcp_send_all(connection->fd, reply, sizeof reply, SEEDER_SEND_TIMEOUT_MS);
}

/* Records the peer (address + its listen port) for its file, so PEX can pass it on to others. */
static void remember_peer(seeder_connection *connection, uint16_t listen_port) {
    tsw_seeder *seeder = connection->seeder;
    connection->listen_port = listen_port;
    pthread_mutex_lock(&seeder->lock);
    int match = -1, free_slot = -1, oldest = -1;
    for (int i = 0; i < SEEDER_KNOWN_PEERS && match < 0; i++) {
        const seeder_known_peer *known = &seeder->known[i];
        if (!known->used) {
            if (free_slot < 0) free_slot = i;
        } else if (known->file_index == connection->file_index && known->port == listen_port &&
                   memcmp(known->ip, connection->ip, 16) == 0) {
            match = i;
        } else if (!known->connected && (oldest < 0 || known->last_seen_ms < seeder->known[oldest].last_seen_ms)) {
            oldest = i;   /* replaced when the table is full */
        }
    }
    int slot = match >= 0 ? match : free_slot >= 0 ? free_slot : oldest;
    if (slot >= 0) {
        seeder->known[slot] = (seeder_known_peer){ 1, 1, connection->file_index, { 0 }, listen_port, tsw_clock_ms(),
                                                   connection->peer_holepunch_id != 0 };
        memcpy(seeder->known[slot].ip, connection->ip, 16);
        connection->known_slot = slot;
    }
    pthread_mutex_unlock(&seeder->lock);
}

static int pex_same(const tsw_pex_peer *a, const tsw_pex_peer *b) {
    return a->port == b->port && memcmp(a->ip, b->ip, 16) == 0;
}

/* Under the lock: the peers to pass on to this connection now (same file, seen in the last 30 min, not itself). */
static int pex_current(const seeder_connection *connection, tsw_pex_peer *current, int64_t now) {
    static const uint8_t mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    int count = 0;
    for (int i = 0; i < SEEDER_KNOWN_PEERS && count < TSW_PEX_MAX_PEERS; i++) {
        const seeder_known_peer *known = &connection->seeder->known[i];
        if (!known->used || known->file_index != connection->file_index || i == connection->known_slot) continue;
        if (!known->connected && now - known->last_seen_ms > SEEDER_KNOWN_KEEP_MS) continue;
        tsw_pex_peer *peer = &current[count++];
        memset(peer, 0, sizeof *peer);
        memcpy(peer->ip, known->ip, 16);
        peer->is_v6 = memcmp(known->ip, mapped, 12) != 0;
        peer->port = known->port;
        peer->flags = TSW_PEX_FLAG_REACHABLE | (known->holepunch ? TSW_PEX_FLAG_HOLEPUNCH : 0);
    }
    return count;
}

/* Once a minute: tells a PEX-capable peer which peers were added or dropped since the last message. */
static int send_pex(seeder_connection *connection) {
    int64_t now = tsw_clock_ms();
    if (!connection->peer_pex_id || connection->seeder->caps.no_pex || now < connection->next_pex_ms) return 0;
    connection->next_pex_ms = now + SEEDER_PEX_INTERVAL_MS;
    tsw_pex_peer current[TSW_PEX_MAX_PEERS];
    pthread_mutex_lock(&connection->seeder->lock);
    int current_count = pex_current(connection, current, now);
    pthread_mutex_unlock(&connection->seeder->lock);
    tsw_pex_message *message = calloc(1, sizeof *message);
    if (!message) return -1;
    for (int i = 0; i < current_count; i++) {
        int sent = 0;
        for (int j = 0; j < connection->pex_sent_count && !sent; j++) sent = pex_same(&current[i], &connection->pex_sent[j]);
        if (!sent) message->added[message->added_count++] = current[i];
    }
    int kept = 0;
    for (int j = 0; j < connection->pex_sent_count; j++) {
        int still = 0;
        for (int i = 0; i < current_count && !still; i++) still = pex_same(&current[i], &connection->pex_sent[j]);
        if (still) connection->pex_sent[kept++] = connection->pex_sent[j];
        else message->dropped[message->dropped_count++] = connection->pex_sent[j];
    }
    connection->pex_sent_count = kept;
    for (int i = 0; i < message->added_count && connection->pex_sent_count < TSW_PEX_MAX_PEERS; i++)
        connection->pex_sent[connection->pex_sent_count++] = message->added[i];
    int result = 0;
    if (message->added_count || message->dropped_count) {
        tsw_byte_buffer body;
        tsw_byte_buffer_init(&body);
        result = tsw_pex_encode(message, &body);
        if (result == 0) tsw_wire_append_extended(&connection->out, connection->peer_pex_id, body.bytes, body.length);
        tsw_byte_buffer_free(&body);
        if (result == 0) result = send_buffer(connection->fd, &connection->out);
    }
    free(message);
    return result;
}

static int send_holepunch(seeder_connection *connection, const tsw_holepunch_message *holepunch) {
    uint8_t body[TSW_HOLEPUNCH_MAX_SIZE];
    int length = tsw_holepunch_encode(holepunch, body, sizeof body);
    if (length < 0 || !connection->peer_holepunch_id) return 0;
    tsw_wire_append_extended(&connection->out, connection->peer_holepunch_id, body, (size_t)length);
    return send_buffer(connection->fd, &connection->out);
}

/* BEP 55: a peer asks to be introduced to another of our peers. Malformed or rate-limited requests are dropped. */
static int answer_rendezvous(seeder_connection *connection, const tsw_wire_message *message) {
    tsw_holepunch_message request, reply;
    if (tsw_holepunch_parse(message->payload, message->payload_length, &request) != 0) return 0;
    if (!tsw_relay_rendezvous(connection->seeder->relay, connection->relay_slot, &request, &reply, tsw_clock_ms())) return 0;
    return send_holepunch(connection, &reply);
}

/* Connect messages other peers' rendezvous queued for this one. */
static int send_queued_holepunch(seeder_connection *connection) {
    tsw_holepunch_message message;
    while (tsw_relay_take(connection->seeder->relay, connection->relay_slot, &message))
        if (send_holepunch(connection, &message) != 0) return -1;
    return 0;
}

static int handle_message(seeder_connection *connection, const tsw_wire_message *message) {
    if (message->type == TSW_WIRE_EXTENDED && message->extended_id == 0) {
        tsw_extended_handshake remote;
        if (tsw_extended_handshake_decode(message->payload, message->payload_length, &remote) != 0) return 0;
        connection->peer_get_id = remote.tsw_get_id;
        connection->peer_pex_id = remote.pex_id;
        connection->peer_holepunch_id = remote.holepunch_id;
        connection->peer_metadata_id = remote.metadata_id;
        if (connection->file && remote.listen_port && connection->known_slot < 0) remember_peer(connection, remote.listen_port);
        if (connection->file)
            connection->relay_slot = tsw_relay_join(connection->seeder->relay, connection->relay_slot, connection->ip,
                                                    connection->datagram ? connection->source_port : remote.listen_port,
                                                    remote.listen_port, remote.holepunch_id != 0);
        return 0;
    }
    if (message->type == TSW_WIRE_EXTENDED && message->extended_id == TSW_HOLEPUNCH_LOCAL_EXTENSION_ID)
        return answer_rendezvous(connection, message);
    if (message->type == TSW_WIRE_EXTENDED && message->extended_id == TSW_GET_LOCAL_EXTENSION_ID)
        return answer_manifest_request(connection, message);
    if (!connection->file) return 0;   /* manifest connection: nothing else to serve */
    if (message->type == TSW_WIRE_EXTENDED && message->extended_id == TSW_METADATA_LOCAL_EXTENSION_ID)
        return answer_metadata_request(connection, message);
    if (message->type == TSW_WIRE_INTERESTED || message->type == TSW_WIRE_NOT_INTERESTED) {
        pthread_mutex_lock(&connection->seeder->lock);
        tsw_choker_set_interested(&connection->seeder->choker, connection->choker_slot,
                                  message->type == TSW_WIRE_INTERESTED, tsw_clock_ms());
        pthread_mutex_unlock(&connection->seeder->lock);
        return 0;
    }
    if (message->type == TSW_WIRE_REQUEST) return send_block(connection, message);
    if (message->type == TSW_WIRE_HASH_REQUEST) return send_hashes(connection, &message->hash_request);
    return 0;
}

/* Re-reads the choker and the caps; sends choke / unchoke on a change. @return 0, or -1 to close. */
static int follow_choke_state(seeder_connection *connection) {
    tsw_seeder *seeder = connection->seeder;
    pthread_mutex_lock(&seeder->lock);
    tsw_choker_tick(&seeder->choker, tsw_clock_ms());
    int unchoked = tsw_choker_is_unchoked(&seeder->choker, connection->choker_slot);
    int done = file_ratio_met(seeder, connection->file_index);
    int stopping = seeder->stopping;
    pthread_mutex_unlock(&seeder->lock);
    if (done || stopping) return -1;
    if (unchoked == connection->sent_unchoked) return 0;
    connection->sent_unchoked = unchoked;
    tsw_wire_append_simple(&connection->out, unchoked ? TSW_WIRE_UNCHOKE : TSW_WIRE_CHOKE);
    return send_buffer(connection->fd, &connection->out);
}

static int join_choker(seeder_connection *connection) {
    if (!connection->file) return 0;
    pthread_mutex_lock(&connection->seeder->lock);
    connection->choker_slot = tsw_choker_add(&connection->seeder->choker, tsw_clock_ms());
    pthread_mutex_unlock(&connection->seeder->lock);
    return connection->choker_slot >= 0 ? 0 : -1;
}

/* Handshake under the handshaking cap; the slot is freed whatever the outcome. */
static int open_connection(seeder_connection *connection, int *extensions) {
    tsw_seeder *seeder = connection->seeder;
    int result = handshake_with_peer(connection, extensions);
    pthread_mutex_lock(&seeder->lock);
    seeder->handshaking--;
    pthread_mutex_unlock(&seeder->lock);
    if (result != 0 || join_choker(connection) != 0) return -1;
    return send_opening(connection, *extensions);
}

static void serve_connection(seeder_connection *connection) {
    int extensions = 0;
    tsw_byte_buffer_init(&connection->out);
    if (open_connection(connection, &extensions) != 0) {
        tsw_byte_buffer_free(&connection->out);
        return;
    }
    tsw_peer_stream stream;
    tsw_peer_stream_init(&stream, connection->fd);
    size_t max_bitfield = connection->file ? (size_t)((tsw_file_record_piece_count(&connection->file->record) + 7) / 8) : 0;
    int64_t last_message = tsw_clock_ms();
    for (;;) {
        if (connection->file && (follow_choke_state(connection) != 0 || send_pex(connection) != 0 ||
                                 send_queued_holepunch(connection) != 0)) break;
        if (!connection->file && connection->seeder->stopping) break;
        int ready = tsw_peer_stream_wait(&stream, SEEDER_POLL_MS);
        if (ready < 0 || (ready == 0 && tsw_clock_ms() - last_message > SEEDER_IDLE_TIMEOUT_MS)) break;
        if (ready == 0) continue;
        tsw_wire_message message;
        if (tsw_peer_stream_next(&stream, max_bitfield, SEEDER_MESSAGE_TIMEOUT_MS, &message) != 0 ||
            handle_message(connection, &message) != 0) break;
        last_message = tsw_clock_ms();
    }
    tsw_peer_stream_free(&stream);
    tsw_byte_buffer_free(&connection->out);
}

static void *connection_thread(void *argument) {
    seeder_connection *connection = argument;
    tsw_seeder *seeder = connection->seeder;
    serve_connection(connection);
    close(connection->fd);
    pthread_mutex_lock(&seeder->lock);
    if (connection->choker_slot >= 0) tsw_choker_remove(&seeder->choker, connection->choker_slot);
    if (connection->known_slot >= 0) {
        seeder->known[connection->known_slot].connected = 0;
        seeder->known[connection->known_slot].last_seen_ms = tsw_clock_ms();
    }
    seeder->connection_ip_used[connection->ip_slot] = 0;
    seeder->connections--;
    tsw_relay_leave(seeder->relay, connection->relay_slot);
    pthread_cond_broadcast(&seeder->changed);
    pthread_mutex_unlock(&seeder->lock);
    free(connection);
    return NULL;
}

static void free_piece_trees(tsw_seeder *seeder) {
    for (size_t i = 0; seeder->piece_trees && i < seeder->set.file_count; i++) tsw_piece_tree_free(&seeder->piece_trees[i]);
    free(seeder->piece_trees);
    seeder->piece_trees = NULL;
}

/* The tree above each piece layer (files of one piece have none), so hash requests can carry proofs. @return 0, or -1. */
static int build_piece_trees(tsw_seeder *seeder) {
    seeder->piece_trees = calloc(seeder->set.file_count + 1, sizeof *seeder->piece_trees);
    if (!seeder->piece_trees) return -1;
    for (size_t i = 0; i < seeder->set.file_count; i++) {
        const tsw_served_file *file = &seeder->set.files[i];
        if (file->piece_layer_count < 2) continue;
        if (tsw_piece_tree_build(file->piece_layer, file->piece_layer_count, SEEDER_PIECE_LEVEL, &seeder->piece_trees[i]) != 0) return -1;
    }
    return 0;
}

tsw_seeder *tsw_seeder_new(const tsw_seed_set *set, const tsw_seed_caps *caps, const char *monthly_path) {
    tsw_seeder *seeder = calloc(1, sizeof *seeder);
    if (!seeder) return NULL;
    seeder->set = *set;
    seeder->caps = *caps;
    if (seeder->caps.max_connections > SEEDER_MAX_CONNECTIONS) seeder->caps.max_connections = SEEDER_MAX_CONNECTIONS;
    if (caps->max_files > 0 && seeder->set.file_count > (size_t)caps->max_files) {
        fprintf(stderr, "tswarm: seeding the first %d of %zu files (max files seeded)\n", caps->max_files, set->file_count);
        seeder->set.file_count = (size_t)caps->max_files;
    }
    seeder->file_uploaded = calloc(seeder->set.file_count + 1, sizeof *seeder->file_uploaded);
    seeder->relay = tsw_relay_new(SEEDER_MAX_CONNECTIONS);
    if (!seeder->file_uploaded || !seeder->relay || build_piece_trees(seeder) != 0) {
        free_piece_trees(seeder);
        free(seeder->file_uploaded);
        tsw_relay_free(seeder->relay);
        free(seeder);
        return NULL;
    }
    pthread_mutex_init(&seeder->lock, NULL);
    pthread_cond_init(&seeder->changed, NULL);
    tsw_choker_init(&seeder->choker, caps->upload_slots, tsw_clock_ms());
    tsw_rate_limiter_init(&seeder->upload_limiter, caps->upload_rate);
    tsw_monthly_upload_load(&seeder->monthly, monthly_path, time(NULL));
    return seeder;
}

/* The peer address as 16 bytes (IPv4 mapped into IPv6), for the per-IP cap. */
static void address_key(const struct sockaddr_storage *address, uint8_t key[16]) {
    memset(key, 0, 16);
    if (address->ss_family == AF_INET6) {
        memcpy(key, &((const struct sockaddr_in6 *)address)->sin6_addr, 16);
    } else if (address->ss_family == AF_INET) {
        key[10] = key[11] = 0xff;
        memcpy(key + 12, &((const struct sockaddr_in *)address)->sin_addr, 4);
    }
}

/* Under the lock: a free ip slot when every cap allows one more connection from key, else -1. */
static int admit(tsw_seeder *seeder, const uint8_t key[16]) {
    if (seeder->connections >= seeder->caps.max_connections || seeder->handshaking >= seeder->caps.max_handshaking) return -1;
    int same_ip = 0, free_slot = -1;
    for (int i = 0; i < SEEDER_MAX_CONNECTIONS; i++) {
        if (!seeder->connection_ip_used[i]) { if (free_slot < 0) free_slot = i; continue; }
        if (memcmp(seeder->connection_ips[i], key, 16) == 0) same_ip++;
    }
    if (same_ip >= seeder->caps.max_connections_per_ip) return -1;
    return free_slot;
}

/* Starts a thread for an accepted connection, or closes it when a cap refuses it. */
static void accept_connection(tsw_seeder *seeder, int fd, const struct sockaddr_storage *address, int datagram) {
    uint8_t key[16];
    address_key(address, key);
    seeder_connection *connection = calloc(1, sizeof *connection);
    pthread_mutex_lock(&seeder->lock);
    int slot = connection ? admit(seeder, key) : -1;
    if (slot < 0) {
        seeder->refused++;
        pthread_mutex_unlock(&seeder->lock);
        free(connection);
        close(fd);
        return;
    }
    memcpy(seeder->connection_ips[slot], key, 16);
    seeder->connection_ip_used[slot] = 1;
    seeder->connections++;
    seeder->handshaking++;
    pthread_mutex_unlock(&seeder->lock);
    *connection = (seeder_connection){ .seeder = seeder, .set = &seeder->set, .fd = fd, .ip_slot = slot, .choker_slot = -1,
                                       .known_slot = -1, .relay_slot = -1, .datagram = datagram,
                                       .source_port = ntohs(address->ss_family == AF_INET6
                                                            ? ((const struct sockaddr_in6 *)address)->sin6_port
                                                            : ((const struct sockaddr_in *)address)->sin_port) };
    memcpy(connection->ip, key, 16);
    pthread_t thread;
    if (pthread_create(&thread, NULL, connection_thread, connection) != 0) {
        pthread_mutex_lock(&seeder->lock);
        seeder->connection_ip_used[slot] = 0;
        seeder->connections--;
        seeder->handshaking--;
        pthread_mutex_unlock(&seeder->lock);
        close(fd);
        free(connection);
        return;
    }
    pthread_detach(thread);
}

/* Once per poll: pauses uploads outside active hours or past the monthly cap. @return 1 when every file met its ratio. */
static int review_caps(tsw_seeder *seeder) {
    time_t now = time(NULL);
    struct tm local;
    localtime_r(&now, &local);
    pthread_mutex_lock(&seeder->lock);
    int over_month = seeder->caps.monthly_upload > 0 && seeder->monthly.bytes >= seeder->caps.monthly_upload;
    tsw_choker_set_paused(&seeder->choker, over_month || !tsw_seed_hours_active(&seeder->caps, local.tm_hour));
    int all_done = seeder->set.file_count > 0;
    for (size_t i = 0; i < seeder->set.file_count && all_done; i++) all_done = file_ratio_met(seeder, i);
    pthread_mutex_unlock(&seeder->lock);
    return all_done;
}

static int tcp_accept(void *context, struct sockaddr_storage *from) {
    socklen_t length = sizeof *from;
    int fd = accept(*(int *)context, (struct sockaddr *)from, &length);
    if (fd >= 0) return fd;
    return errno == EINTR || errno == ECONNABORTED || errno == EAGAIN || errno == EMFILE || errno == ENFILE ? -1 : -2;
}

tsw_seed_listener tsw_seed_tcp_listener(int *listen_fd) { return (tsw_seed_listener){ *listen_fd, tcp_accept, listen_fd, 0 }; }

#define SEEDER_MAX_LISTENERS 4

int tsw_seeder_run(tsw_seeder *seeder, const tsw_seed_listener *listeners, int listener_count, int stop_when_ratio_met) {
    if (listener_count < 1 || listener_count > SEEDER_MAX_LISTENERS) return -1;
    for (;;) {
        if (review_caps(seeder) && stop_when_ratio_met) return 0;
        if (seeder->stop_flag && *seeder->stop_flag) return 1;
        struct pollfd watch[SEEDER_MAX_LISTENERS];
        for (int i = 0; i < listener_count; i++) watch[i] = (struct pollfd){ listeners[i].poll_fd, POLLIN, 0 };
        int ready = poll(watch, (nfds_t)listener_count, SEEDER_POLL_MS);
        if (ready < 0 && errno != EINTR) return -1;
        for (int i = 0; ready > 0 && i < listener_count; i++) {
            if (!(watch[i].revents & POLLIN)) continue;
            struct sockaddr_storage address;
            memset(&address, 0, sizeof address);
            int fd = listeners[i].accept(listeners[i].context, &address);
            if (fd == -2) return -1;
            if (fd >= 0) accept_connection(seeder, fd, &address, listeners[i].datagram);
        }
    }
}

void tsw_seeder_set_stop_flag(tsw_seeder *seeder, const volatile sig_atomic_t *flag) { seeder->stop_flag = flag; }

void tsw_seeder_get_stats(tsw_seeder *seeder, tsw_seeder_stats *stats) {
    pthread_mutex_lock(&seeder->lock);
    stats->uploaded = seeder->uploaded;
    stats->monthly_uploaded = seeder->monthly.bytes;
    stats->connections = seeder->connections;
    stats->refused = seeder->refused;
    stats->files_done = 0;
    for (size_t i = 0; i < seeder->set.file_count; i++) stats->files_done += file_ratio_met(seeder, i);
    pthread_mutex_unlock(&seeder->lock);
}

void tsw_seeder_free(tsw_seeder *seeder) {
    if (!seeder) return;
    pthread_mutex_lock(&seeder->lock);
    seeder->stopping = 1;
    while (seeder->connections > 0) pthread_cond_wait(&seeder->changed, &seeder->lock);
    if (tsw_monthly_upload_save(&seeder->monthly) != 0) fprintf(stderr, "tswarm: cannot save %s\n", seeder->monthly.path);
    pthread_mutex_unlock(&seeder->lock);
    tsw_rate_limiter_destroy(&seeder->upload_limiter);
    pthread_cond_destroy(&seeder->changed);
    pthread_mutex_destroy(&seeder->lock);
    free_piece_trees(seeder);
    free(seeder->file_uploaded);
    tsw_relay_free(seeder->relay);
    free(seeder);
}
