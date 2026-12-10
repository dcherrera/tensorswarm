/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_seeder.c
 * @brief Implementation of the single-file seeder: handshake, record, bitfield, blocks and piece-layer hashes.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_seeder.h"
#include "../hash/tsw_merkle.h"
#include "../net/tsw_tcp_socket.h"
#include "../wire/tsw_extended_handshake.h"
#include "../wire/tsw_peer_id.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define SEEDER_HANDSHAKE_TIMEOUT_MS  30000
#define SEEDER_IDLE_TIMEOUT_MS       120000
#define SEEDER_SEND_TIMEOUT_MS       60000
#define SEEDER_PIECE_LEVEL           8u      /* 4 MiB / 16 KiB = 2^8 leaves */
#define SEEDER_REQUEST_QUEUE_DEPTH   250

static atomic_int active_connections;

int tsw_served_file_open(const char *path, tsw_served_file *served) {
    memset(served, 0, sizeof *served);
    tsw_byte_buffer layer;
    tsw_byte_buffer_init(&layer);
    int result = tsw_file_record_compute(path, &served->record, &layer);
    if (result != 0) {
        fprintf(stderr, "tswarm: cannot hash %s (%s)\n", path, result == -2 ? "empty file" : result == -3 ? "out of memory" : "read error");
        tsw_byte_buffer_free(&layer);
        return -1;
    }
    served->piece_layer = layer.bytes;
    served->piece_layer_count = layer.length / 32;
    served->file_descriptor = open(path, O_RDONLY);
    uint8_t infohash[32];
    if (served->file_descriptor < 0 || tsw_file_record_infohash_v2(&served->record, infohash) != 0) {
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

typedef struct {
    const tsw_served_file *served;
    int                    fd;
} seeder_connection;

static int send_buffer(int fd, tsw_byte_buffer *out) {
    int result = out->out_of_memory ? -1 : tsw_tcp_send_all(fd, out->bytes, out->length, SEEDER_SEND_TIMEOUT_MS);
    out->length = 0;
    return result;
}

static int send_block(const tsw_served_file *served, int fd, const tsw_wire_message *request, tsw_byte_buffer *out) {
    uint64_t piece_count = tsw_file_record_piece_count(&served->record);
    uint64_t offset = (uint64_t)request->piece_index * TSW_CANONICAL_PIECE_LENGTH + request->begin;
    if (request->piece_index >= piece_count || request->length == 0 || request->length > TSW_WIRE_BLOCK_SIZE ||
        request->begin + (uint64_t)request->length > TSW_CANONICAL_PIECE_LENGTH || offset + request->length > served->record.size)
        return -1;
    uint8_t block[TSW_WIRE_BLOCK_SIZE];
    ssize_t got = pread(served->file_descriptor, block, request->length, (off_t)offset);
    if (got != (ssize_t)request->length) return -1;
    tsw_wire_append_piece(out, request->piece_index, request->begin, block, request->length);
    return send_buffer(fd, out);
}

static int hash_request_is_servable(const tsw_served_file *served, const tsw_wire_hash_request *request) {
    uint32_t length = request->length;
    if (!served->piece_layer || memcmp(request->pieces_root, served->record.pieces_root, 32) != 0) return 0;
    if (request->base_layer != SEEDER_PIECE_LEVEL || request->proof_layers != 0) return 0;
    if (length < 2 || length > TSW_WIRE_MAX_HASHES || (length & (length - 1)) || request->index % length) return 0;
    return request->index < served->piece_layer_count;
}

static int send_hashes(const tsw_served_file *served, int fd, const tsw_wire_hash_request *request, tsw_byte_buffer *out) {
    if (!hash_request_is_servable(served, request)) {
        tsw_wire_append_hash_message(out, TSW_WIRE_HASH_REJECT, request, NULL, 0);
        return send_buffer(fd, out);
    }
    uint8_t hashes[TSW_WIRE_MAX_HASHES * 32], padding[32];
    tsw_merkle_padding_hash(SEEDER_PIECE_LEVEL, padding);
    for (uint32_t i = 0; i < request->length; i++) {
        uint64_t position = (uint64_t)request->index + i;
        const uint8_t *hash = position < served->piece_layer_count ? served->piece_layer + position * 32 : padding;
        memcpy(hashes + i * 32, hash, 32);
    }
    tsw_wire_append_hash_message(out, TSW_WIRE_HASHES, request, hashes, request->length);
    return send_buffer(fd, out);
}

static int send_opening(const tsw_served_file *served, int fd, int extensions, tsw_byte_buffer *out) {
    if (extensions) {
        tsw_byte_buffer body;
        tsw_byte_buffer_init(&body);
        int encoded = tsw_extended_handshake_encode(&served->record, SEEDER_REQUEST_QUEUE_DEPTH, &body);
        if (encoded == 0) tsw_wire_append_extended(out, 0, body.bytes, body.length);
        tsw_byte_buffer_free(&body);
        if (encoded != 0) return -1;
    }
    uint64_t piece_count = tsw_file_record_piece_count(&served->record);
    size_t bitfield_bytes = (size_t)((piece_count + 7) / 8);
    uint8_t *bits = calloc(bitfield_bytes, 1);
    if (!bits) return -1;
    for (uint64_t piece = 0; piece < piece_count; piece++) bits[piece / 8] |= (uint8_t)(0x80 >> (piece % 8));
    tsw_wire_append_bitfield(out, bits, bitfield_bytes);
    free(bits);
    return send_buffer(fd, out);
}

static int handshake_with_peer(const tsw_served_file *served, int fd, int *extensions) {
    uint8_t incoming[TSW_WIRE_HANDSHAKE_SIZE], reply[TSW_WIRE_HANDSHAKE_SIZE], peer_id[20];
    tsw_wire_handshake handshake;
    if (tsw_tcp_receive_exact(fd, incoming, sizeof incoming, SEEDER_HANDSHAKE_TIMEOUT_MS) != 0) return -1;
    if (tsw_wire_handshake_decode(incoming, &handshake) != 0) return -1;
    if (memcmp(handshake.infohash, served->lookup_key, 20) != 0 &&
        memcmp(handshake.infohash, served->truncated_infohash, 20) != 0) return -1;
    if (tsw_peer_id_generate(peer_id) != 0) return -1;
    tsw_wire_handshake_encode(handshake.infohash, peer_id, reply);
    *extensions = tsw_wire_handshake_supports_extensions(&handshake);
    return tsw_tcp_send_all(fd, reply, sizeof reply, SEEDER_SEND_TIMEOUT_MS);
}

static void serve_connection(const tsw_served_file *served, int fd) {
    int extensions = 0;
    tsw_byte_buffer out;
    tsw_byte_buffer_init(&out);
    if (handshake_with_peer(served, fd, &extensions) != 0 || send_opening(served, fd, extensions, &out) != 0) {
        tsw_byte_buffer_free(&out);
        return;
    }
    tsw_peer_stream stream;
    tsw_peer_stream_init(&stream, fd);
    size_t max_bitfield = (size_t)((tsw_file_record_piece_count(&served->record) + 7) / 8);
    tsw_wire_message message;
    int healthy = 1;
    while (healthy && tsw_peer_stream_next(&stream, max_bitfield, SEEDER_IDLE_TIMEOUT_MS, &message) == 0) {
        if (message.type == TSW_WIRE_INTERESTED) {
            tsw_wire_append_simple(&out, TSW_WIRE_UNCHOKE);
            healthy = send_buffer(fd, &out) == 0;
        } else if (message.type == TSW_WIRE_REQUEST) {
            healthy = send_block(served, fd, &message, &out) == 0;
        } else if (message.type == TSW_WIRE_HASH_REQUEST) {
            healthy = send_hashes(served, fd, &message.hash_request, &out) == 0;
        }
    }
    tsw_peer_stream_free(&stream);
    tsw_byte_buffer_free(&out);
}

static void *connection_thread(void *argument) {
    seeder_connection *connection = argument;
    serve_connection(connection->served, connection->fd);
    close(connection->fd);
    free(connection);
    atomic_fetch_sub(&active_connections, 1);
    return NULL;
}

int tsw_seeder_run(const tsw_served_file *served, int listen_fd, int max_connections) {
    for (;;) {
        int fd = accept(listen_fd, NULL, NULL);
        if (fd < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            return -1;
        }
        seeder_connection *connection = malloc(sizeof *connection);
        if (!connection || atomic_load(&active_connections) >= max_connections) {
            free(connection);
            close(fd);
            continue;
        }
        connection->served = served;
        connection->fd = fd;
        atomic_fetch_add(&active_connections, 1);
        pthread_t thread;
        if (pthread_create(&thread, NULL, connection_thread, connection) != 0) {
            atomic_fetch_sub(&active_connections, 1);
            close(fd);
            free(connection);
            continue;
        }
        pthread_detach(thread);
    }
}
