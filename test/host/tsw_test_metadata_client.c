/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_test_metadata_client.c
 * @brief Test tool: plays a stock v2 client that holds only a magnet (spec §20.1) against `tswarm seed` on
 *        127.0.0.1:<port>. Handshakes under the truncated v2 infohash, fetches the info dict over BEP 9 and checks its
 *        SHA-256 is the infohash, then asks for the piece layer with proofs up to the root (BEP 52, the request
 *        libtorrent makes) and folds the answer back to the root. Also: a piece past the info dict is rejected.
 *        Usage: tsw_test_metadata_client <port> <file>   (the file the seeder serves). Exit 0 when all hold.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/hash/tsw_sha256.h"
#include "../../src/net/tsw_tcp_socket.h"
#include "../../src/record/tsw_file_record.h"
#include "../../src/wire/tsw_extended_handshake.h"
#include "../../src/wire/tsw_metadata_message.h"
#include "../../src/wire/tsw_peer_id.h"
#include "../../src/wire/tsw_wire_message.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CLIENT_METADATA_ID 7      /* what we ask the seeder to use for ut_metadata replies: not its own id */
#define CLIENT_TIMEOUT_MS  10000

static int fail(const char *what) {
    fprintf(stderr, "tsw_test_metadata_client: %s\n", what);
    return 1;
}

static int send_extended(int fd, uint8_t id, const char *body, size_t length) {
    tsw_byte_buffer out;
    tsw_byte_buffer_init(&out);
    tsw_wire_append_extended(&out, id, body, length);
    int result = tsw_tcp_send_all(fd, out.bytes, out.length, CLIENT_TIMEOUT_MS);
    tsw_byte_buffer_free(&out);
    return result;
}

/* Next message of the wanted type (and extended id), skipping others (bitfield, unchoke, ...). */
static int next_message(tsw_peer_stream *stream, int type, int extended_id, tsw_wire_message *message) {
    while (tsw_peer_stream_next(stream, 1 << 20, CLIENT_TIMEOUT_MS, message) == 0)
        if ((int)message->type == type && (type != TSW_WIRE_EXTENDED || message->extended_id == extended_id)) return 0;
    return -1;
}

static int open_connection(int port, const uint8_t infohash[32], tsw_peer_stream *stream, tsw_extended_handshake *remote) {
    int fd = tsw_tcp_connect("127.0.0.1", (uint16_t)port, CLIENT_TIMEOUT_MS);
    uint8_t handshake[TSW_WIRE_HANDSHAKE_SIZE], reply[TSW_WIRE_HANDSHAKE_SIZE], peer_id[20];
    if (fd < 0 || tsw_peer_id_generate(peer_id) != 0) return -1;
    tsw_wire_handshake_encode(infohash, peer_id, handshake);   /* first 20 bytes: what a v2 magnet client sends */
    if (tsw_tcp_send_all(fd, handshake, sizeof handshake, CLIENT_TIMEOUT_MS) != 0 ||
        tsw_tcp_receive_exact(fd, reply, sizeof reply, CLIENT_TIMEOUT_MS) != 0) {
        close(fd);
        return -1;
    }
    const char ours[] = "d1:md11:ut_metadatai7eee";
    tsw_peer_stream_init(stream, fd);
    tsw_wire_message message;
    if (send_extended(fd, 0, ours, sizeof ours - 1) != 0 || next_message(stream, TSW_WIRE_EXTENDED, 0, &message) != 0 ||
        tsw_extended_handshake_decode(message.payload, message.payload_length, remote) != 0)
        return -1;
    return fd;
}

/* Requests one metadata piece. @return the decoded reply's type, or -1. */
static int request_metadata(int fd, tsw_peer_stream *stream, uint8_t seeder_id, uint32_t piece, uint8_t *info,
                            size_t *info_length) {
    char body[64];
    int length = snprintf(body, sizeof body, "d8:msg_typei0e5:piecei%uee", piece);
    tsw_wire_message message;
    tsw_metadata_message reply;
    if (send_extended(fd, seeder_id, body, (size_t)length) != 0 ||
        next_message(stream, TSW_WIRE_EXTENDED, CLIENT_METADATA_ID, &message) != 0 ||
        tsw_metadata_decode(message.payload, message.payload_length, &reply) != 0 || reply.piece != piece)
        return -1;
    if (reply.type == TSW_METADATA_DATA) {
        memcpy(info, reply.data, reply.data_length);
        *info_length = reply.data_length;
    }
    return (int)reply.type;
}

/* Asks for the whole piece layer with proofs to the root and folds it back up. @return 0 when it gives the root. */
static int check_layer_proof(int fd, tsw_peer_stream *stream, const tsw_file_record *record) {
    uint64_t pieces = tsw_file_record_piece_count(record);
    uint32_t length = 2, height = 1;
    while (length < pieces) {
        length *= 2;
        height++;
    }
    if (length > TSW_WIRE_MAX_HASHES) return -1;   /* the tool covers files of ≤ 512 pieces */
    tsw_wire_hash_request request = { { 0 }, 8, 0, length, height - 1 };   /* proofs inside the range: no uncles */
    memcpy(request.pieces_root, record->pieces_root, 32);
    tsw_byte_buffer out;
    tsw_byte_buffer_init(&out);
    tsw_wire_append_hash_message(&out, TSW_WIRE_HASH_REQUEST, &request, NULL, 0);
    int sent = tsw_tcp_send_all(fd, out.bytes, out.length, CLIENT_TIMEOUT_MS);
    tsw_byte_buffer_free(&out);
    tsw_wire_message message;
    if (sent != 0 || next_message(stream, TSW_WIRE_HASHES, 0, &message) != 0 || message.payload_length != (size_t)length * 32) return -1;
    uint8_t level[TSW_WIRE_MAX_HASHES * 32];
    memcpy(level, message.payload, message.payload_length);
    for (uint32_t width = length; width > 1; width /= 2)
        for (uint32_t i = 0; i < width / 2; i++) tsw_sha256_hash_pair(level + 2 * i * 32, level + (2 * i + 1) * 32, level + i * 32);
    return memcmp(level, record->pieces_root, 32) == 0 ? 0 : -1;
}

int main(int argc, char **argv) {
    if (argc != 3) return fail("usage: tsw_test_metadata_client <port> <file>");
    tsw_file_record record;
    uint8_t infohash[32], info[TSW_METADATA_PIECE_SIZE], digest[32];
    size_t info_length = 0;
    if (tsw_file_record_compute(argv[2], &record, NULL) != 0 || tsw_file_record_infohash_v2(&record, infohash) != 0)
        return fail("cannot hash the file");
    tsw_peer_stream stream;
    tsw_extended_handshake remote;
    int fd = open_connection(atoi(argv[1]), infohash, &stream, &remote);
    if (fd < 0) return fail("no handshake under the v2 infohash");
    if (remote.metadata_id == 0 || remote.metadata_size == 0) return fail("seeder offers no ut_metadata / metadata_size");
    if (request_metadata(fd, &stream, remote.metadata_id, 0, info, &info_length) != TSW_METADATA_DATA)
        return fail("no metadata data for piece 0");
    tsw_sha256_digest(info, info_length, digest);
    if (info_length != remote.metadata_size || memcmp(digest, infohash, 32) != 0) return fail("info dict does not hash to the infohash");
    if (request_metadata(fd, &stream, remote.metadata_id, 1, info, &info_length) != TSW_METADATA_REJECT)
        return fail("piece 1 (past the info dict) not rejected");
    if (tsw_file_record_piece_count(&record) > 1 && check_layer_proof(fd, &stream, &record) != 0)
        return fail("piece layer with proofs does not fold to the root");
    printf("metadata client: info dict %zu bytes hashes to the infohash, piece 1 rejected%s\n", info_length,
           tsw_file_record_piece_count(&record) > 1 ? ", piece layer proof folds to the root" : "");
    tsw_peer_stream_free(&stream);
    close(fd);
    return 0;
}
