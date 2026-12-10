/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file test_wire.c
 * @brief Wire messages: handshake, every message type round trip, incremental parsing, size limits, the extended
 *        handshake record, and the sha256 lookup key.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/hash/tsw_hex.h"
#include "../../src/wire/tsw_extended_handshake.h"
#include "../../src/wire/tsw_get_message.h"
#include "../../src/wire/tsw_wire_message.h"
#include "tsw_test_check.h"

#include <string.h>

static void check_handshake(void) {
    uint8_t infohash[20], peer_id[20], encoded[TSW_WIRE_HANDSHAKE_SIZE];
    memset(infohash, 0xaa, 20);
    memset(peer_id, 0x55, 20);
    tsw_wire_handshake_encode(infohash, peer_id, encoded);
    tsw_wire_handshake handshake;
    TSW_CHECK(tsw_wire_handshake_decode(encoded, &handshake) == 0);
    TSW_CHECK(memcmp(handshake.infohash, infohash, 20) == 0 && memcmp(handshake.peer_id, peer_id, 20) == 0);
    TSW_CHECK(tsw_wire_handshake_supports_extensions(&handshake));
    encoded[3] ^= 1;
    TSW_CHECK(tsw_wire_handshake_decode(encoded, &handshake) == -1);
}

static void check_round_trips(void) {
    tsw_byte_buffer out;
    tsw_byte_buffer_init(&out);
    uint8_t block[TSW_WIRE_BLOCK_SIZE], bits[3] = { 0xff, 0xff, 0xe0 };
    memset(block, 7, sizeof block);
    tsw_wire_hash_request request = { { 0 }, 8, 0, 512, 0 };
    memset(request.pieces_root, 3, 32);
    uint8_t hashes[2 * 32];
    memset(hashes, 9, sizeof hashes);

    tsw_wire_append_keepalive(&out);
    tsw_wire_append_simple(&out, TSW_WIRE_UNCHOKE);
    tsw_wire_append_have(&out, 77);
    tsw_wire_append_bitfield(&out, bits, sizeof bits);
    tsw_wire_append_request(&out, TSW_WIRE_REQUEST, 5, 16384, 16384);
    tsw_wire_append_piece(&out, 5, 16384, block, sizeof block);
    tsw_wire_append_extended(&out, 0, "de", 2);
    tsw_wire_append_hash_message(&out, TSW_WIRE_HASH_REQUEST, &request, NULL, 0);
    tsw_wire_append_hash_message(&out, TSW_WIRE_HASHES, &request, hashes, 2);

    const int expected[] = { TSW_WIRE_KEEPALIVE, TSW_WIRE_UNCHOKE, TSW_WIRE_HAVE, TSW_WIRE_BITFIELD, TSW_WIRE_REQUEST,
                             TSW_WIRE_PIECE, TSW_WIRE_EXTENDED, TSW_WIRE_HASH_REQUEST, TSW_WIRE_HASHES };
    size_t offset = 0;
    for (size_t i = 0; i < sizeof expected / sizeof expected[0]; i++) {
        tsw_wire_message message;
        TSW_CHECK(tsw_wire_parse_message(out.bytes + offset, 3, 3, &message) == 0);   /* partial: needs more */
        long used = tsw_wire_parse_message(out.bytes + offset, out.length - offset, 3, &message);
        TSW_CHECK(used > 0 && message.type == expected[i]);
        if (used <= 0) break;
        if (message.type == TSW_WIRE_HAVE) TSW_CHECK(message.piece_index == 77);
        if (message.type == TSW_WIRE_REQUEST) TSW_CHECK(message.piece_index == 5 && message.begin == 16384 && message.length == 16384);
        if (message.type == TSW_WIRE_PIECE) TSW_CHECK(message.payload_length == sizeof block && message.payload[100] == 7);
        if (message.type == TSW_WIRE_HASHES)
            TSW_CHECK(message.payload_length == 64 && message.hash_request.base_layer == 8 && message.hash_request.length == 512);
        offset += (size_t)used;
    }
    TSW_CHECK(offset == out.length);
    tsw_byte_buffer_free(&out);
}

static void check_limits(void) {
    uint8_t oversized_piece[] = { 0x00, 0x00, 0x40, 0x0a, TSW_WIRE_PIECE };   /* 16384 + 9 + 1 body */
    tsw_wire_message message;
    TSW_CHECK(tsw_wire_parse_message(oversized_piece, sizeof oversized_piece, 3, &message) == -1);
    uint8_t big_bitfield[] = { 0x00, 0x00, 0x00, 0x05, TSW_WIRE_BITFIELD, 1, 2, 3, 4 };
    TSW_CHECK(tsw_wire_parse_message(big_bitfield, sizeof big_bitfield, 3, &message) == -1);
    uint8_t bad_have[] = { 0x00, 0x00, 0x00, 0x02, TSW_WIRE_HAVE, 1 };
    TSW_CHECK(tsw_wire_parse_message(bad_have, sizeof bad_have, 3, &message) == -1);
    uint8_t huge_unknown[] = { 0x7f, 0xff, 0xff, 0xff, 99 };
    TSW_CHECK(tsw_wire_parse_message(huge_unknown, sizeof huge_unknown, 3, &message) == -1);
}

static void check_extended_handshake(void) {
    tsw_file_record record;
    memset(record.sha256, 0x21, 32);
    memset(record.pieces_root, 0x43, 32);
    record.size = 1503300328;
    tsw_byte_buffer out;
    tsw_byte_buffer_init(&out);
    TSW_CHECK(tsw_extended_handshake_encode(&record, 250, NULL, 0, 51413, &out) == 0);
    tsw_extended_handshake decoded;
    TSW_CHECK(tsw_extended_handshake_decode(out.bytes, out.length, &decoded) == 0);
    TSW_CHECK(decoded.has_record && decoded.record.size == record.size && decoded.request_queue_depth == 250);
    TSW_CHECK(decoded.listen_port == 51413 && decoded.pex_id == TSW_PEX_LOCAL_EXTENSION_ID);
    TSW_CHECK(memcmp(decoded.record.pieces_root, record.pieces_root, 32) == 0);
    tsw_byte_buffer_free(&out);

    const char *stock = "d1:md11:ut_metadatai2ee1:pi6881e1:v13:qBittorrent 5e";
    TSW_CHECK(tsw_extended_handshake_decode((const uint8_t *)stock, strlen(stock), &decoded) == 0 && !decoded.has_record);
    TSW_CHECK(decoded.listen_port == 6881 && decoded.pex_id == 0);
    const char *stock_pex = "d1:md6:ut_pexi1ee1:pi70000ee";   /* port out of range: not taken */
    TSW_CHECK(tsw_extended_handshake_decode((const uint8_t *)stock_pex, strlen(stock_pex), &decoded) == 0);
    TSW_CHECK(decoded.pex_id == 1 && decoded.listen_port == 0);
    const char *short_root = "d3:tswd4:root2:ab6:sha2562:cd4:sizei5eee";
    TSW_CHECK(tsw_extended_handshake_decode((const uint8_t *)short_root, strlen(short_root), &decoded) == 0 && !decoded.has_record);
}

static void check_manifest_handshake(void) {
    uint8_t ids[2][32];
    memset(ids[0], 0x0a, 32);
    memset(ids[1], 0x0b, 32);
    tsw_byte_buffer out;
    tsw_byte_buffer_init(&out);
    TSW_CHECK(tsw_extended_handshake_encode(NULL, 0, (const uint8_t (*)[32])ids, 2, 0, &out) == 0);
    tsw_extended_handshake decoded;
    TSW_CHECK(tsw_extended_handshake_decode(out.bytes, out.length, &decoded) == 0);
    TSW_CHECK(!decoded.has_record && decoded.tsw_get_id == TSW_GET_LOCAL_EXTENSION_ID && decoded.manifest_count == 2);
    TSW_CHECK(decoded.listen_port == 0);
    TSW_CHECK(decoded.manifests[1][0] == 0x0b);
    tsw_byte_buffer_free(&out);
    const char *bad_id = "d1:md7:tsw_geti300eee";
    TSW_CHECK(tsw_extended_handshake_decode((const uint8_t *)bad_id, strlen(bad_id), &decoded) == 0 && decoded.tsw_get_id == 0);
}

static void check_tsw_get(void) {
    uint8_t manifest[40000];
    memset(manifest, 0x5a, sizeof manifest);
    tsw_get_message data = { .type = TSW_GET_DATA, .piece = 2, .total_size = sizeof manifest };
    memset(data.id, 0x77, 32);
    data.data = manifest + 2 * TSW_GET_PIECE_SIZE;
    data.data_length = sizeof manifest - 2 * TSW_GET_PIECE_SIZE;
    tsw_byte_buffer out;
    tsw_byte_buffer_init(&out);
    TSW_CHECK(tsw_get_encode(&data, &out) == 0);
    tsw_get_message decoded;
    TSW_CHECK(tsw_get_decode(out.bytes, out.length, &decoded) == 0 && decoded.type == TSW_GET_DATA && decoded.piece == 2);
    TSW_CHECK(decoded.data_length == data.data_length && decoded.id[31] == 0x77 && decoded.total_size == sizeof manifest);
    out.length = 0;
    data.data_length -= 1;                                    /* last piece one byte short */
    TSW_CHECK(tsw_get_encode(&data, &out) == 0 && tsw_get_decode(out.bytes, out.length, &decoded) != 0);
    out.length = 0;
    data.data = manifest;
    data.data_length = TSW_GET_PIECE_SIZE;
    data.piece = 3;                                           /* past the last piece */
    TSW_CHECK(tsw_get_encode(&data, &out) == 0 && tsw_get_decode(out.bytes, out.length, &decoded) != 0);
    out.length = 0;
    data.piece = 0;
    data.total_size = TSW_GET_MAX_TOTAL + 1;                  /* over 1 MiB */
    TSW_CHECK(tsw_get_encode(&data, &out) == 0 && tsw_get_decode(out.bytes, out.length, &decoded) != 0);
    out.length = 0;
    tsw_get_message request = { .type = TSW_GET_REQUEST, .piece = 1 };
    TSW_CHECK(tsw_get_encode(&request, &out) == 0 && tsw_get_decode(out.bytes, out.length, &decoded) == 0 &&
              decoded.type == TSW_GET_REQUEST && decoded.piece == 1);
    const char *bad_type = "d2:id32:01234567890123456789012345678901" "8:msg_typei3e5:piecei0ee";
    TSW_CHECK(tsw_get_decode((const uint8_t *)bad_type, strlen(bad_type), &decoded) != 0);
    tsw_byte_buffer_free(&out);
}

static void check_lookup_key(void) {
    uint8_t sha[32] = { 0 }, key[20], other[20];
    tsw_file_record_lookup_key(sha, key);
    sha[31] = 1;
    tsw_file_record_lookup_key(sha, other);
    TSW_CHECK(memcmp(key, other, 20) != 0);
}

int main(void) {
    check_handshake();
    check_round_trips();
    check_limits();
    check_extended_handshake();
    check_lookup_key();
    check_manifest_handshake();
    check_tsw_get();
    return TSW_TEST_REPORT("test_wire");
}
