/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file test_merkle.c
 * @brief BEP 52 Merkle tree: hand-built small trees, streaming builder vs in-memory reduction, piece layers,
 *        piece hashes and tamper detection. (The independent openssl reference is test_merkle_reference.sh.)
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/hash/tsw_merkle.h"
#include "../../src/hash/tsw_sha256.h"
#include "tsw_test_check.h"

#include <stdlib.h>
#include <string.h>

#define PIECE_4MIB (4u * 1024u * 1024u)

static void fill_pseudo_random(uint8_t *bytes, size_t length, uint64_t seed) {
    uint64_t state = seed * 0x9e3779b97f4a7c15ull + 1;
    for (size_t i = 0; i < length; i++) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        bytes[i] = (uint8_t)state;
    }
}

/* Feeds the builder in irregular chunk sizes so block boundaries fall mid-update. */
static int build_streaming(const uint8_t *data, size_t length, uint64_t piece_length, uint8_t root[32],
                           tsw_merkle_builder *builder) {
    tsw_merkle_builder_init(builder, piece_length);
    size_t offset = 0, step = 1;
    while (offset < length) {
        size_t take = length - offset < step ? length - offset : step;
        tsw_merkle_builder_update(builder, data + offset, take);
        offset += take;
        step = step * 3 + 7;
        if (step > 3000000) step = 1;
    }
    return tsw_merkle_builder_finish(builder, root);
}

static void check_hand_built_trees(void) {
    uint8_t data[3 * TSW_MERKLE_BLOCK_SIZE], root[32], leaf[3][32], zero[32] = { 0 }, left[32], right[32], expected[32];
    fill_pseudo_random(data, sizeof data, 1);
    for (int i = 0; i < 3; i++) tsw_sha256_digest(data + i * TSW_MERKLE_BLOCK_SIZE, TSW_MERKLE_BLOCK_SIZE, leaf[i]);
    tsw_merkle_builder *builder = malloc(sizeof *builder);

    TSW_CHECK(build_streaming(data, 100, PIECE_4MIB, root, builder) == 0);
    tsw_sha256_digest(data, 100, expected);
    TSW_CHECK(memcmp(root, expected, 32) == 0);
    tsw_merkle_builder_free(builder);

    TSW_CHECK(build_streaming(data, 2 * TSW_MERKLE_BLOCK_SIZE, PIECE_4MIB, root, builder) == 0);
    tsw_sha256_hash_pair(leaf[0], leaf[1], expected);
    TSW_CHECK(memcmp(root, expected, 32) == 0);
    tsw_merkle_builder_free(builder);

    TSW_CHECK(build_streaming(data, 3 * TSW_MERKLE_BLOCK_SIZE, PIECE_4MIB, root, builder) == 0);
    tsw_sha256_hash_pair(leaf[0], leaf[1], left);
    tsw_sha256_hash_pair(leaf[2], zero, right);
    tsw_sha256_hash_pair(left, right, expected);
    TSW_CHECK(memcmp(root, expected, 32) == 0);
    tsw_merkle_builder_free(builder);

    TSW_CHECK(build_streaming(data, 0, PIECE_4MIB, root, builder) == -1);
    tsw_merkle_builder_free(builder);
    free(builder);
}

static void check_one_size(const uint8_t *data, size_t length, uint64_t piece_length) {
    tsw_merkle_builder *builder = malloc(sizeof *builder);
    uint8_t streamed_root[32], reduced_root[32];
    TSW_CHECK(build_streaming(data, length, piece_length, streamed_root, builder) == 0);
    TSW_CHECK(tsw_merkle_root_of_small_file(data, length, reduced_root) == 0);
    TSW_CHECK(memcmp(streamed_root, reduced_root, 32) == 0);

    size_t expected_pieces = length > piece_length ? (length + piece_length - 1) / piece_length : 0;
    TSW_CHECK(builder->piece_layer_count == expected_pieces);
    if (expected_pieces > 0) {
        TSW_CHECK(tsw_merkle_piece_layer_matches_root(builder->piece_layer, expected_pieces, length, piece_length,
                                                      streamed_root));
        for (size_t piece = 0; piece < expected_pieces; piece++) {
            size_t offset = piece * piece_length;
            size_t piece_bytes = length - offset < piece_length ? length - offset : piece_length;
            uint8_t hash[32];
            TSW_CHECK(tsw_merkle_piece_hash(data + offset, piece_bytes, piece_length, hash) == 0);
            TSW_CHECK(memcmp(hash, builder->piece_layer + piece * 32, 32) == 0);
        }
        builder->piece_layer[5] ^= 1;
        TSW_CHECK(!tsw_merkle_piece_layer_matches_root(builder->piece_layer, expected_pieces, length, piece_length,
                                                       streamed_root));
        TSW_CHECK(!tsw_merkle_piece_layer_matches_root(builder->piece_layer, expected_pieces - 1, length,
                                                       piece_length, streamed_root));
    }
    tsw_merkle_builder_free(builder);
    free(builder);
}

static void check_tampered_piece(const uint8_t *data, size_t length) {
    uint8_t original[32], tampered[32];
    uint8_t *copy = malloc(length);
    memcpy(copy, data, length);
    tsw_merkle_piece_hash(copy, PIECE_4MIB, PIECE_4MIB, original);
    copy[PIECE_4MIB - 1] ^= 0x80;
    tsw_merkle_piece_hash(copy, PIECE_4MIB, PIECE_4MIB, tampered);
    TSW_CHECK(memcmp(original, tampered, 32) != 0);
    free(copy);
}

int main(void) {
    check_hand_built_trees();

    const size_t sizes[] = { 1, 100, 16383, 16384, 16385, 49157, PIECE_4MIB, PIECE_4MIB + 1,
                             9u * 1024u * 1024u + 123, 16u * 1024u * 1024u };
    size_t largest = 16u * 1024u * 1024u;
    uint8_t *data = malloc(largest);
    fill_pseudo_random(data, largest, 7);
    for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        check_one_size(data, sizes[i], PIECE_4MIB);
        check_one_size(data, sizes[i], TSW_MERKLE_BLOCK_SIZE);
        check_one_size(data, sizes[i], 4 * TSW_MERKLE_BLOCK_SIZE);
    }
    check_tampered_piece(data, PIECE_4MIB);

    tsw_merkle_builder builder;
    TSW_CHECK(tsw_merkle_builder_init(&builder, 3 * TSW_MERKLE_BLOCK_SIZE) == -1);
    TSW_CHECK(tsw_merkle_builder_init(&builder, 8192) == -1);
    free(data);
    return TSW_TEST_REPORT("test_merkle");
}
