/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_merkle.c
 * @brief Implementation of the BEP 52 per-file Merkle tree (streaming root + piece layer, layer and piece checks).
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_merkle.h"
#include "tsw_sha256.h"

#include <stdlib.h>
#include <string.h>

#define TSW_MERKLE_MAX_PIECE_LENGTH (16u * 1024u * 1024u)

void tsw_merkle_padding_hash(unsigned level, uint8_t hash[TSW_MERKLE_HASH_SIZE]) {
    memset(hash, 0, TSW_MERKLE_HASH_SIZE);
    for (unsigned i = 0; i < level; i++) tsw_sha256_hash_pair(hash, hash, hash);
}

static int piece_level_for_length(uint64_t piece_length, unsigned *level) {
    if (piece_length < TSW_MERKLE_BLOCK_SIZE || piece_length > TSW_MERKLE_MAX_PIECE_LENGTH) return -1;
    if (piece_length & (piece_length - 1)) return -1;
    unsigned found = 0;
    while (((uint64_t)TSW_MERKLE_BLOCK_SIZE << found) < piece_length) found++;
    *level = found;
    return 0;
}

int tsw_merkle_builder_init(tsw_merkle_builder *builder, uint64_t piece_length) {
    memset(builder, 0, sizeof *builder);
    return piece_level_for_length(piece_length, &builder->piece_level);
}

static void append_piece_hash(tsw_merkle_builder *builder, const uint8_t hash[TSW_MERKLE_HASH_SIZE]) {
    if (builder->piece_layer_count == builder->piece_layer_capacity) {
        size_t grown = builder->piece_layer_capacity ? builder->piece_layer_capacity * 2 : 256;
        uint8_t *bigger = realloc(builder->piece_layer, grown * TSW_MERKLE_HASH_SIZE);
        if (!bigger) {
            builder->out_of_memory = 1;
            return;
        }
        builder->piece_layer = bigger;
        builder->piece_layer_capacity = grown;
    }
    memcpy(builder->piece_layer + builder->piece_layer_count * TSW_MERKLE_HASH_SIZE, hash, TSW_MERKLE_HASH_SIZE);
    builder->piece_layer_count++;
}

/* Adds a complete subtree at `level`, merging with waiting left siblings like a binary counter. */
static void push_subtree(tsw_merkle_builder *builder, const uint8_t subtree_hash[TSW_MERKLE_HASH_SIZE], unsigned level) {
    uint8_t hash[TSW_MERKLE_HASH_SIZE];
    memcpy(hash, subtree_hash, sizeof hash);
    for (;;) {
        if (level == builder->piece_level) append_piece_hash(builder, hash);
        if (!builder->pending_valid[level]) break;
        tsw_sha256_hash_pair(builder->pending_hash[level], hash, hash);
        builder->pending_valid[level] = 0;
        level++;
    }
    memcpy(builder->pending_hash[level], hash, sizeof hash);
    builder->pending_valid[level] = 1;
}

static void push_leaf_for_buffered_block(tsw_merkle_builder *builder) {
    uint8_t leaf[TSW_MERKLE_HASH_SIZE];
    tsw_sha256_digest(builder->block_buffer, builder->block_used, leaf);
    builder->block_used = 0;
    builder->leaf_count++;
    push_subtree(builder, leaf, 0);
}

void tsw_merkle_builder_update(tsw_merkle_builder *builder, const void *data, size_t length) {
    const uint8_t *bytes = data;
    while (length > 0) {
        size_t take = TSW_MERKLE_BLOCK_SIZE - builder->block_used;
        if (take > length) take = length;
        memcpy(builder->block_buffer + builder->block_used, bytes, take);
        builder->block_used += take;
        bytes += take;
        length -= take;
        if (builder->block_used == TSW_MERKLE_BLOCK_SIZE) push_leaf_for_buffered_block(builder);
    }
}

static unsigned levels_to_power_of_two(uint64_t count) {
    unsigned levels = 0;
    while (((uint64_t)1 << levels) < count) levels++;
    return levels;
}

int tsw_merkle_builder_finish(tsw_merkle_builder *builder, uint8_t root[TSW_MERKLE_HASH_SIZE]) {
    if (builder->block_used > 0) push_leaf_for_buffered_block(builder);
    if (builder->leaf_count == 0) return -1;

    /* Close the tree: pad every waiting left subtree with an all-zero right sibling, lowest level first. */
    unsigned top_level = levels_to_power_of_two(builder->leaf_count);
    uint8_t carry[TSW_MERKLE_HASH_SIZE], padding[TSW_MERKLE_HASH_SIZE];
    int carry_valid = 0;
    for (unsigned level = 0; level < top_level; level++) {
        if (!builder->pending_valid[level] && !carry_valid) continue;
        tsw_merkle_padding_hash(level, padding);
        if (builder->pending_valid[level] && carry_valid) tsw_sha256_hash_pair(builder->pending_hash[level], carry, carry);
        else if (builder->pending_valid[level]) tsw_sha256_hash_pair(builder->pending_hash[level], padding, carry);
        else tsw_sha256_hash_pair(carry, padding, carry);
        carry_valid = 1;
        if (level + 1 == builder->piece_level) append_piece_hash(builder, carry);
    }
    memcpy(root, carry_valid ? carry : builder->pending_hash[top_level], TSW_MERKLE_HASH_SIZE);

    if (builder->leaf_count <= ((uint64_t)1 << builder->piece_level)) builder->piece_layer_count = 0;
    return builder->out_of_memory ? -2 : 0;
}

void tsw_merkle_builder_free(tsw_merkle_builder *builder) {
    free(builder->piece_layer);
    builder->piece_layer = NULL;
    builder->piece_layer_count = builder->piece_layer_capacity = 0;
}

/* In place: reduces `count` hashes at `level` pairwise (missing right sibling = padding) to one. Returns its level. */
static unsigned reduce_hashes_in_place(uint8_t *hashes, size_t count, unsigned level) {
    uint8_t padding[TSW_MERKLE_HASH_SIZE];
    while (count > 1) {
        tsw_merkle_padding_hash(level, padding);
        size_t parents = (count + 1) / 2;
        for (size_t i = 0; i < parents; i++) {
            const uint8_t *right = (2 * i + 1 < count) ? hashes + (2 * i + 1) * TSW_MERKLE_HASH_SIZE : padding;
            tsw_sha256_hash_pair(hashes + 2 * i * TSW_MERKLE_HASH_SIZE, right, hashes + i * TSW_MERKLE_HASH_SIZE);
        }
        count = parents;
        level++;
    }
    return level;
}

int tsw_merkle_root_of_layer(const uint8_t *hashes, size_t count, unsigned level, uint8_t root[TSW_MERKLE_HASH_SIZE]) {
    if (count == 0) return -1;
    uint8_t *work = malloc(count * TSW_MERKLE_HASH_SIZE);
    if (!work) return -1;
    memcpy(work, hashes, count * TSW_MERKLE_HASH_SIZE);
    reduce_hashes_in_place(work, count, level);
    memcpy(root, work, TSW_MERKLE_HASH_SIZE);
    free(work);
    return 0;
}

int tsw_merkle_piece_layer_matches_root(const uint8_t *piece_layer, size_t count, uint64_t file_size,
                                        uint64_t piece_length, const uint8_t root[TSW_MERKLE_HASH_SIZE]) {
    unsigned piece_level;
    if (piece_level_for_length(piece_length, &piece_level) != 0) return 0;
    if (file_size <= piece_length) return 0;
    if (count != (file_size + piece_length - 1) / piece_length) return 0;
    uint8_t computed[TSW_MERKLE_HASH_SIZE];
    if (tsw_merkle_root_of_layer(piece_layer, count, piece_level, computed) != 0) return 0;
    return memcmp(computed, root, TSW_MERKLE_HASH_SIZE) == 0;
}

/* Root of a buffer's blocks, extended with padding up to at least `minimum_level`. */
static void subtree_root_of_buffer(const void *data, size_t length, unsigned minimum_level, uint8_t hash[TSW_MERKLE_HASH_SIZE]) {
    const uint8_t *bytes = data;
    size_t block_count = length ? (length + TSW_MERKLE_BLOCK_SIZE - 1) / TSW_MERKLE_BLOCK_SIZE : 1;
    uint8_t leaves[(TSW_MERKLE_MAX_PIECE_LENGTH / TSW_MERKLE_BLOCK_SIZE) * TSW_MERKLE_HASH_SIZE];
    for (size_t i = 0; i < block_count; i++) {
        size_t offset = i * TSW_MERKLE_BLOCK_SIZE;
        size_t this_length = length - offset < TSW_MERKLE_BLOCK_SIZE ? length - offset : TSW_MERKLE_BLOCK_SIZE;
        tsw_sha256_digest(bytes + offset, this_length, leaves + i * TSW_MERKLE_HASH_SIZE);
    }
    unsigned level = reduce_hashes_in_place(leaves, block_count, 0);
    memcpy(hash, leaves, TSW_MERKLE_HASH_SIZE);
    uint8_t padding[TSW_MERKLE_HASH_SIZE];
    for (; level < minimum_level; level++) {
        tsw_merkle_padding_hash(level, padding);
        tsw_sha256_hash_pair(hash, padding, hash);
    }
}

int tsw_merkle_piece_hash(const void *data, size_t length, uint64_t piece_length, uint8_t hash[TSW_MERKLE_HASH_SIZE]) {
    unsigned piece_level;
    if (piece_level_for_length(piece_length, &piece_level) != 0 || length > piece_length) return -1;
    subtree_root_of_buffer(data, length, piece_level, hash);
    return 0;
}

int tsw_merkle_root_of_small_file(const void *data, size_t length, uint8_t root[TSW_MERKLE_HASH_SIZE]) {
    if (length == 0 || length > TSW_MERKLE_MAX_PIECE_LENGTH) return -1;
    subtree_root_of_buffer(data, length, 0, root);
    return 0;
}
