/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_merkle.h
 * @brief BEP 52 per-file Merkle tree: SHA-256 over 16 KiB blocks, zero leaf hashes past end of file.
 *        A streaming builder computes the root (pieces root) and the piece layer in one pass with
 *        O(log n) memory beyond the piece layer itself; helpers verify a piece and a piece layer.
 *
 * @status None
 * @issues None
 * @todo Block-level proofs (hash request with base layer 0) for 16 KiB verification.
 */

#ifndef TSW_MERKLE_H
#define TSW_MERKLE_H

#include <stddef.h>
#include <stdint.h>

#define TSW_MERKLE_BLOCK_SIZE  16384u
#define TSW_MERKLE_HASH_SIZE   32u
#define TSW_MERKLE_MAX_LEVELS  64

typedef struct {
    uint8_t  pending_hash[TSW_MERKLE_MAX_LEVELS][TSW_MERKLE_HASH_SIZE]; /* left subtree waiting for its sibling */
    uint8_t  pending_valid[TSW_MERKLE_MAX_LEVELS];
    uint8_t  block_buffer[TSW_MERKLE_BLOCK_SIZE];
    size_t   block_used;
    uint64_t leaf_count;
    unsigned piece_level;          /* tree level of one piece: log2(piece_length / 16 KiB) */
    uint8_t *piece_layer;          /* growable array of piece hashes (owned) */
    size_t   piece_layer_count;
    size_t   piece_layer_capacity;
    int      out_of_memory;
} tsw_merkle_builder;

/** Hash of an all-zero-leaf subtree at a level (level 0 = a zero leaf hash). */
void tsw_merkle_padding_hash(unsigned level, uint8_t hash[TSW_MERKLE_HASH_SIZE]);

/** @param piece_length power of two >= 16 KiB. @return 0, or -1 if piece_length is invalid. */
int  tsw_merkle_builder_init(tsw_merkle_builder *builder, uint64_t piece_length);
void tsw_merkle_builder_update(tsw_merkle_builder *builder, const void *data, size_t length);

/**
 * Finishes the tree. Writes the root; the piece layer stays in the builder (count 0 when the file is
 * one piece or smaller, as BEP 52 omits it). @return 0, -1 for an empty file (no root), -2 out of memory.
 */
int  tsw_merkle_builder_finish(tsw_merkle_builder *builder, uint8_t root[TSW_MERKLE_HASH_SIZE]);
void tsw_merkle_builder_free(tsw_merkle_builder *builder);

/**
 * Root of a layer of hashes at `level`, zero-padded to the next power of two.
 * @return 0, or -1 for count 0.
 */
int tsw_merkle_root_of_layer(const uint8_t *hashes, size_t count, unsigned level, uint8_t root[TSW_MERKLE_HASH_SIZE]);

/**
 * Checks a piece layer against a file's root: count must match the file size and the layer must hash to the root.
 * @return 1 valid, 0 invalid.
 */
int tsw_merkle_piece_layer_matches_root(const uint8_t *piece_layer, size_t count, uint64_t file_size,
                                        uint64_t piece_length, const uint8_t root[TSW_MERKLE_HASH_SIZE]);

/**
 * Hash of one piece's data (the last piece may be short), zero-padded to a full piece subtree; compare with the
 * piece layer entry. @return 0, or -1 for a bad piece_length or length > piece_length.
 */
int tsw_merkle_piece_hash(const void *data, size_t length, uint64_t piece_length, uint8_t hash[TSW_MERKLE_HASH_SIZE]);

/**
 * Root of a whole file of at most 16 MiB held in memory (a file of one piece or less is checked against its root
 * directly, since it has no piece layer). @return 0, or -1 for length 0 or > 16 MiB.
 */
int tsw_merkle_root_of_small_file(const void *data, size_t length, uint8_t root[TSW_MERKLE_HASH_SIZE]);

#endif
