/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_piece_tree.h
 * @brief The Merkle tree above a file's piece layer (BEP 52), kept whole so a seeder can answer `hash request`s that
 *        ask for proof layers: the requested piece hashes, then one uncle hash per proof layer above the subtree they
 *        span (the layers inside it are omitted but counted, as libtorrent reads them). A stock client starting from
 *        a magnet knows only the root and asks for these proofs.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_PIECE_TREE_H
#define TSW_PIECE_TREE_H

#include <stddef.h>
#include <stdint.h>

#define TSW_PIECE_TREE_MAX_LEAVES (1u << 26)   /* 2^26 pieces of 4 MiB = 256 TiB: above any file we accept */

typedef struct {
    uint8_t *nodes;          /* 2 * leaf_count - 1 hashes, heap order: node i has children 2i+1 and 2i+2 */
    uint32_t leaf_count;     /* piece count padded to a power of two (≥ 2) */
    uint32_t piece_count;    /* real pieces; leaves past it hold the padding hash */
    unsigned height;         /* log2(leaf_count): layers above the piece layer */
} tsw_piece_tree;

/**
 * Builds the tree from a piece layer of count ≥ 2 hashes at tree level piece_level (log2 of blocks per piece).
 * @return 0, -1 for a bad count, -2 out of memory.
 */
int tsw_piece_tree_build(const uint8_t *piece_layer, uint64_t count, unsigned piece_level, tsw_piece_tree *tree);

/** The root (node 0). */
const uint8_t *tsw_piece_tree_root(const tsw_piece_tree *tree);

/**
 * Hashes for a request at the piece layer: `length` hashes from `index` (padding included), then
 * max(0, proof_layers - log2(length) + 1) uncles from the lowest layer up. Servable only when length is a power of
 * two in [2, 512], index is a multiple of it, index < piece_count, index + length ≤ leaf_count and
 * proof_layers < height. @param out room for capacity hashes. @return hashes written, or -1 when not servable.
 */
int tsw_piece_tree_answer(const tsw_piece_tree *tree, uint32_t index, uint32_t length, uint32_t proof_layers,
                          uint8_t *out, size_t capacity);

void tsw_piece_tree_free(tsw_piece_tree *tree);

#endif
