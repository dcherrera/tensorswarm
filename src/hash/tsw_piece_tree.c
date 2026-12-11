/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_piece_tree.c
 * @brief Implementation of the piece tree: build bottom-up, answer hash requests with proofs.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_piece_tree.h"
#include "tsw_merkle.h"
#include "tsw_sha256.h"

#include <stdlib.h>
#include <string.h>

#define PIECE_TREE_MAX_REQUEST 512u

/* Heap index of the node at `height` above the leaves, `position` from the left. */
static size_t node_index(const tsw_piece_tree *tree, unsigned height, uint32_t position) {
    return (size_t)(tree->leaf_count >> height) - 1 + position;
}

int tsw_piece_tree_build(const uint8_t *piece_layer, uint64_t count, unsigned piece_level, tsw_piece_tree *tree) {
    memset(tree, 0, sizeof *tree);
    if (count < 2 || count > TSW_PIECE_TREE_MAX_LEAVES) return -1;
    uint32_t leaves = 2;
    unsigned height = 1;
    while (leaves < count) {
        leaves <<= 1;
        height++;
    }
    tree->nodes = malloc(((size_t)2 * leaves - 1) * 32);
    if (!tree->nodes) return -2;
    tree->leaf_count = leaves;
    tree->piece_count = (uint32_t)count;
    tree->height = height;
    uint8_t padding[32];
    tsw_merkle_padding_hash(piece_level, padding);
    for (uint32_t i = 0; i < leaves; i++)
        memcpy(tree->nodes + node_index(tree, 0, i) * 32, i < count ? piece_layer + (size_t)i * 32 : padding, 32);
    for (size_t node = (size_t)leaves - 1; node-- > 0;)
        tsw_sha256_hash_pair(tree->nodes + (2 * node + 1) * 32, tree->nodes + (2 * node + 2) * 32, tree->nodes + node * 32);
    return 0;
}

const uint8_t *tsw_piece_tree_root(const tsw_piece_tree *tree) {
    return tree->nodes;
}

static unsigned log2_of_power(uint32_t value) {
    unsigned bits = 0;
    while (value > 1) {
        value >>= 1;
        bits++;
    }
    return bits;
}

int tsw_piece_tree_answer(const tsw_piece_tree *tree, uint32_t index, uint32_t length, uint32_t proof_layers,
                          uint8_t *out, size_t capacity) {
    if (!tree->nodes || length < 2 || length > PIECE_TREE_MAX_REQUEST || (length & (length - 1)) || index % length) return -1;
    if (index >= tree->piece_count || (uint64_t)index + length > tree->leaf_count || proof_layers >= tree->height) return -1;
    unsigned subtree_height = log2_of_power(length);
    size_t uncles = proof_layers + 1 > subtree_height ? proof_layers + 1 - subtree_height : 0;
    if ((size_t)length + uncles > capacity) return -1;
    memcpy(out, tree->nodes + node_index(tree, 0, index) * 32, (size_t)length * 32);
    for (size_t i = 0; i < uncles; i++) {
        unsigned height = subtree_height + (unsigned)i;
        memcpy(out + ((size_t)length + i) * 32, tree->nodes + node_index(tree, height, (index >> height) ^ 1u) * 32, 32);
    }
    return (int)(length + uncles);
}

void tsw_piece_tree_free(tsw_piece_tree *tree) {
    free(tree->nodes);
    memset(tree, 0, sizeof *tree);
}
