/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file test_piece_tree.c
 * @brief Piece tree (BEP 52 hash answers with proofs): every answer that reaches the root is folded back up by an
 *        independent verifier and must give the root `tsw_merkle_root_of_layer` computes; the uncle count follows
 *        libtorrent's rule; padding leaves; every unservable request refused.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/hash/tsw_merkle.h"
#include "../../src/hash/tsw_piece_tree.h"
#include "../../src/hash/tsw_sha256.h"
#include "tsw_test_check.h"

#include <stdlib.h>
#include <string.h>

#define PIECE_LEVEL 8u

static uint8_t *make_layer(uint32_t count) {
    uint8_t *layer = malloc((size_t)count * 32);
    for (uint32_t i = 0; i < count; i++) tsw_sha256_digest(&i, sizeof i, layer + (size_t)i * 32);
    return layer;
}

/* Folds `length` hashes and their uncles up to the root, the way a client checks them. */
static void fold_to_root(const uint8_t *hashes, uint32_t index, uint32_t length, size_t uncles, uint8_t root[32]) {
    uint8_t level[512 * 32];
    memcpy(level, hashes, (size_t)length * 32);
    unsigned height = 0;
    for (uint32_t width = length; width > 1; width /= 2, height++)
        for (uint32_t i = 0; i < width / 2; i++) tsw_sha256_hash_pair(level + 2 * i * 32, level + (2 * i + 1) * 32, level + i * 32);
    for (size_t i = 0; i < uncles; i++, height++) {
        const uint8_t *uncle = hashes + ((size_t)length + i) * 32;
        if ((index >> height) & 1) tsw_sha256_hash_pair(uncle, level, level);
        else tsw_sha256_hash_pair(level, uncle, level);
    }
    memcpy(root, level, 32);
}

/* A request with proofs up to the root: the right number of hashes, folding back to the layer's root. */
static void check_proof_to_root(uint32_t count, uint32_t index, uint32_t length) {
    uint8_t *layer = make_layer(count), expected[32], folded[32];
    static uint8_t out[(512 + 64) * 32];
    tsw_piece_tree tree;
    TSW_CHECK(tsw_piece_tree_build(layer, count, PIECE_LEVEL, &tree) == 0);
    TSW_CHECK(tsw_merkle_root_of_layer(layer, count, PIECE_LEVEL, expected) == 0);
    TSW_CHECK(memcmp(tsw_piece_tree_root(&tree), expected, 32) == 0);
    unsigned subtree = 0;
    while ((1u << subtree) < length) subtree++;
    uint32_t proof_layers = tree.height - 1;
    int written = tsw_piece_tree_answer(&tree, index, length, proof_layers, out, sizeof out / 32);
    size_t uncles = proof_layers + 1 - subtree;   /* libtorrent: proof_layers - log2(count) + 1 */
    TSW_CHECK(written == (int)(length + uncles));
    if (written == (int)(length + uncles)) {
        fold_to_root(out, index, length, uncles, folded);
        TSW_CHECK(memcmp(folded, expected, 32) == 0);
        uint8_t padding[32];
        tsw_merkle_padding_hash(PIECE_LEVEL, padding);
        if (index + length > count) TSW_CHECK(memcmp(out + ((size_t)length - 1) * 32, padding, 32) == 0);
        out[(size_t)length * 32] ^= uncles ? 1 : 0;   /* a damaged uncle no longer folds to the root */
        fold_to_root(out, index, length, uncles, folded);
        if (uncles) TSW_CHECK(memcmp(folded, expected, 32) != 0);
    }
    tsw_piece_tree_free(&tree);
    free(layer);
}

static void check_refusals(void) {
    uint8_t *layer = make_layer(600);
    static uint8_t out[(512 + 64) * 32];
    tsw_piece_tree tree;
    TSW_CHECK(tsw_piece_tree_build(layer, 1, PIECE_LEVEL, &tree) == -1);   /* one piece: no layer, no tree */
    TSW_CHECK(tsw_piece_tree_build(layer, 600, PIECE_LEVEL, &tree) == 0 && tree.leaf_count == 1024 && tree.height == 10);
    size_t room = sizeof out / 32;
    TSW_CHECK(tsw_piece_tree_answer(&tree, 0, 512, 10, out, room) == -1);    /* proof above the root */
    TSW_CHECK(tsw_piece_tree_answer(&tree, 0, 512, 9, out, room) == 513);
    TSW_CHECK(tsw_piece_tree_answer(&tree, 0, 512, 8, out, room) == 512);    /* proofs inside the range: omitted */
    TSW_CHECK(tsw_piece_tree_answer(&tree, 0, 512, 0, out, room) == 512);
    TSW_CHECK(tsw_piece_tree_answer(&tree, 256, 512, 0, out, room) == -1);   /* index not a multiple of length */
    TSW_CHECK(tsw_piece_tree_answer(&tree, 0, 1024, 0, out, room) == -1);    /* over 512 */
    TSW_CHECK(tsw_piece_tree_answer(&tree, 0, 384, 0, out, room) == -1);     /* not a power of two */
    TSW_CHECK(tsw_piece_tree_answer(&tree, 0, 1, 0, out, room) == -1);       /* under 2 */
    TSW_CHECK(tsw_piece_tree_answer(&tree, 608, 32, 0, out, room) == -1);    /* only padding */
    TSW_CHECK(tsw_piece_tree_answer(&tree, 512, 512, 9, out, 512) == -1);    /* no room for the uncle */
    TSW_CHECK(tsw_piece_tree_answer(&tree, 512, 512, 9, out, 513) == 513);
    tsw_piece_tree_free(&tree);
    TSW_CHECK(tsw_piece_tree_answer(&tree, 0, 2, 0, out, room) == -1);       /* freed */
    free(layer);
}

int main(void) {
    check_proof_to_root(2, 0, 2);
    check_proof_to_root(3, 0, 4);       /* libtorrent asks this for a 3-piece file: no uncles */
    check_proof_to_root(6, 0, 8);
    check_proof_to_root(600, 0, 512);   /* > 512 pieces: one uncle */
    check_proof_to_root(600, 512, 512);
    check_proof_to_root(5000, 4096, 512);
    check_proof_to_root(5000, 4998, 2); /* the smallest range: an uncle for every layer above it */
    check_refusals();
    return TSW_TEST_REPORT("test_piece_tree");
}
