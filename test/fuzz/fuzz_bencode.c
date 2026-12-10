/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file fuzz_bencode.c
 * @brief Fuzz target: strict bencode decoder, dict lookup and child walk over arbitrary bytes.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/bencode/tsw_bencode.h"

#include <string.h>

const char *const tsw_fuzz_seeds[] = {
    "d3:bar4:spam3:fooi42ee", "li1ei-2e4:spamle0:e", "d1:ad1:bld1:ci3eeeee", "i9223372036854775807e",
    "d4:infod9:file treed64:abcdd0:d6:lengthi5e11:pieces root32:01234567890123456789012345678901eeeee",
};
const size_t tsw_fuzz_seed_lengths[] = { 22, 19, 20, 21, 96 };
const size_t tsw_fuzz_seed_count = 5;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    tsw_bencode_node nodes[128];
    tsw_bencode_document document = { nodes, 128, 0 };
    if (tsw_bencode_decode(data, size, &document) != 0) return 0;
    for (size_t i = 0; i < document.node_count; i++) {
        if (nodes[i].type == TSW_BENCODE_DICT) {
            tsw_bencode_dict_find(&document, i, "info");
            tsw_bencode_dict_find(&document, i, "");
        }
        if (nodes[i].type == TSW_BENCODE_LIST || nodes[i].type == TSW_BENCODE_DICT)
            for (size_t c = 0; c <= nodes[i].child_count; c++) tsw_bencode_child(&document, i, c);
        if (nodes[i].type == TSW_BENCODE_STRING && nodes[i].string_length) {
            volatile uint8_t touch = nodes[i].string[nodes[i].string_length - 1];
            (void)touch;
        }
    }
    return 0;
}
