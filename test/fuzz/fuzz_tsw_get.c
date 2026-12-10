/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file fuzz_tsw_get.c
 * @brief Fuzz target: `tsw_get` message bodies. An accepted data message must hold exactly its piece's bytes.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/wire/tsw_get_message.h"

#include <stdlib.h>
#include <string.h>

#define DATA "d4:data5:hello2:id32:01234567890123456789012345678901" "8:msg_typei1e5:piecei0e10:total_sizei5ee"
#define REQUEST "d2:id32:01234567890123456789012345678901" "8:msg_typei0e5:piecei3ee"
#define REJECT "d2:id32:01234567890123456789012345678901" "8:msg_typei2e5:piecei0ee"
const char *const tsw_fuzz_seeds[] = { DATA, REQUEST, REJECT };
const size_t tsw_fuzz_seed_lengths[] = { sizeof DATA - 1, sizeof REQUEST - 1, sizeof REJECT - 1 };
const size_t tsw_fuzz_seed_count = 3;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    tsw_get_message message;
    if (tsw_get_decode(data, size, &message) != 0 || message.type != TSW_GET_DATA) return 0;
    uint32_t pieces = tsw_get_piece_count(message.total_size);
    if (message.total_size == 0 || message.total_size > TSW_GET_MAX_TOTAL || message.piece >= pieces) abort();
    if (message.data_length > TSW_GET_PIECE_SIZE || message.data < data || message.data + message.data_length > data + size) abort();
    volatile uint8_t touch = message.data_length ? message.data[message.data_length - 1] : 0;
    (void)touch;
    return 0;
}
