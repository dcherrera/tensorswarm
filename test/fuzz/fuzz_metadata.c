/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file fuzz_metadata.c
 * @brief Fuzz target: BEP 9 `ut_metadata` message bodies and the extended handshake's BEP 9 fields. An accepted data
 *        message must hold exactly its piece's bytes, inside the input; re-encoding it must decode the same.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/wire/tsw_extended_handshake.h"
#include "../../src/wire/tsw_metadata_message.h"

#include <stdlib.h>
#include <string.h>

#define DATA "d8:msg_typei1e5:piecei0e10:total_sizei5eehello"
#define REQUEST "d8:msg_typei0e5:piecei0ee"
#define REJECT "d5:piecei0e8:msg_typei2ee"
#define HANDSHAKE "d1:md11:ut_metadatai3ee13:metadata_sizei214ee"
const char *const tsw_fuzz_seeds[] = { DATA, REQUEST, REJECT, HANDSHAKE };
const size_t tsw_fuzz_seed_lengths[] = { sizeof DATA - 1, sizeof REQUEST - 1, sizeof REJECT - 1, sizeof HANDSHAKE - 1 };
const size_t tsw_fuzz_seed_count = 4;

static void check_round_trip(const tsw_metadata_message *message) {
    tsw_byte_buffer out;
    tsw_byte_buffer_init(&out);
    tsw_metadata_message again;
    if (tsw_metadata_encode(message, &out) != 0 || tsw_metadata_decode(out.bytes, out.length, &again) != 0) abort();
    if (again.type != message->type || again.piece != message->piece || again.data_length != message->data_length) abort();
    if (message->data_length && memcmp(again.data, message->data, message->data_length) != 0) abort();
    tsw_byte_buffer_free(&out);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    tsw_extended_handshake handshake;
    if (tsw_extended_handshake_decode(data, size, &handshake) == 0 && handshake.metadata_size > TSW_METADATA_MAX_SIZE) abort();
    tsw_metadata_message message;
    if (tsw_metadata_decode(data, size, &message) != 0) return 0;
    if (message.type == TSW_METADATA_DATA) {
        uint32_t pieces = tsw_metadata_piece_count(message.total_size);
        if (message.total_size == 0 || message.total_size > TSW_METADATA_MAX_SIZE || message.piece >= pieces) abort();
        if (message.data_length > TSW_METADATA_PIECE_SIZE || message.data < data || message.data + message.data_length != data + size)
            abort();
    }
    check_round_trip(&message);
    return 0;
}
