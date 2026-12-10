/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file fuzz_wire_message.c
 * @brief Fuzz target: peer wire messages (incremental parser over a byte stream), the BEP 3 handshake, the BEP 10
 *        extended handshake body and "host:port" endpoints.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/net/tsw_tcp_socket.h"
#include "../../src/wire/tsw_extended_handshake.h"
#include "../../src/wire/tsw_wire_message.h"

const char *const tsw_fuzz_seeds[] = {
    "\x00\x00\x00\x01\x01\x00\x00\x00\x05\x04\x00\x00\x00\x07\x00\x00\x00\x00",
    "\x00\x00\x00\x0d\x06\x00\x00\x00\x01\x00\x00\x40\x00\x00\x00\x40\x00",
    "\x00\x00\x00\x04\x14\x00" "de",
    "d1:md11:ut_metadatai2ee4:reqqi250e3:tswd4:root2:ab6:sha2562:cd4:sizei5eee",
    "d1:md7:tsw_geti1ee4:reqqi0e3:tswd9:manifestsl32:0123456789012345678901234567890132:abcdefghijabcdefghijabcdefghij01ee1:v4:test" "e",
    "\x13" "BitTorrent protocol" "\x00\x00\x00\x00\x00\x10\x00\x00" "aaaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbb",
};
const size_t tsw_fuzz_seed_lengths[] = { 18, 17, 8, 73, 127, 68 };
const size_t tsw_fuzz_seed_count = 6;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    size_t offset = 0;
    tsw_wire_message message;
    for (int i = 0; i < 64 && offset < size; i++) {
        long used = tsw_wire_parse_message(data + offset, size - offset, 16, &message);
        if (used <= 0) break;
        if (message.payload_length) {
            volatile uint8_t touch = message.payload[message.payload_length - 1];
            (void)touch;
        }
        offset += (size_t)used;
    }
    if (size >= TSW_WIRE_HANDSHAKE_SIZE) {
        tsw_wire_handshake handshake;
        tsw_wire_handshake_decode(data, &handshake);
    }
    tsw_extended_handshake extended;
    tsw_extended_handshake_decode(data, size, &extended);

    char text[256], host[100];
    uint16_t port;
    size_t length = size < sizeof text - 1 ? size : sizeof text - 1;
    for (size_t i = 0; i < length; i++) text[i] = data[i] ? (char)data[i] : 'x';
    text[length] = '\0';
    tsw_tcp_parse_endpoint(text, host, sizeof host, &port);
    return 0;
}
