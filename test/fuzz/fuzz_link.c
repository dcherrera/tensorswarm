/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file fuzz_link.c
 * @brief Fuzz target: link parsing (tswarm:f/m/k and magnet). Accepted web seeds must be https, values printable.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/manifest/tsw_link.h"

#include <stdlib.h>
#include <string.h>

#define H "f47f71177f32bcd101b7573ec9171e6a57f4f4d31148d38e382306f42996874b"
const char *const tsw_fuzz_seeds[] = {
    "tswarm:f/" H "?s=1503300328&r=" H "&w=https%3A%2F%2Fhf.co%2Fx&p=1.2.3.4:6881",
    "tswarm:m/" H "?s=1376&p=[::1]:7000",
    "tswarm:k/" H "/qwen%2Dlatest",
    "magnet:?xt=urn:btmh:1220" H "&dn=a+b%20c&xl=99&ws=https://x/y&x.pe=h:1",
};
const size_t tsw_fuzz_seed_lengths[] = { 194, 93, 87, 129 };   /* strlen of each seed */
const size_t tsw_fuzz_seed_count = 4;

static tsw_link parsed;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char text[TSW_LINK_MAX_LENGTH + 2];
    if (size > TSW_LINK_MAX_LENGTH + 1) size = TSW_LINK_MAX_LENGTH + 1;
    memcpy(text, data, size);
    text[size] = '\0';
    if (tsw_link_parse(text, &parsed) != 0) return 0;
    for (int i = 0; i < parsed.web_count; i++)
        if (strncmp(parsed.web[i], "https://", 8) != 0) abort();
    for (int i = 0; i < parsed.peer_count; i++)
        for (const char *c = parsed.peers[i]; *c; c++)
            if ((unsigned char)*c < 0x21 || (unsigned char)*c > 0x7e) abort();
    return 0;
}
