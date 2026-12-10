/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_peer_id.c
 * @brief Implementation of OS random bytes (/dev/urandom) and peer id generation.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_peer_id.h"

#include <stdio.h>
#include <string.h>

int tsw_random_bytes(void *bytes, size_t length) {
    FILE *source = fopen("/dev/urandom", "rb");
    if (!source) return -1;
    size_t got = fread(bytes, 1, length, source);
    fclose(source);
    return got == length ? 0 : -1;
}

int tsw_peer_id_generate(uint8_t peer_id[20]) {
    memcpy(peer_id, "-TS0001-", 8);
    return tsw_random_bytes(peer_id + 8, 12);
}
