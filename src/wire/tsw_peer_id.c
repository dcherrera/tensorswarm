/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_peer_id.c
 * @brief Implementation of peer id generation.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_peer_id.h"

#include <string.h>

int tsw_peer_id_generate(uint8_t peer_id[20]) {
    memcpy(peer_id, "-TS0001-", 8);
    return tsw_random_bytes(peer_id + 8, 12);
}
