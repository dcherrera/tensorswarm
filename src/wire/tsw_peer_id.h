/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_peer_id.h
 * @brief A fresh peer id per session ("-TS0001-" + 12 random bytes, spec §12).
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_PEER_ID_H
#define TSW_PEER_ID_H

#include <stddef.h>
#include <stdint.h>

#include "../crypto/tsw_random.h"   /* tsw_random_bytes */

/** @return 0, or -1. */
int tsw_peer_id_generate(uint8_t peer_id[20]);

#endif
