/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_hex.h
 * @brief Lowercase hex encode/decode for hashes and ids.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_HEX_H
#define TSW_HEX_H

#include <stddef.h>
#include <stdint.h>

/** Writes 2*length lowercase hex chars plus a NUL into text (capacity >= 2*length+1). */
void tsw_hex_encode(const uint8_t *bytes, size_t length, char *text);

/** Decodes exactly 2*length hex chars (either case). @return 0, or -1 on a bad char or wrong length. */
int tsw_hex_decode(const char *text, uint8_t *bytes, size_t length);

#endif
