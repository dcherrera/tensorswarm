/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_webseed_source.h
 * @brief Byte ranges from an HTTP(S) web seed (spec §7) through a `curl` child process (no TLS library linked).
 *        Bytes are unverified here; tsw_fetch checks them like peer data.
 *
 * @status None
 * @issues One curl process per range (per 4 MiB piece).
 * @todo Back off on 429/503 (spec §7).
 */

#ifndef TSW_WEBSEED_SOURCE_H
#define TSW_WEBSEED_SOURCE_H

#include <stddef.h>
#include <stdint.h>

#define TSW_WEBSEED_DEFAULT_PROTOCOLS "=https"

/**
 * Fetches [offset, offset+length) of url into buffer.
 * @param protocols curl --proto value (default "=https"; tests use "=file").
 * @return 0, or -1 when curl failed or returned a different length.
 */
int tsw_webseed_fetch_range(const char *url, const char *protocols, uint64_t offset, size_t length, uint8_t *buffer);

#endif
