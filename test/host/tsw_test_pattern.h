/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_test_pattern.h
 * @brief Test-only: deterministic file contents by size, so reference torrents made once with libtorrent can be
 *        checked again later without storing the files.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_TEST_PATTERN_H
#define TSW_TEST_PATTERN_H

#include <stddef.h>
#include <stdint.h>

/* Sizes covered by the libtorrent reference torrents: around one block, one piece (4 MiB) and several pieces. */
static const uint64_t tsw_test_pattern_sizes[] = {
    1, 16383, 16384, 16385, 32768, 49153, 4194303, 4194304, 4194305, 8388608, 9437189, 13643833,
};

static inline uint8_t tsw_test_pattern_byte(uint64_t index) {
    uint64_t mixed = (index + 1) * 0x9E3779B97F4A7C15ull;
    return (uint8_t)(mixed >> 56 ^ mixed >> 23);
}

static inline void tsw_test_pattern_fill(uint8_t *buffer, uint64_t offset, size_t length) {
    for (size_t i = 0; i < length; i++) buffer[i] = tsw_test_pattern_byte(offset + i);
}

#endif
