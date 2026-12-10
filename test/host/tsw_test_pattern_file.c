/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_test_pattern_file.c
 * @brief Test tool: writes a pattern file of a given size (tsw_test_pattern.h).
 *        Usage: tsw_test_pattern_file <size> <path>
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_test_pattern.h"

#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: tsw_test_pattern_file <size> <path>\n");
        return 2;
    }
    uint64_t size = strtoull(argv[1], NULL, 10);
    FILE *file = fopen(argv[2], "wb");
    if (!file) {
        fprintf(stderr, "tsw_test_pattern_file: cannot create %s\n", argv[2]);
        return 1;
    }
    uint8_t buffer[65536];
    for (uint64_t offset = 0; offset < size; offset += sizeof buffer) {
        size_t length = size - offset < sizeof buffer ? (size_t)(size - offset) : sizeof buffer;
        tsw_test_pattern_fill(buffer, offset, length);
        if (fwrite(buffer, 1, length, file) != length) {
            fclose(file);
            return 1;
        }
    }
    return fclose(file) == 0 ? 0 : 1;
}
