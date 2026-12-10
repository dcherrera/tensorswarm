/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_fetch_resume.c
 * @brief Implementation of the resume state file: "TSWPART1", sha256, size (u64 LE), then one byte per piece.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_fetch_resume.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RESUME_MAGIC "TSWPART1"

static void encode_size(uint64_t size, uint8_t out[8]) {
    for (int i = 0; i < 8; i++) out[i] = (uint8_t)(size >> (8 * i));
}

long tsw_fetch_resume_load(const char *state_path, const uint8_t sha256[32], uint64_t size, uint8_t *done, uint64_t piece_count) {
    FILE *file = fopen(state_path, "rb");
    if (!file) return -1;
    uint8_t header[8 + 32 + 8], expected_size[8];
    encode_size(size, expected_size);
    long marked = -1;
    if (fread(header, 1, sizeof header, file) == sizeof header && memcmp(header, RESUME_MAGIC, 8) == 0 &&
        memcmp(header + 8, sha256, 32) == 0 && memcmp(header + 40, expected_size, 8) == 0 &&
        fread(done, 1, (size_t)piece_count, file) == piece_count) {
        marked = 0;
        for (uint64_t piece = 0; piece < piece_count; piece++) {
            done[piece] = done[piece] ? 1 : 0;
            marked += done[piece];
        }
    }
    fclose(file);
    if (marked < 0) memset(done, 0, (size_t)piece_count);
    return marked;
}

int tsw_fetch_resume_save(const char *state_path, const uint8_t sha256[32], uint64_t size, const uint8_t *done,
                          uint64_t piece_count) {
    char temporary[4096];
    if (snprintf(temporary, sizeof temporary, "%s.tmp", state_path) >= (int)sizeof temporary) return -1;
    FILE *file = fopen(temporary, "wb");
    if (!file) return -1;
    uint8_t size_bytes[8];
    encode_size(size, size_bytes);
    int ok = fwrite(RESUME_MAGIC, 1, 8, file) == 8 && fwrite(sha256, 1, 32, file) == 32 &&
             fwrite(size_bytes, 1, 8, file) == 8 && fwrite(done, 1, (size_t)piece_count, file) == piece_count;
    if (fclose(file) != 0) ok = 0;
    if (!ok || rename(temporary, state_path) != 0) {
        remove(temporary);
        return -1;
    }
    return 0;
}
