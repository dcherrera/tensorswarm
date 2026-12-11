/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_progress.c
 * @brief Implementation of the `get --progress` lines.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tswarm_progress.h"

#include <stdio.h>

static void print_line(tswarm_progress *progress, uint64_t done) {
    if (!progress->enabled) return;
    int permille = progress->total ? (int)(done * 1000 / progress->total) : 1000;
    if (permille == progress->last_permille && done != progress->total) return;
    progress->last_permille = permille;
    printf("progress %llu %llu\n", (unsigned long long)done, (unsigned long long)progress->total);
    fflush(stdout);
}

void tswarm_progress_fetch(void *context, uint64_t verified_bytes, uint64_t size) {
    tswarm_progress *progress = context;
    uint64_t scaled = size ? (uint64_t)((double)verified_bytes / (double)size * (double)progress->file_size) : 0;
    print_line(progress, progress->done_before + scaled);
}

void tswarm_progress_file_done(tswarm_progress *progress, uint64_t file_size) {
    progress->done_before += file_size;
    print_line(progress, progress->done_before);
}
