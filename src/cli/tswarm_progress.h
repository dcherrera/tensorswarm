/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_progress.h
 * @brief `get --progress`: machine-readable `progress <verified bytes> <total bytes>` lines on stdout, one per
 *        thousandth of the total (tswarmd reads them from its download children).
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSWARM_PROGRESS_H
#define TSWARM_PROGRESS_H

#include <stdint.h>

typedef struct {
    int      enabled;
    uint64_t total;            /* bytes of the whole download (every file) */
    uint64_t done_before;      /* bytes of files already in place */
    uint64_t file_size;        /* the original size of the file being fetched */
    int      last_permille;
} tswarm_progress;

/** A tsw_fetch_request progress callback (context: tswarm_progress); scales a form's bytes to file_size. */
void tswarm_progress_fetch(void *context, uint64_t verified_bytes, uint64_t size);

/** Counts a file as done (fetched, in place already, or empty) and prints the line. */
void tswarm_progress_file_done(tswarm_progress *progress, uint64_t file_size);

#endif
