/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_rate_limiter.h
 * @brief A byte-rate cap shared by threads (token bucket that may go into debt): a caller takes the bytes it is about
 *        to send or has just received and sleeps for the debt, so the long-run rate equals the cap exactly.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_RATE_LIMITER_H
#define TSW_RATE_LIMITER_H

#include <pthread.h>
#include <stdint.h>

/* Unused credit kept while idle (in seconds of the rate): a short burst after a pause, never a long one. */
#define TSW_RATE_LIMITER_BURST_MS 250

typedef struct {
    pthread_mutex_t lock;
    uint64_t        bytes_per_second;   /* 0: unlimited */
    double          credit;             /* bytes; negative = debt */
    int64_t         last_ms;
    int             started;
} tsw_rate_limiter;

void tsw_rate_limiter_init(tsw_rate_limiter *limiter, uint64_t bytes_per_second);
void tsw_rate_limiter_destroy(tsw_rate_limiter *limiter);

/** Charges bytes at time now_ms. @return milliseconds the caller must wait before going on (0: none). */
int64_t tsw_rate_limiter_charge(tsw_rate_limiter *limiter, uint64_t bytes, int64_t now_ms);

/** Charges bytes now and sleeps for the debt. NULL or unlimited: returns at once. */
void tsw_rate_limiter_take(tsw_rate_limiter *limiter, uint64_t bytes);

#endif
