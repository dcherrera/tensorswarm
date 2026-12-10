/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_rate_limiter.c
 * @brief Implementation of the shared byte-rate cap.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_rate_limiter.h"
#include "../net/tsw_clock.h"

void tsw_rate_limiter_init(tsw_rate_limiter *limiter, uint64_t bytes_per_second) {
    pthread_mutex_init(&limiter->lock, NULL);
    limiter->bytes_per_second = bytes_per_second;
    limiter->credit = 0;
    limiter->last_ms = 0;
    limiter->started = 0;
}

void tsw_rate_limiter_destroy(tsw_rate_limiter *limiter) {
    pthread_mutex_destroy(&limiter->lock);
}

int64_t tsw_rate_limiter_charge(tsw_rate_limiter *limiter, uint64_t bytes, int64_t now_ms) {
    if (limiter->bytes_per_second == 0) return 0;
    pthread_mutex_lock(&limiter->lock);
    double rate = (double)limiter->bytes_per_second;
    if (limiter->started) {
        double earned = rate * (double)(now_ms - limiter->last_ms) / 1000.0;
        double ceiling = rate * TSW_RATE_LIMITER_BURST_MS / 1000.0;
        limiter->credit += earned;
        if (limiter->credit > ceiling) limiter->credit = ceiling;
    }
    limiter->started = 1;
    limiter->last_ms = now_ms;
    limiter->credit -= (double)bytes;
    int64_t wait_ms = limiter->credit < 0 ? (int64_t)(-limiter->credit * 1000.0 / rate) : 0;
    pthread_mutex_unlock(&limiter->lock);
    return wait_ms;
}

void tsw_rate_limiter_take(tsw_rate_limiter *limiter, uint64_t bytes) {
    if (!limiter || limiter->bytes_per_second == 0) return;
    tsw_clock_sleep_ms(tsw_rate_limiter_charge(limiter, bytes, tsw_clock_ms()));
}
