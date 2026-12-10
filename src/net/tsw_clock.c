/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_clock.c
 * @brief Implementation of the monotonic clock helpers.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_clock.h"

#include <errno.h>
#include <time.h>

int64_t tsw_clock_ms(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

void tsw_clock_sleep_ms(int64_t milliseconds) {
    if (milliseconds <= 0) return;
    struct timespec wait = { (time_t)(milliseconds / 1000), (long)(milliseconds % 1000) * 1000000L };
    while (nanosleep(&wait, &wait) != 0 && errno == EINTR) {}
}
