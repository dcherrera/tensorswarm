/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_clock.h
 * @brief Monotonic milliseconds and a sleep, shared by the transfer, seeding and transport code.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_CLOCK_H
#define TSW_CLOCK_H

#include <stdint.h>

/** Milliseconds on the monotonic clock (arbitrary origin). */
int64_t tsw_clock_ms(void);

/** Sleeps for milliseconds (≤ 0: returns at once). */
void tsw_clock_sleep_ms(int64_t milliseconds);

#endif
