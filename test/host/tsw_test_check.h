/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_test_check.h
 * @brief Minimal check macros for the host tests: count failures, print each with its line.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_TEST_CHECK_H
#define TSW_TEST_CHECK_H

#include <stdio.h>

static int tsw_test_failures = 0;
static int tsw_test_checks = 0;

#define TSW_CHECK(condition)                                                        \
    do {                                                                            \
        tsw_test_checks++;                                                          \
        if (!(condition)) {                                                         \
            tsw_test_failures++;                                                    \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition);    \
        }                                                                           \
    } while (0)

#define TSW_TEST_REPORT(name)                                                       \
    (printf("%s: %d checks, %d failures\n", name, tsw_test_checks, tsw_test_failures), \
     tsw_test_failures ? 1 : 0)

#endif
