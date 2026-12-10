/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_root_blacklist.h
 * @brief Claimed roots that failed a check (web-seed spot check or the final sha256) are never tried again (spec
 *        §6.2 c): one lowercase hex root per line in a file under the state directory, at most 4096 kept.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_ROOT_BLACKLIST_H
#define TSW_ROOT_BLACKLIST_H

#include <stdint.h>

#define TSW_ROOT_BLACKLIST_MAX 4096

/** @return 1 when root is listed in the file at path (missing file: 0). */
int tsw_root_blacklist_contains(const char *path, const uint8_t root[32]);

/** Appends root (no-op when already listed or the file is full). @return 0, or -1 when it cannot be written. */
int tsw_root_blacklist_add(const char *path, const uint8_t root[32]);

#endif
