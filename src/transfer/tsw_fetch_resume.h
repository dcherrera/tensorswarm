/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_fetch_resume.h
 * @brief The `<out>.part.state` sidecar: which pieces of `<out>.part` were verified, keyed by sha256 and size.
 *        Written after each verified piece (one writer: the fetch); pieces are re-verified on resume anyway.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_FETCH_RESUME_H
#define TSW_FETCH_RESUME_H

#include <stddef.h>
#include <stdint.h>

/** Fills done[] (one byte per piece, 1 = verified earlier). @return pieces marked, or -1 when absent / mismatched. */
long tsw_fetch_resume_load(const char *state_path, const uint8_t sha256[32], uint64_t size, uint8_t *done, uint64_t piece_count);

/** Rewrites the state file atomically (temp + rename). @return 0, or -1. */
int tsw_fetch_resume_save(const char *state_path, const uint8_t sha256[32], uint64_t size, const uint8_t *done,
                          uint64_t piece_count);

#endif
