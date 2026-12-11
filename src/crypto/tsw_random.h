/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_random.h
 * @brief Cryptographic random bytes from the operating system (`/dev/urandom`), for key generation and the
 *        hedged ML-DSA signer.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_RANDOM_H
#define TSW_RANDOM_H

#include <stddef.h>
#include <stdint.h>

/** Fills out with length random bytes. @return 0, or -1 (no OS randomness; out is zeroed). */
int tsw_random_bytes(void *out, size_t length);

#endif
