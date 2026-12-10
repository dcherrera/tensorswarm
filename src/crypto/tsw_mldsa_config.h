/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_mldsa_config.h
 * @brief Build configuration for the vendored mldsa-native (MLD_CONFIG_FILE): ML-DSA-65 only, symbols prefixed
 *        `tsw_mldsa_`, randomness from tsw_random_bytes; everything else is upstream's default config.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_MLDSA_CONFIG_H
#define TSW_MLDSA_CONFIG_H

#define MLD_CONFIG_PARAMETER_SET    65
#define MLD_CONFIG_NAMESPACE_PREFIX tsw_mldsa
#define MLD_CONFIG_CUSTOM_RANDOMBYTES

#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>

int tsw_random_bytes(void *out, size_t length);

static inline int mld_randombytes(uint8_t *out, size_t length) { return tsw_random_bytes(out, length); }
#endif

#include "mldsa_native_config.h"

#endif
