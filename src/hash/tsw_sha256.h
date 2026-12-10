/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_sha256.h
 * @brief SHA-256 (FIPS 180-4): streaming context and one-shot digest. Portable C, no ISA extensions.
 *
 * @status None
 * @issues None
 * @todo SHA-NI / ARMv8 crypto paths when present (spec §16).
 */

#ifndef TSW_SHA256_H
#define TSW_SHA256_H

#include <stddef.h>
#include <stdint.h>

#define TSW_SHA256_DIGEST_SIZE 32

typedef struct {
    uint32_t state[8];
    uint64_t total_bytes;
    uint8_t  pending_block[64];
    size_t   pending_used;
} tsw_sha256_context;

void tsw_sha256_init(tsw_sha256_context *context);
void tsw_sha256_update(tsw_sha256_context *context, const void *data, size_t length);
void tsw_sha256_final(tsw_sha256_context *context, uint8_t digest[TSW_SHA256_DIGEST_SIZE]);

/** One-shot digest of a buffer. */
void tsw_sha256_digest(const void *data, size_t length, uint8_t digest[TSW_SHA256_DIGEST_SIZE]);

/** Digest of two 32-byte hashes concatenated (Merkle interior node). */
void tsw_sha256_hash_pair(const uint8_t left[32], const uint8_t right[32], uint8_t digest[32]);

#endif
