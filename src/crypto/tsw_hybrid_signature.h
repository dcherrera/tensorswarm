/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_hybrid_signature.h
 * @brief Hybrid publisher keys (spec §18.2): Ed25519 (Monocypher) + ML-DSA-65 (FIPS 204, mldsa-native). A secret
 *        is two 32-byte seeds; both key pairs are derived from them on use and wiped after. Each algorithm verifies
 *        on its own; the caller's policy requires both (tsw_signature_object).
 *
 * @status None
 * @issues None
 * @todo Optional SLH-DSA (FIPS 205) root key.
 */

#ifndef TSW_HYBRID_SIGNATURE_H
#define TSW_HYBRID_SIGNATURE_H

#include <stddef.h>
#include <stdint.h>

#define TSW_ED25519_PUBLIC_KEY_SIZE  32
#define TSW_ED25519_SIGNATURE_SIZE   64
#define TSW_MLDSA65_PUBLIC_KEY_SIZE  1952
#define TSW_MLDSA65_SIGNATURE_SIZE   3309
#define TSW_HYBRID_SEED_SIZE         32

typedef struct {
    uint8_t ed25519_seed[TSW_HYBRID_SEED_SIZE];
    uint8_t mldsa65_seed[TSW_HYBRID_SEED_SIZE];
} tsw_hybrid_secret;

typedef struct {
    uint8_t ed25519[TSW_ED25519_PUBLIC_KEY_SIZE];
    uint8_t mldsa65[TSW_MLDSA65_PUBLIC_KEY_SIZE];
} tsw_hybrid_public;

typedef struct {
    uint8_t ed25519[TSW_ED25519_SIGNATURE_SIZE];
    uint8_t mldsa65[TSW_MLDSA65_SIGNATURE_SIZE];
} tsw_hybrid_signature;

/** Fresh random seeds. @return 0, or -1 (no OS randomness). */
int  tsw_hybrid_secret_generate(tsw_hybrid_secret *secret);

/** Zeroes the seeds (not optimised away). */
void tsw_hybrid_secret_wipe(tsw_hybrid_secret *secret);

/** Derives both public keys from the seeds. @return 0, or -1. */
int  tsw_hybrid_public_derive(const tsw_hybrid_secret *secret, tsw_hybrid_public *public_keys);

/** Signs message with both algorithms (ML-DSA hedged: fresh randomness per signature). @return 0, or -1. */
int  tsw_hybrid_sign(const tsw_hybrid_secret *secret, const uint8_t *message, size_t length, tsw_hybrid_signature *signature);

/** @return 0 when the Ed25519 signature over message verifies under key, else -1. */
int  tsw_ed25519_verify(const uint8_t key[TSW_ED25519_PUBLIC_KEY_SIZE], const uint8_t signature[TSW_ED25519_SIGNATURE_SIZE],
                        const uint8_t *message, size_t length);

/** @return 0 when the ML-DSA-65 signature (empty context) over message verifies under key, else -1. */
int  tsw_mldsa65_verify(const uint8_t key[TSW_MLDSA65_PUBLIC_KEY_SIZE], const uint8_t signature[TSW_MLDSA65_SIGNATURE_SIZE],
                        const uint8_t *message, size_t length);

#endif
