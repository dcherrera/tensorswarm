/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_hybrid_signature.c
 * @brief Implementation of hybrid Ed25519 + ML-DSA-65 keys and signatures over the vendored reviewed libraries.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_hybrid_signature.h"
#include "tsw_random.h"
#include "../../third_party/monocypher/monocypher.h"
#include "../../third_party/monocypher/monocypher-ed25519.h"
#include "mldsa_native.h"

#include <string.h>

_Static_assert(MLDSA_PUBLICKEYBYTES(65) == TSW_MLDSA65_PUBLIC_KEY_SIZE, "ML-DSA-65 public key size");
_Static_assert(MLDSA_BYTES(65) == TSW_MLDSA65_SIGNATURE_SIZE, "ML-DSA-65 signature size");
_Static_assert(MLDSA_SEEDBYTES == TSW_HYBRID_SEED_SIZE, "ML-DSA seed size");

#define MLDSA65_SECRET_KEY_SIZE MLDSA_SECRETKEYBYTES(65)

int tsw_hybrid_secret_generate(tsw_hybrid_secret *secret) {
    if (tsw_random_bytes(secret->ed25519_seed, sizeof secret->ed25519_seed) != 0 ||
        tsw_random_bytes(secret->mldsa65_seed, sizeof secret->mldsa65_seed) != 0) {
        tsw_hybrid_secret_wipe(secret);
        return -1;
    }
    return 0;
}

void tsw_hybrid_secret_wipe(tsw_hybrid_secret *secret) { crypto_wipe(secret, sizeof *secret); }

/* Monocypher wipes the seed it is given, so it gets a copy. */
static void derive_ed25519(const tsw_hybrid_secret *secret, uint8_t secret_key[64], uint8_t public_key[32]) {
    uint8_t seed[32];
    memcpy(seed, secret->ed25519_seed, sizeof seed);
    crypto_ed25519_key_pair(secret_key, public_key, seed);
}

int tsw_hybrid_public_derive(const tsw_hybrid_secret *secret, tsw_hybrid_public *public_keys) {
    uint8_t ed25519_secret[64], mldsa_secret[MLDSA65_SECRET_KEY_SIZE];
    derive_ed25519(secret, ed25519_secret, public_keys->ed25519);
    int result = tsw_mldsa_keypair_internal(public_keys->mldsa65, mldsa_secret, secret->mldsa65_seed) == 0 ? 0 : -1;
    crypto_wipe(ed25519_secret, sizeof ed25519_secret);
    crypto_wipe(mldsa_secret, sizeof mldsa_secret);
    return result;
}

int tsw_hybrid_sign(const tsw_hybrid_secret *secret, const uint8_t *message, size_t length, tsw_hybrid_signature *signature) {
    uint8_t ed25519_secret[64], ed25519_public[32], mldsa_public[TSW_MLDSA65_PUBLIC_KEY_SIZE];
    uint8_t mldsa_secret[MLDSA65_SECRET_KEY_SIZE];
    derive_ed25519(secret, ed25519_secret, ed25519_public);
    crypto_ed25519_sign(signature->ed25519, ed25519_secret, message, length);
    int result = tsw_mldsa_keypair_internal(mldsa_public, mldsa_secret, secret->mldsa65_seed) == 0 ? 0 : -1;
    if (result == 0 && tsw_mldsa_signature(signature->mldsa65, message, length, NULL, 0, mldsa_secret) != 0) result = -1;
    crypto_wipe(ed25519_secret, sizeof ed25519_secret);
    crypto_wipe(mldsa_secret, sizeof mldsa_secret);
    if (result != 0) memset(signature, 0, sizeof *signature);
    return result;
}

int tsw_ed25519_verify(const uint8_t key[TSW_ED25519_PUBLIC_KEY_SIZE], const uint8_t signature[TSW_ED25519_SIGNATURE_SIZE],
                       const uint8_t *message, size_t length) {
    return crypto_ed25519_check(signature, key, message, length) == 0 ? 0 : -1;
}

int tsw_mldsa65_verify(const uint8_t key[TSW_MLDSA65_PUBLIC_KEY_SIZE], const uint8_t signature[TSW_MLDSA65_SIGNATURE_SIZE],
                       const uint8_t *message, size_t length) {
    return tsw_mldsa_verify(signature, message, length, NULL, 0, key) == 0 ? 0 : -1;
}
