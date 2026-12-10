/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file test_sha256.c
 * @brief SHA-256 against FIPS 180-4 / NIST test vectors, including streamed odd-sized updates.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/hash/tsw_hex.h"
#include "../../src/hash/tsw_sha256.h"
#include "tsw_test_check.h"

#include <string.h>

static int digest_matches(const void *data, size_t length, const char *expected_hex) {
    uint8_t digest[32];
    char text[65];
    tsw_sha256_digest(data, length, digest);
    tsw_hex_encode(digest, 32, text);
    return strcmp(text, expected_hex) == 0;
}

static void check_million_a_streamed(void) {
    char chunk[997];
    memset(chunk, 'a', sizeof chunk);
    tsw_sha256_context context;
    tsw_sha256_init(&context);
    size_t remaining = 1000000;
    while (remaining > 0) {
        size_t take = remaining < sizeof chunk ? remaining : sizeof chunk;
        tsw_sha256_update(&context, chunk, take);
        remaining -= take;
    }
    uint8_t digest[32];
    char text[65];
    tsw_sha256_final(&context, digest);
    tsw_hex_encode(digest, 32, text);
    TSW_CHECK(strcmp(text, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0") == 0);
}

int main(void) {
    TSW_CHECK(digest_matches("", 0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    TSW_CHECK(digest_matches("abc", 3, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    const char *two_blocks = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    TSW_CHECK(digest_matches(two_blocks, strlen(two_blocks),
                             "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
    check_million_a_streamed();

    uint8_t bytes[32];
    TSW_CHECK(tsw_hex_decode("00ff10Ab", bytes, 4) == 0 && bytes[1] == 0xff && bytes[3] == 0xab);
    TSW_CHECK(tsw_hex_decode("0g", bytes, 1) == -1);
    TSW_CHECK(tsw_hex_decode("abc", bytes, 2) == -1);
    return TSW_TEST_REPORT("test_sha256");
}
