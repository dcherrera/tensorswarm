/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_fuzz_driver.c
 * @brief Standalone mutation fuzzer for targets written against the libFuzzer entry point
 *        (LLVMFuzzerTestOneInput). Deterministic (fixed seed), so a crash reproduces; built with ASan + UBSan.
 *        Where libFuzzer is available the same targets link against it instead of this driver.
 *        Usage: fuzz_<target> [iterations] | --write-seeds DIR (seed inputs as files: a libFuzzer corpus)
 *
 * @status None
 * @issues None
 * @todo None
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FUZZ_MAX_INPUT 8192

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/* Each target provides its seed inputs. */
extern const char *const tsw_fuzz_seeds[];
extern const size_t tsw_fuzz_seed_lengths[];
extern const size_t tsw_fuzz_seed_count;

static uint64_t fuzz_random_state = 0x2545f4914f6cdd1dull;

static uint32_t next_random(void) {
    fuzz_random_state ^= fuzz_random_state << 13;
    fuzz_random_state ^= fuzz_random_state >> 7;
    fuzz_random_state ^= fuzz_random_state << 17;
    return (uint32_t)(fuzz_random_state >> 32);
}

/* One random edit: flip a bit, set a byte to an interesting value, insert, delete, or duplicate a chunk. */
static size_t mutate_once(uint8_t *input, size_t length) {
    static const uint8_t interesting[] = { 0, 1, 0x7f, 0x80, 0xff, 'e', 'i', 'l', 'd', ':', '-', '0', '9' };
    uint32_t choice = next_random() % 5;
    size_t position = length ? next_random() % length : 0;
    if (choice == 0 && length) input[position] ^= (uint8_t)(1u << (next_random() % 8));
    else if (choice == 1 && length) input[position] = interesting[next_random() % sizeof interesting];
    else if (choice == 2 && length < FUZZ_MAX_INPUT) {
        memmove(input + position + 1, input + position, length - position);
        input[position] = (uint8_t)next_random();
        length++;
    } else if (choice == 3 && length) {
        memmove(input + position, input + position + 1, length - position - 1);
        length--;
    } else if (choice == 4 && length) {
        size_t chunk = 1 + next_random() % 16;
        if (chunk > length - position) chunk = length - position;
        if (length + chunk <= FUZZ_MAX_INPUT) {
            memmove(input + position + chunk, input + position, length - position);
            length += chunk;
        }
    }
    return length;
}

/* Writes each seed input to DIR/seed_<n>. @return 0, or 1. */
static int write_seeds(const char *directory) {
    for (size_t i = 0; i < tsw_fuzz_seed_count; i++) {
        char path[4096];
        snprintf(path, sizeof path, "%s/seed_%zu", directory, i);
        FILE *file = fopen(path, "wb");
        int written = file && fwrite(tsw_fuzz_seeds[i], 1, tsw_fuzz_seed_lengths[i], file) == tsw_fuzz_seed_lengths[i];
        if (file && fclose(file) != 0) written = 0;
        if (!written) {
            fprintf(stderr, "fuzz: cannot write %s\n", path);
            return 1;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--write-seeds") == 0) return write_seeds(argv[2]);
    long iterations = argc > 1 ? strtol(argv[1], NULL, 10) : 200000;
    static uint8_t input[FUZZ_MAX_INPUT];
    for (size_t i = 0; i < tsw_fuzz_seed_count; i++) LLVMFuzzerTestOneInput((const uint8_t *)tsw_fuzz_seeds[i], tsw_fuzz_seed_lengths[i]);
    for (long iteration = 0; iteration < iterations; iteration++) {
        size_t seed = next_random() % tsw_fuzz_seed_count;
        size_t length = tsw_fuzz_seed_lengths[seed] < FUZZ_MAX_INPUT ? tsw_fuzz_seed_lengths[seed] : FUZZ_MAX_INPUT;
        memcpy(input, tsw_fuzz_seeds[seed], length);
        int edits = 1 + (int)(next_random() % 8);
        for (int e = 0; e < edits; e++) length = mutate_once(input, length);
        uint8_t *exact = malloc(length ? length : 1);   /* exact-size copy so ASan sees any over-read */
        memcpy(exact, input, length);
        LLVMFuzzerTestOneInput(exact, length);
        free(exact);
    }
    printf("%s: %ld iterations, no crash\n", argv[0], iterations);
    return 0;
}
