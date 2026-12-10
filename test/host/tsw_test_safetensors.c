/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_test_safetensors.c
 * @brief Writes a deterministic BF16 safetensors file (normal-like weights) for the Ingot tests.
 *        Usage: tsw_test_safetensors <out> <rows> <cols> [seed]
 *
 * @status None
 * @issues None
 * @todo None
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t state;

static double next_uniform(void) {
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return (double)(state >> 11) / 9007199254740992.0;
}

/* Sum of four uniforms: a cheap bell curve, scaled like a trained weight matrix. */
static uint16_t next_bf16(void) {
    float value = (float)((next_uniform() + next_uniform() + next_uniform() + next_uniform() - 2.0) * 0.04);
    uint32_t bits;
    memcpy(&bits, &value, sizeof bits);
    return (uint16_t)(bits >> 16);
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: tsw_test_safetensors <out> <rows> <cols> [seed]\n");
        return 2;
    }
    long rows = atol(argv[2]), cols = atol(argv[3]);
    state = argc > 4 ? strtoull(argv[4], NULL, 10) | 1 : 88172645463325252ull;
    if (rows <= 0 || cols <= 0) return 2;
    uint64_t bytes = (uint64_t)rows * (uint64_t)cols * 2;
    char header[512];
    int length = snprintf(header, sizeof header,
                          "{\"model.layers.0.mlp.up_proj.weight\":{\"dtype\":\"BF16\",\"shape\":[%ld,%ld],"
                          "\"data_offsets\":[0,%llu]}}", rows, cols, (unsigned long long)bytes);
    while (length % 8) header[length++] = ' ';   /* safetensors pads the header to 8 bytes */
    FILE *out = fopen(argv[1], "wb");
    if (!out) return 1;
    uint64_t header_length = (uint64_t)length;
    uint8_t prefix[8];
    for (int i = 0; i < 8; i++) prefix[i] = (uint8_t)(header_length >> (8 * i));
    fwrite(prefix, 1, 8, out);
    fwrite(header, 1, (size_t)length, out);
    for (uint64_t i = 0; i < bytes / 2; i++) {
        uint16_t value = next_bf16();
        uint8_t little[2] = { (uint8_t)value, (uint8_t)(value >> 8) };
        fwrite(little, 1, 2, out);
    }
    return fclose(out) == 0 ? 0 : 1;
}
