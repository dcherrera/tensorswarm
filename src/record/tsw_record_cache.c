/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_record_cache.c
 * @brief Implementation of the record cache. Entry: magic, the stat fields, record, layer length, layer, then the
 *        SHA-256 of everything before it. Integers little-endian.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_record_cache.h"
#include "../hash/tsw_hex.h"
#include "../hash/tsw_merkle.h"
#include "../hash/tsw_sha256.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CACHE_MAGIC        "TSWRC\x01\0\0"
#define CACHE_STAT_FIELDS  7      /* dev, ino, size, mtime s, mtime ns, ctime s, ctime ns */
#define CACHE_HEADER_BYTES (8 + CACHE_STAT_FIELDS * 8 + 32 + 32 + 8)

static void stat_fields(const struct stat *status, uint64_t fields[CACHE_STAT_FIELDS]) {
#ifdef __APPLE__
    struct timespec modified = status->st_mtimespec, changed = status->st_ctimespec;
#else
    struct timespec modified = status->st_mtim, changed = status->st_ctim;
#endif
    fields[0] = (uint64_t)status->st_dev;
    fields[1] = (uint64_t)status->st_ino;
    fields[2] = (uint64_t)status->st_size;
    fields[3] = (uint64_t)modified.tv_sec;
    fields[4] = (uint64_t)modified.tv_nsec;
    fields[5] = (uint64_t)changed.tv_sec;
    fields[6] = (uint64_t)changed.tv_nsec;
}

static void put_u64(uint8_t *out, uint64_t value) {
    for (int i = 0; i < 8; i++) out[i] = (uint8_t)(value >> (8 * i));
}

static uint64_t get_u64(const uint8_t *in) {
    uint64_t value = 0;
    for (int i = 0; i < 8; i++) value |= (uint64_t)in[i] << (8 * i);
    return value;
}

/* <cache_dir>/<hex of SHA-256(tag ‖ dev ‖ ino)>. @return 0, or -1 (path too long). */
static int entry_path(const char *cache_dir, const struct stat *status, char *path, size_t capacity) {
    uint8_t key_input[32 + 16], key[32];
    char hex[65];
    uint64_t fields[CACHE_STAT_FIELDS];
    stat_fields(status, fields);
    memset(key_input, 0, sizeof key_input);
    memcpy(key_input, "tensorswarm-record-cache-v1", 27);
    put_u64(key_input + 32, fields[0]);
    put_u64(key_input + 40, fields[1]);
    tsw_sha256_digest(key_input, sizeof key_input, key);
    tsw_hex_encode(key, 32, hex);
    int length = snprintf(path, capacity, "%s/%s", cache_dir, hex);
    return length > 0 && (size_t)length < capacity ? 0 : -1;
}

/* Expected layer bytes for a file of `size`: none for one piece or less. */
static uint64_t layer_bytes_for(uint64_t size) {
    uint64_t pieces = (size + TSW_CANONICAL_PIECE_LENGTH - 1) / TSW_CANONICAL_PIECE_LENGTH;
    return pieces > 1 ? pieces * 32 : 0;
}

/* Checks a whole entry against the file's stat. @return 0 valid, -1. */
static int entry_valid(const uint8_t *entry, size_t length, const uint64_t fields[CACHE_STAT_FIELDS]) {
    if (length < CACHE_HEADER_BYTES + 32 || memcmp(entry, CACHE_MAGIC, 8) != 0) return -1;
    for (int i = 0; i < CACHE_STAT_FIELDS; i++)
        if (get_u64(entry + 8 + 8 * i) != fields[i]) return -1;
    uint64_t layer_length = get_u64(entry + CACHE_HEADER_BYTES - 8);
    if (layer_length != layer_bytes_for(fields[2]) || length != CACHE_HEADER_BYTES + layer_length + 32) return -1;
    uint8_t digest[32];
    tsw_sha256_digest(entry, length - 32, digest);
    return memcmp(digest, entry + length - 32, 32) == 0 ? 0 : -1;
}

int tsw_record_cache_same_state(const struct stat *a, const struct stat *b) {
    uint64_t fields_a[CACHE_STAT_FIELDS], fields_b[CACHE_STAT_FIELDS];
    stat_fields(a, fields_a);
    stat_fields(b, fields_b);
    return memcmp(fields_a, fields_b, sizeof fields_a) == 0;
}

int tsw_record_cache_load(const char *cache_dir, const struct stat *status, tsw_file_record *record, tsw_byte_buffer *layer) {
    char path[4096];
    uint64_t fields[CACHE_STAT_FIELDS];
    stat_fields(status, fields);
    if (status->st_size <= 0 || entry_path(cache_dir, status, path, sizeof path) != 0) return -1;
    size_t expected = CACHE_HEADER_BYTES + (size_t)layer_bytes_for(fields[2]) + 32;
    uint8_t *entry = malloc(expected + 1);
    int fd = entry ? open(path, O_RDONLY | O_NOFOLLOW) : -1;
    size_t length = 0;
    ssize_t got;
    while (fd >= 0 && length <= expected && (got = read(fd, entry + length, expected + 1 - length)) > 0) length += (size_t)got;
    if (fd >= 0) close(fd);
    int result = entry && entry_valid(entry, length, fields) == 0 ? 0 : -1;
    if (result == 0) {
        size_t layer_length = length - CACHE_HEADER_BYTES - 32;
        record->size = fields[2];
        memcpy(record->sha256, entry + 8 + CACHE_STAT_FIELDS * 8, 32);
        memcpy(record->pieces_root, entry + 8 + CACHE_STAT_FIELDS * 8 + 32, 32);
        if (layer_length > 0 && !tsw_merkle_piece_layer_matches_root(entry + CACHE_HEADER_BYTES, layer_length / 32, record->size,
                                                                     TSW_CANONICAL_PIECE_LENGTH, record->pieces_root))
            result = -1;
        else tsw_byte_buffer_append(layer, entry + CACHE_HEADER_BYTES, layer_length);
    }
    free(entry);
    return result == 0 && !layer->out_of_memory ? 0 : -1;
}

int tsw_record_cache_store(const char *cache_dir, const struct stat *status, const tsw_file_record *record,
                           const uint8_t *layer, size_t layer_length) {
    char path[4096], temporary[4200];
    uint64_t fields[CACHE_STAT_FIELDS];
    stat_fields(status, fields);
    if (layer_length != layer_bytes_for(fields[2]) || entry_path(cache_dir, status, path, sizeof path) != 0) return -1;
    size_t length = CACHE_HEADER_BYTES + layer_length + 32;
    uint8_t *entry = malloc(length);
    if (!entry) return -1;
    memcpy(entry, CACHE_MAGIC, 8);
    for (int i = 0; i < CACHE_STAT_FIELDS; i++) put_u64(entry + 8 + 8 * i, fields[i]);
    memcpy(entry + 8 + CACHE_STAT_FIELDS * 8, record->sha256, 32);
    memcpy(entry + 8 + CACHE_STAT_FIELDS * 8 + 32, record->pieces_root, 32);
    put_u64(entry + CACHE_HEADER_BYTES - 8, layer_length);
    if (layer_length) memcpy(entry + CACHE_HEADER_BYTES, layer, layer_length);
    tsw_sha256_digest(entry, length - 32, entry + length - 32);
    snprintf(temporary, sizeof temporary, "%s.%ld.tmp", path, (long)getpid());
    int fd = open(temporary, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    size_t done = 0;
    while (fd >= 0 && done < length) {
        ssize_t written = write(fd, entry + done, length - done);
        if (written <= 0) break;
        done += (size_t)written;
    }
    int ok = fd >= 0 && close(fd) == 0 && done == length && rename(temporary, path) == 0;
    if (!ok) unlink(temporary);
    free(entry);
    return ok ? 0 : -1;
}
