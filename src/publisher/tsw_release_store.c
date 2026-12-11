/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_release_store.c
 * @brief Implementation of the key set and release record store (small files, written by rename).
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_release_store.h"
#include "../hash/tsw_hex.h"
#include "../hash/tsw_sha256.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define STORE_PATH_MAX 4096

static int make_dir(const char *path) { return mkdir(path, 0700) == 0 || errno == EEXIST ? 0 : -1; }

static int store_path(const char *state_dir, const char *sub, const uint8_t id[32], const char *suffix, char *path) {
    char hex[65], dir[STORE_PATH_MAX];
    tsw_hex_encode(id, 32, hex);
    if (snprintf(dir, sizeof dir, "%s/%s", state_dir, sub) >= (int)sizeof dir) return -1;
    if (make_dir(state_dir) != 0 || make_dir(dir) != 0) return -1;
    return snprintf(path, STORE_PATH_MAX, "%s/%s%s", dir, hex, suffix) < STORE_PATH_MAX ? 0 : -1;
}

/* Reads at most max bytes. @return 0, 1 missing, -1 error or too big. */
static int read_small_file(const char *path, size_t max, tsw_byte_buffer *out) {
    out->length = 0;
    FILE *file = fopen(path, "rb");
    if (!file) return errno == ENOENT ? 1 : -1;
    uint8_t chunk[4096];
    size_t got;
    while ((got = fread(chunk, 1, sizeof chunk, file)) > 0 && out->length + got <= max) tsw_byte_buffer_append(out, chunk, got);
    int too_big = got > 0;
    int failed = ferror(file) || too_big || out->out_of_memory;
    fclose(file);
    return failed ? -1 : 0;
}

static int write_small_file(const char *path, const uint8_t *bytes, size_t length) {
    char temporary[STORE_PATH_MAX + 8];
    snprintf(temporary, sizeof temporary, "%s.tmp", path);
    FILE *file = fopen(temporary, "wb");
    if (!file) return -1;
    int failed = fwrite(bytes, 1, length, file) != length;
    failed |= fclose(file) != 0;
    if (!failed && rename(temporary, path) == 0) return 0;
    unlink(temporary);
    return -1;
}

int tsw_key_set_store_save(const char *state_dir, const uint8_t *bytes, size_t length) {
    uint8_t id[32];
    char path[STORE_PATH_MAX];
    tsw_sha256_digest(bytes, length, id);
    if (store_path(state_dir, "keysets", id, ".keyset", path) != 0) return -1;
    return write_small_file(path, bytes, length);
}

int tsw_key_set_store_load(const char *state_dir, const uint8_t id[32], tsw_byte_buffer *bytes, tsw_key_set *key_set) {
    char path[STORE_PATH_MAX];
    if (store_path(state_dir, "keysets", id, ".keyset", path) != 0) return -1;
    int result = read_small_file(path, TSW_KEY_SET_MAX_SIZE, bytes);
    if (result != 0) return result;
    if (tsw_key_set_parse(bytes->bytes, bytes->length, key_set) != 0 || memcmp(key_set->id, id, 32) != 0) return -1;
    return 0;
}

int tsw_release_store_load(const char *state_dir, const tsw_key_set *key_set, const char *name, tsw_byte_buffer *bytes,
                           tsw_release *release) {
    uint8_t slot[32];
    char path[STORE_PATH_MAX];
    tsw_release_slot(key_set->id, name, slot);
    if (store_path(state_dir, "names", slot, ".release", path) != 0) return -1;
    int result = read_small_file(path, TSW_RELEASE_MAX_SIZE, bytes);
    if (result != 0) return result;
    return tsw_release_verify(bytes->bytes, bytes->length, key_set, name, release) == 0 ? 0 : -1;
}

int tsw_release_store_offer(const char *state_dir, const tsw_key_set *key_set, const char *name, const uint8_t *bytes,
                            size_t length) {
    tsw_release candidate, stored;
    if (tsw_release_verify(bytes, length, key_set, name, &candidate) != 0) return -1;
    tsw_byte_buffer current;
    tsw_byte_buffer_init(&current);
    int have = tsw_release_store_load(state_dir, key_set, name, &current, &stored);
    tsw_byte_buffer_free(&current);
    if (have == 0 && stored.seq >= candidate.seq) return 0;
    uint8_t slot[32];
    char path[STORE_PATH_MAX];
    tsw_release_slot(key_set->id, name, slot);
    if (store_path(state_dir, "names", slot, ".release", path) != 0) return -2;
    return write_small_file(path, bytes, length) == 0 ? 1 : -2;
}

int tsw_release_store_each(const char *state_dir, void (*visit)(void *context, const uint8_t *bytes, size_t length), void *context) {
    char dir_path[STORE_PATH_MAX], path[STORE_PATH_MAX];
    if (snprintf(dir_path, sizeof dir_path, "%s/names", state_dir) >= (int)sizeof dir_path) return 0;
    DIR *dir = opendir(dir_path);
    if (!dir) return 0;
    int visited = 0;
    struct dirent *entry;
    tsw_byte_buffer bytes;
    tsw_byte_buffer_init(&bytes);
    while ((entry = readdir(dir)) != NULL) {
        size_t length = strlen(entry->d_name);
        if (length != 64 + 8 || strcmp(entry->d_name + 64, ".release") != 0) continue;
        if (snprintf(path, sizeof path, "%s/%s", dir_path, entry->d_name) >= (int)sizeof path) continue;
        if (read_small_file(path, TSW_RELEASE_MAX_SIZE, &bytes) != 0) continue;
        visit(context, bytes.bytes, bytes.length);
        visited++;
    }
    tsw_byte_buffer_free(&bytes);
    closedir(dir);
    return visited;
}
