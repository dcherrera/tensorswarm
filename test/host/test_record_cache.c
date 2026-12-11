/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file test_record_cache.c
 * @brief Unit tests for the record cache: a hit gives the stored record and layer; a changed file, another file, a
 *        corrupted or truncated entry, and a layer that does not hash to the root are all misses.
 *        Usage: test_record_cache <work-dir>
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_test_check.h"
#include "../../src/record/tsw_record_cache.h"

#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char work[2048], cache[2200];

static void write_pattern(const char *path, size_t size, unsigned seed) {
    FILE *file = fopen(path, "wb");
    for (size_t i = 0; file && i < size; i++) fputc((int)((i * 131 + seed) & 0xff), file);
    if (file) fclose(file);
}

/* Path of the single entry in the cache directory. @return 0, or -1. */
static int only_entry(char *path, size_t capacity) {
    DIR *dir = opendir(cache);
    struct dirent *entry;
    int found = -1;
    while (dir && (entry = readdir(dir)))
        if (entry->d_name[0] != '.') found = snprintf(path, capacity, "%s/%s", cache, entry->d_name) > 0 ? 0 : -1;
    if (dir) closedir(dir);
    return found;
}

static int load(const char *path, tsw_file_record *record, tsw_byte_buffer *layer) {
    struct stat status;
    layer->length = 0;
    return stat(path, &status) == 0 ? tsw_record_cache_load(cache, &status, record, layer) : -1;
}

/* Flips one byte of the entry: offset >= 0 from the start, < 0 from the end. */
static void flip_entry_byte(long offset) {
    char entry[4096];
    if (only_entry(entry, sizeof entry) != 0) return;
    int fd = open(entry, O_RDWR);
    off_t at = lseek(fd, offset, offset >= 0 ? SEEK_SET : SEEK_END);
    uint8_t byte = 0;
    if (fd >= 0 && at >= 0 && pread(fd, &byte, 1, at) == 1) {
        byte ^= 1;
        TSW_CHECK(pwrite(fd, &byte, 1, at) == 1);
    }
    if (fd >= 0) close(fd);
}

int main(int argc, char **argv) {
    snprintf(work, sizeof work, "%s/test_record_cache_work", argc > 1 ? argv[1] : "build");
    snprintf(cache, sizeof cache, "%s/records", work);
    char file[2300], other[2300], entry[4096];
    snprintf(file, sizeof file, "%s/model.bin", work);
    snprintf(other, sizeof other, "%s/other.bin", work);
    mkdir(work, 0700);
    mkdir(cache, 0700);
    if (only_entry(entry, sizeof entry) == 0) unlink(entry);
    write_pattern(file, 9 * 1024 * 1024 + 5, 1);
    write_pattern(other, 9 * 1024 * 1024 + 5, 1);

    tsw_file_record computed, cached;
    tsw_byte_buffer layer, cached_layer;
    tsw_byte_buffer_init(&layer);
    tsw_byte_buffer_init(&cached_layer);
    struct stat status;
    TSW_CHECK(tsw_file_record_compute(file, &computed, &layer) == 0 && layer.length == 3 * 32);
    TSW_CHECK(load(file, &cached, &cached_layer) != 0);                         /* empty cache */
    TSW_CHECK(stat(file, &status) == 0 && tsw_record_cache_store(cache, &status, &computed, layer.bytes, layer.length) == 0);
    TSW_CHECK(only_entry(entry, sizeof entry) == 0 && stat(entry, &status) == 0 && (status.st_mode & 0777) == 0600);
    TSW_CHECK(load(file, &cached, &cached_layer) == 0 && memcmp(&cached, &computed, sizeof cached) == 0 &&
              cached_layer.length == layer.length && memcmp(cached_layer.bytes, layer.bytes, layer.length) == 0);
    TSW_CHECK(load(other, &cached, &cached_layer) != 0);                        /* same bytes, other inode */

    flip_entry_byte(-40);                                                       /* inside the layer */
    TSW_CHECK(load(file, &cached, &cached_layer) != 0);
    flip_entry_byte(-40);
    TSW_CHECK(load(file, &cached, &cached_layer) == 0);
    flip_entry_byte(70);                                                        /* inside the stored sha256 */
    TSW_CHECK(load(file, &cached, &cached_layer) != 0);
    flip_entry_byte(70);
    TSW_CHECK(load(file, &cached, &cached_layer) == 0);
    TSW_CHECK(only_entry(entry, sizeof entry) == 0 && truncate(entry, 100) == 0);
    TSW_CHECK(load(file, &cached, &cached_layer) != 0);

    /* a layer that does not hash to the root, under a valid checksum (as a buggy writer would leave it) */
    layer.bytes[0] ^= 1;
    TSW_CHECK(stat(file, &status) == 0 && tsw_record_cache_store(cache, &status, &computed, layer.bytes, layer.length) == 0);
    TSW_CHECK(load(file, &cached, &cached_layer) != 0);
    layer.bytes[0] ^= 1;
    TSW_CHECK(tsw_record_cache_store(cache, &status, &computed, layer.bytes, 32) != 0);   /* wrong layer length */

    /* the file changes (same size): the entry no longer applies */
    TSW_CHECK(tsw_record_cache_store(cache, &status, &computed, layer.bytes, layer.length) == 0);
    TSW_CHECK(load(file, &cached, &cached_layer) == 0);
    sleep(1);                                                                   /* a new mtime even on 1 s filesystems */
    write_pattern(file, 9 * 1024 * 1024 + 5, 2);
    TSW_CHECK(load(file, &cached, &cached_layer) != 0);

    /* one piece: no layer */
    write_pattern(file, 1000, 3);
    layer.length = 0;
    TSW_CHECK(tsw_file_record_compute(file, &computed, &layer) == 0 && layer.length == 0);
    TSW_CHECK(stat(file, &status) == 0 && tsw_record_cache_store(cache, &status, &computed, NULL, 0) == 0);
    TSW_CHECK(load(file, &cached, &cached_layer) == 0 && cached.size == 1000 && cached_layer.length == 0 &&
              memcmp(cached.sha256, computed.sha256, 32) == 0);

    tsw_byte_buffer_free(&layer);
    tsw_byte_buffer_free(&cached_layer);
    return TSW_TEST_REPORT("test_record_cache");
}
