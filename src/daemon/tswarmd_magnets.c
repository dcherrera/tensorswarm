/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarmd_magnets.c
 * @brief Implementation of a done job's magnet links.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tswarmd_magnets.h"
#include "../manifest/tsw_link.h"
#include "../manifest/tsw_manifest.h"
#include "../record/tsw_record_cache.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAGNETS_TEXT         (64 * 1024)
#define MAGNETS_HF_BASE      "https://huggingface.co"

/* The record of path from the record cache, if it names sha256 and size. @return 0, or -1. */
static int cached_record(const tswarmd *daemon, const char *path, const uint8_t sha256[32], uint64_t size,
                         tsw_file_record *record) {
    char cache_dir[TSWARMD_MAX_PATH + 16];
    struct stat status;
    int length = snprintf(cache_dir, sizeof cache_dir, "%s/records", daemon->state_dir);
    if (length < 0 || (size_t)length >= sizeof cache_dir || stat(path, &status) != 0 || !S_ISREG(status.st_mode)) return -1;
    tsw_byte_buffer layer;
    tsw_byte_buffer_init(&layer);
    int hit = tsw_record_cache_load(cache_dir, &status, record, &layer) == 0;
    tsw_byte_buffer_free(&layer);
    return hit && record->size == size && memcmp(record->sha256, sha256, 32) == 0 ? 0 : -1;
}

static void write_magnet(const uint8_t infohash[32], uint64_t size, const char *name, const char *const *webs,
                         int web_count, tsw_json_writer *writer) {
    char *text = malloc(MAGNETS_TEXT);
    if (text && tsw_link_format_magnet(infohash, size, name, webs, web_count, NULL, 0, text, MAGNETS_TEXT) == 0)
        tsw_json_string(writer, text);
    free(text);
}

static void write_record_magnet(const tsw_file_record *record, const char *name, const char *const *webs, int web_count,
                                tsw_json_writer *writer) {
    uint8_t infohash[32];
    if (tsw_file_record_infohash_v2(record, infohash) == 0) write_magnet(infohash, record->size, name, webs, web_count, writer);
}

/* Reads and parses a manifest file (≤ 1 MiB). @return 0, or -1. */
static int load_manifest(const char *path, tsw_manifest *manifest) {
    char error[128];
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    struct stat status;
    if (fd < 0) return -1;
    if (fstat(fd, &status) != 0 || !S_ISREG(status.st_mode) || status.st_size <= 0 || (uint64_t)status.st_size > TSW_MANIFEST_MAX_BYTES) {
        close(fd);
        return -1;
    }
    uint8_t *bytes = malloc((size_t)status.st_size);
    ssize_t got = bytes ? read(fd, bytes, (size_t)status.st_size) : -1;
    close(fd);
    int result = got == status.st_size ? tsw_manifest_parse(bytes, (size_t)got, manifest, error, sizeof error) : -1;
    free(bytes);
    return result;
}

static int write_model(const tswarmd *daemon, const tswarmd_job *job, tsw_json_writer *writer, int *missing) {
    tsw_manifest manifest;
    if (load_manifest(job->manifest_path, &manifest) != 0) return -1;
    for (size_t i = 0; i < manifest.file_count; i++) {
        const tsw_manifest_file *file = &manifest.files[i];
        if (file->record.size == 0) continue;   /* empty files have no torrent */
        tsw_file_record record = file->record;
        char path[TSWARMD_MAX_PATH * 2], hf_url[4096];
        snprintf(path, sizeof path, "%s/%s", job->output, file->path);
        if (!file->has_root && cached_record(daemon, path, file->record.sha256, file->record.size, &record) != 0) {
            (*missing)++;
            continue;
        }
        const char *webs[TSW_MANIFEST_MAX_WEB + 1];
        int web_count = 0;
        for (int w = 0; w < file->web_count; w++) webs[web_count++] = file->web[w];
        int written = manifest.has_source ? snprintf(hf_url, sizeof hf_url, "%s/%s/resolve/%s/%s", MAGNETS_HF_BASE,
                                                     manifest.hf_repo, manifest.hf_revision, file->path) : -1;
        if (written > 0 && (size_t)written < sizeof hf_url) webs[web_count++] = hf_url;
        write_record_magnet(&record, file->path, webs, web_count, writer);
    }
    tsw_manifest_free(&manifest);
    return 0;
}

static void write_single(const tswarmd *daemon, const tswarmd_job *job, tsw_json_writer *writer, int *missing) {
    tsw_link link;
    const char *slash = strrchr(job->output, '/');
    const char *name = slash ? slash + 1 : job->output;
    if (tsw_link_parse(job->link, &link) != 0 || !link.has_size) {
        (*missing)++;
        return;
    }
    const char *webs[TSW_LINK_MAX_SOURCES];
    for (int i = 0; i < link.web_count; i++) webs[i] = link.web[i];
    if (link.kind == TSW_LINK_MAGNET) {   /* the infohash is the link's own */
        write_magnet(link.hash, link.size, name, webs, link.web_count, writer);
        return;
    }
    tsw_file_record record;
    memcpy(record.sha256, link.hash, 32);
    memcpy(record.pieces_root, link.root, 32);
    record.size = link.size;
    if (!link.has_root && cached_record(daemon, job->output, link.hash, link.size, &record) != 0) {
        (*missing)++;
        return;
    }
    write_record_magnet(&record, name, webs, link.web_count, writer);
}

int tswarmd_magnets_write(const tswarmd *daemon, const tswarmd_job *job, tsw_json_writer *writer, const char **reason) {
    if (job->state != TSWARMD_DONE) {
        *reason = "the download has not finished";
        return 409;
    }
    int missing = 0;
    tsw_json_begin_object(writer);
    tsw_json_key(writer, "magnets");
    tsw_json_begin_array(writer);
    int result = job->is_model ? write_model(daemon, job, writer, &missing) : (write_single(daemon, job, writer, &missing), 0);
    tsw_json_end(writer);
    tsw_json_key(writer, "missing");
    tsw_json_uint(writer, (uint64_t)missing);
    tsw_json_end(writer);
    if (result != 0) {
        *reason = "the saved manifest cannot be read";
        return 409;
    }
    return 200;
}
