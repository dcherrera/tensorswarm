/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_manifest.h
 * @brief A model = a set of files (spec §4.3): canonical bencode, strict validation, manifest id and DHT key.
 *        A manifest parses only if it is canonical (re-encoding gives the same bytes), so unknown fields, unsorted
 *        files and non-canonical bencode are all refused, and a manifest id names exactly one meaning.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_MANIFEST_H
#define TSW_MANIFEST_H

#include <stddef.h>
#include <stdint.h>

#include "../buffer/tsw_byte_buffer.h"
#include "../record/tsw_file_record.h"
#include "tsw_file_type.h"

#define TSW_MANIFEST_VERSION      1
#define TSW_MANIFEST_MAX_BYTES    (1u << 20)
#define TSW_MANIFEST_MAX_FILES    4096
#define TSW_MANIFEST_MAX_TEXT     255     /* name, licence */
#define TSW_MANIFEST_MAX_WEB      8       /* web seeds per file or Ingot form */
#define TSW_MANIFEST_MAX_URL      2048
#define TSW_MANIFEST_MAX_SIZE     (UINT64_C(1) << 48)   /* largest file size accepted (256 TiB) */
#define TSW_MANIFEST_SMALL_FILE   16384u  /* at or below: root = sha256 (one-leaf tree, spec §4.1) */

typedef struct {
    int             present;
    tsw_file_record record;               /* sha256, size and root of the .ingot bytes (root required) */
    int64_t         format;               /* Ingot format version */
    int             has_base;
    uint8_t         base_sha256[32];      /* delta .ingot: decodes only with this base installed */
    char           *web[TSW_MANIFEST_MAX_WEB];
    int             web_count;
} tsw_manifest_ingot;

typedef struct {
    char               path[TSW_PATH_MAX_LENGTH + 1];
    tsw_file_role      role;
    tsw_file_record    record;            /* record.size may be 0 (empty file: nothing to fetch) */
    int                has_root;          /* root absent: learned from peers (claimed level, spec §6.2) */
    char              *web[TSW_MANIFEST_MAX_WEB];
    int                web_count;
    tsw_manifest_ingot ingot;
} tsw_manifest_file;

typedef struct {
    char               name[TSW_MANIFEST_MAX_TEXT + 1];          /* advisory; "" when absent */
    char               licence_spdx[TSW_MANIFEST_MAX_TEXT + 1];  /* required */
    char               licence_file[TSW_PATH_MAX_LENGTH + 1];    /* a role-licence file of the manifest, or "" */
    int                has_source;
    char               hf_repo[TSW_MANIFEST_MAX_TEXT + 1];
    char               hf_revision[41];                          /* 40 lowercase hex */
    int                has_prev;
    uint8_t            prev[32];                                 /* manifest id of the previous revision */
    tsw_manifest_file *files;
    size_t             file_count;
} tsw_manifest;

/** Empty manifest (no files). */
void tsw_manifest_init(tsw_manifest *manifest);
void tsw_manifest_free(tsw_manifest *manifest);

/** Adds a file (path copied; web lists empty). @return the new entry, or NULL (too many files, out of memory). */
tsw_manifest_file *tsw_manifest_add_file(tsw_manifest *manifest, const char *path);

/** Adds a web seed URL to a list (copied). @return 0, or -1 (list full, URL too long or not https). */
int tsw_manifest_add_web(char **web, int *web_count, const char *url);

/** Sorts files by path (byte order), as the canonical form requires. */
void tsw_manifest_sort_files(tsw_manifest *manifest);

/**
 * Canonical bytes of a manifest, after validating it (same rules as parse). @return 0, or -1 with a plain reason in
 * error (capacity bytes).
 */
int tsw_manifest_encode(const tsw_manifest *manifest, tsw_byte_buffer *out, char *error, size_t error_capacity);

/**
 * Parses and validates manifest bytes (≤ 1 MiB, canonical, every rule of spec §4.3 / §18.4).
 * @return 0, or -1 with a plain reason in error; on failure manifest is left empty.
 */
int tsw_manifest_parse(const uint8_t *bytes, size_t length, tsw_manifest *manifest, char *error, size_t error_capacity);

/** Manifest id = SHA-256 of the canonical bytes. */
void tsw_manifest_id(const uint8_t *bytes, size_t length, uint8_t id[32]);

/** K_man(id) = SHA-256("tensorswarm-manifest-v1" ‖ id)[0:20] (spec §5). */
void tsw_manifest_lookup_key(const uint8_t id[32], uint8_t key[20]);

/** Sets record to the empty file (size 0, sha256 of no bytes, root unused). */
void tsw_manifest_empty_record(tsw_file_record *record);

/** The file with this path, or NULL. */
const tsw_manifest_file *tsw_manifest_find_file(const tsw_manifest *manifest, const char *path);

#endif
