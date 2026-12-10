/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_hf_listing.h
 * @brief Reads Hugging Face API replies for `tswarm manifest from-hf`: the model info (commit, gated, private,
 *        licence) and the recursive tree (paths, sizes, LFS sha256). Pure parsing; the HTTP fetch is the caller's.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_HF_LISTING_H
#define TSW_HF_LISTING_H

#include <stddef.h>
#include <stdint.h>

#include "tsw_file_type.h"
#include "tsw_manifest.h"

#define TSW_HF_MAX_REPLY  (8u << 20)   /* largest API reply read */
#define TSW_HF_MAX_FILES  10000

typedef struct {
    char     path[TSW_PATH_MAX_LENGTH + 1];   /* "" when the repo path is over 255 bytes or not plain text */
    uint64_t size;
    int      is_lfs;                          /* sha256 known from lfs.oid */
    uint8_t  sha256[32];
} tsw_hf_file;

typedef struct {
    char         commit[41];
    int          gated;          /* the repo asks users to accept terms before download */
    int          is_private;
    char         licence_spdx[TSW_MANIFEST_MAX_TEXT + 1];   /* "" when the repo names none */
    tsw_hf_file *files;
    size_t       file_count;
} tsw_hf_listing;

void tsw_hf_listing_init(tsw_hf_listing *listing);
void tsw_hf_listing_free(tsw_hf_listing *listing);

/**
 * `GET /api/models/<repo>/revision/<rev>` reply: commit (`sha`), `gated`, `private`, licence (`cardData.license`,
 * else a `license:` tag), mapped to SPDX ids where known (apache-2.0 → Apache-2.0), else `LicenseRef-hf-<id>`.
 * @return 0, or -1 with a reason in error.
 */
int tsw_hf_parse_model_info(const uint8_t *json, size_t length, tsw_hf_listing *listing, char *error, size_t capacity);

/**
 * `GET /api/models/<repo>/tree/<commit>?recursive=true` reply (one page): appends every `"type": "file"` entry.
 * @return 0, or -1 with a reason in error.
 */
int tsw_hf_parse_tree(const uint8_t *json, size_t length, tsw_hf_listing *listing, char *error, size_t capacity);

/**
 * The `rel="next"` URL of an HTTP `Link` header block (pagination), copied to out. Only https URLs are taken.
 * @return 1 found, 0 none, -1 too long or not https.
 */
int tsw_hf_next_page(const char *headers, size_t length, char *out, size_t capacity);

#endif
