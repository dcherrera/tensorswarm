/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_hf_listing.c
 * @brief Implementation of the Hugging Face model info, tree and pagination readers.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_hf_listing.h"
#include "../hash/tsw_hex.h"
#include "../json/tsw_json.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define HF_MAX_NODES 400000

static int fail(char *error, size_t capacity, const char *format, ...) {
    va_list arguments;
    va_start(arguments, format);
    if (error && capacity) vsnprintf(error, capacity, format, arguments);
    va_end(arguments);
    return -1;
}

void tsw_hf_listing_init(tsw_hf_listing *listing) {
    memset(listing, 0, sizeof *listing);
}

void tsw_hf_listing_free(tsw_hf_listing *listing) {
    free(listing->files);
    memset(listing, 0, sizeof *listing);
}

typedef struct {
    tsw_json_node    *nodes;
    tsw_json_document document;
} parsed_json;

static int parse_json(const uint8_t *json, size_t length, parsed_json *parsed) {
    if (length == 0 || length > TSW_HF_MAX_REPLY) return -1;
    size_t capacity = length / 2 + 2 < HF_MAX_NODES ? length / 2 + 2 : HF_MAX_NODES;
    parsed->nodes = malloc(capacity * sizeof *parsed->nodes);
    parsed->document = (tsw_json_document){ parsed->nodes, capacity, 0 };
    if (!parsed->nodes || tsw_json_parse(json, length, &parsed->document) != 0) {
        free(parsed->nodes);
        return -1;
    }
    return 0;
}

/* HF licence ids (lowercase) that have an SPDX id spelled differently. */
static void map_licence(const char *hf_id, char *out, size_t capacity) {
    static const char *const map[][2] = {
        { "apache-2.0", "Apache-2.0" }, { "mit", "MIT" }, { "bsd-2-clause", "BSD-2-Clause" },
        { "bsd-3-clause", "BSD-3-Clause" }, { "cc0-1.0", "CC0-1.0" }, { "cc-by-4.0", "CC-BY-4.0" },
        { "cc-by-sa-4.0", "CC-BY-SA-4.0" }, { "cc-by-nc-4.0", "CC-BY-NC-4.0" }, { "cc-by-nc-sa-4.0", "CC-BY-NC-SA-4.0" },
        { "gpl-3.0", "GPL-3.0-only" }, { "lgpl-3.0", "LGPL-3.0-only" }, { "agpl-3.0", "AGPL-3.0-only" },
        { "mpl-2.0", "MPL-2.0" }, { "unlicense", "Unlicense" }, { "openrail", "LicenseRef-hf-openrail" },
    };
    for (size_t i = 0; i < sizeof map / sizeof map[0]; i++)
        if (strcmp(hf_id, map[i][0]) == 0) {
            snprintf(out, capacity, "%s", map[i][1]);
            return;
        }
    snprintf(out, capacity, "LicenseRef-hf-%s", hf_id);
}

static int licence_id_is_plain(const char *id) {
    if (!id[0] || strlen(id) > 64) return 0;
    for (; *id; id++)
        if (!isalnum((unsigned char)*id) && *id != '.' && *id != '-') return 0;
    return 1;
}

/* cardData.license (a string, or the first of a list), else the first "license:<id>" tag. */
static void read_licence(const tsw_json_document *document, tsw_hf_listing *listing) {
    char id[128] = "";
    long card = tsw_json_object_find(document, 0, "cardData");
    long licence = card >= 0 ? tsw_json_object_find(document, (size_t)card, "license") : -1;
    if (licence >= 0 && document->nodes[licence].type == TSW_JSON_ARRAY) licence = tsw_json_child(document, (size_t)licence, 0);
    if (licence >= 0 && tsw_json_string_copy(document, licence, id, sizeof id) < 0) id[0] = '\0';
    long tags = tsw_json_object_find(document, 0, "tags");
    for (size_t i = 0; !id[0] && tags >= 0 && i < document->nodes[tags].child_count; i++) {
        char tag[136];   /* "license:" + at most 127 bytes of id */
        if (tsw_json_string_copy(document, tsw_json_child(document, (size_t)tags, i), tag, sizeof tag) > 8 &&
            strncmp(tag, "license:", 8) == 0)
            snprintf(id, sizeof id, "%s", tag + 8);
    }
    for (char *c = id; *c; c++) *c = (char)tolower((unsigned char)*c);
    if (licence_id_is_plain(id)) map_licence(id, listing->licence_spdx, sizeof listing->licence_spdx);
}

int tsw_hf_parse_model_info(const uint8_t *json, size_t length, tsw_hf_listing *listing, char *error, size_t capacity) {
    parsed_json parsed;
    if (parse_json(json, length, &parsed) != 0) return fail(error, capacity, "model info is not valid JSON");
    const tsw_json_document *document = &parsed.document;
    int result = 0;
    long sha = tsw_json_object_find(document, 0, "sha");
    if (tsw_json_string_copy(document, sha, listing->commit, sizeof listing->commit) != 40)
        result = fail(error, capacity, "model info has no 40-hex commit (sha)");
    for (int i = 0; result == 0 && i < 40; i++)
        if (!isxdigit((unsigned char)listing->commit[i]) || isupper((unsigned char)listing->commit[i]))
            result = fail(error, capacity, "model info commit is not lowercase hex");
    long gated = tsw_json_object_find(document, 0, "gated");
    listing->gated = gated >= 0 && document->nodes[gated].type != TSW_JSON_FALSE && document->nodes[gated].type != TSW_JSON_NULL;
    long private_flag = tsw_json_object_find(document, 0, "private");
    listing->is_private = private_flag >= 0 && document->nodes[private_flag].type == TSW_JSON_TRUE;
    if (result == 0) read_licence(document, listing);
    free(parsed.nodes);
    return result;
}

/* One tree entry. @return 0 (added or skipped: not a file), or -1 malformed. */
static int read_tree_entry(const tsw_json_document *document, long entry, tsw_hf_listing *listing) {
    char type[16], path[TSW_PATH_MAX_LENGTH + 2], oid[65];
    if (document->nodes[entry].type != TSW_JSON_OBJECT) return -1;
    if (tsw_json_string_copy(document, tsw_json_object_find(document, (size_t)entry, "type"), type, sizeof type) < 0) return -1;
    if (strcmp(type, "file") != 0) return 0;
    if (listing->file_count >= TSW_HF_MAX_FILES) return -1;
    tsw_hf_file file;
    memset(&file, 0, sizeof file);
    long path_length = tsw_json_string_copy(document, tsw_json_object_find(document, (size_t)entry, "path"), path, sizeof path);
    if (path_length > 0 && path_length <= TSW_PATH_MAX_LENGTH) memcpy(file.path, path, (size_t)path_length + 1);
    if (tsw_json_unsigned(document, tsw_json_object_find(document, (size_t)entry, "size"), &file.size) != 0) return -1;
    long lfs = tsw_json_object_find(document, (size_t)entry, "lfs");
    if (lfs >= 0 && document->nodes[lfs].type == TSW_JSON_OBJECT) {
        uint64_t lfs_size;
        if (tsw_json_string_copy(document, tsw_json_object_find(document, (size_t)lfs, "oid"), oid, sizeof oid) != 64 ||
            tsw_hex_decode(oid, file.sha256, 32) != 0 ||
            tsw_json_unsigned(document, tsw_json_object_find(document, (size_t)lfs, "size"), &lfs_size) != 0 || lfs_size != file.size)
            return -1;
        file.is_lfs = 1;
    }
    tsw_hf_file *grown = realloc(listing->files, (listing->file_count + 1) * sizeof *grown);
    if (!grown) return -1;
    listing->files = grown;
    listing->files[listing->file_count++] = file;
    return 0;
}

int tsw_hf_parse_tree(const uint8_t *json, size_t length, tsw_hf_listing *listing, char *error, size_t capacity) {
    parsed_json parsed;
    if (parse_json(json, length, &parsed) != 0) return fail(error, capacity, "tree listing is not valid JSON");
    const tsw_json_document *document = &parsed.document;
    int result = document->nodes[0].type == TSW_JSON_ARRAY ? 0 : fail(error, capacity, "tree listing is not a list");
    size_t count = result == 0 ? document->nodes[0].child_count : 0;
    long entry = 1;
    for (size_t i = 0; result == 0 && i < count; i++) {
        if (read_tree_entry(document, entry, listing) != 0)
            result = fail(error, capacity, "tree entry %zu is malformed (or over %d files)", i, TSW_HF_MAX_FILES);
        entry += (long)document->nodes[entry].subtree_size;
    }
    free(parsed.nodes);
    return result;
}

/* One Link header line: `<url>; rel="prev", <url>; rel="next"`. @return 1 next found, 0 none, -1 bad URL. */
static int next_link_in_line(const char *line, size_t line_length, char *out, size_t capacity) {
    const char *end = line + line_length;
    const char *open = memchr(line, '<', line_length);
    while (open) {
        const char *close = memchr(open, '>', (size_t)(end - open));
        if (!close) return 0;
        const char *next_open = memchr(close, '<', (size_t)(end - close));
        const char *segment_end = next_open ? next_open : end;
        int is_next = 0;
        for (const char *p = close; p + 10 <= segment_end && !is_next; p++) is_next = strncmp(p, "rel=\"next\"", 10) == 0;
        if (is_next) {
            size_t url_length = (size_t)(close - open - 1);
            if (url_length + 1 > capacity || url_length < 9 || strncmp(open + 1, "https://", 8) != 0) return -1;
            for (size_t i = 0; i < url_length; i++)
                if ((unsigned char)open[1 + i] < 0x21 || (unsigned char)open[1 + i] > 0x7e) return -1;
            memcpy(out, open + 1, url_length);
            out[url_length] = '\0';
            return 1;
        }
        open = next_open;
    }
    return 0;
}

int tsw_hf_next_page(const char *headers, size_t length, char *out, size_t capacity) {
    size_t line_start = 0;
    while (line_start < length) {
        const char *line = headers + line_start;
        const char *end = memchr(line, '\n', length - line_start);
        size_t line_length = end ? (size_t)(end - line) : length - line_start;
        line_start += line_length + 1;
        if (line_length < 5 || strncasecmp(line, "link:", 5) != 0) continue;
        int found = next_link_in_line(line, line_length, out, capacity);
        if (found != 0) return found;
    }
    return 0;
}
