/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_manifest.c
 * @brief Implementation of manifest building, validation, canonical encoding and parsing.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_manifest.h"
#include "../bencode/tsw_bencode.h"
#include "../hash/tsw_sha256.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MANIFEST_NODES_PER_FILE 48
#define MANIFEST_MAX_NODES      (64 + TSW_MANIFEST_MAX_FILES * MANIFEST_NODES_PER_FILE)
#define MANIFEST_MAX_REPO       96

static const uint8_t empty_sha256[32] = {
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
};

static int fail(char *error, size_t capacity, const char *format, ...) {
    va_list arguments;
    va_start(arguments, format);
    if (error && capacity) vsnprintf(error, capacity, format, arguments);
    va_end(arguments);
    return -1;
}

void tsw_manifest_init(tsw_manifest *manifest) {
    memset(manifest, 0, sizeof *manifest);
}

static void free_web(char **web, int count) {
    for (int i = 0; i < count; i++) free(web[i]);
}

void tsw_manifest_free(tsw_manifest *manifest) {
    for (size_t i = 0; i < manifest->file_count; i++) {
        free_web(manifest->files[i].web, manifest->files[i].web_count);
        free_web(manifest->files[i].ingot.web, manifest->files[i].ingot.web_count);
    }
    free(manifest->files);
    memset(manifest, 0, sizeof *manifest);
}

tsw_manifest_file *tsw_manifest_add_file(tsw_manifest *manifest, const char *path) {
    if (manifest->file_count >= TSW_MANIFEST_MAX_FILES || strlen(path) > TSW_PATH_MAX_LENGTH) return NULL;
    tsw_manifest_file *grown = realloc(manifest->files, (manifest->file_count + 1) * sizeof *grown);
    if (!grown) return NULL;
    manifest->files = grown;
    tsw_manifest_file *file = &grown[manifest->file_count++];
    memset(file, 0, sizeof *file);
    snprintf(file->path, sizeof file->path, "%s", path);
    file->role = TSW_ROLE_OTHER;
    return file;
}

static int url_is_valid(const char *url, size_t length) {
    if (length < 9 || length > TSW_MANIFEST_MAX_URL || strncmp(url, "https://", 8) != 0) return 0;
    for (size_t i = 0; i < length; i++)
        if ((unsigned char)url[i] < 0x21 || (unsigned char)url[i] > 0x7e) return 0;
    return 1;
}

int tsw_manifest_add_web(char **web, int *web_count, const char *url) {
    size_t length = strnlen(url, TSW_MANIFEST_MAX_URL + 1);
    if (*web_count >= TSW_MANIFEST_MAX_WEB || !url_is_valid(url, length)) return -1;
    char *copy = malloc(length + 1);
    if (!copy) return -1;
    memcpy(copy, url, length + 1);
    web[(*web_count)++] = copy;
    return 0;
}

static int compare_files(const void *left, const void *right) {
    return strcmp(((const tsw_manifest_file *)left)->path, ((const tsw_manifest_file *)right)->path);
}

void tsw_manifest_sort_files(tsw_manifest *manifest) {
    if (manifest->file_count > 1) qsort(manifest->files, manifest->file_count, sizeof *manifest->files, compare_files);
}

/* ---- validation ---- */

static int text_is_printable(const char *text) {
    for (; *text; text++)
        if ((unsigned char)*text < 0x20 || (unsigned char)*text > 0x7e) return 0;
    return 1;
}

static int spdx_is_valid(const char *text) {
    if (!text[0]) return 0;
    for (; *text; text++)
        if (!isalnum((unsigned char)*text) && !strchr(".+-:() ", *text)) return 0;
    return 1;
}

static int hf_repo_is_valid(const char *repo) {
    size_t length = strlen(repo);
    const char *slash = strchr(repo, '/');
    if (length == 0 || length > MANIFEST_MAX_REPO || !slash || slash == repo || !slash[1] || strchr(slash + 1, '/')) return 0;
    for (const char *c = repo; *c; c++)
        if (!isalnum((unsigned char)*c) && !strchr("._-/", *c)) return 0;
    return repo[0] != '.' && slash[1] != '.';
}

static int revision_is_valid(const char *revision) {
    if (strlen(revision) != 40) return 0;
    for (int i = 0; i < 40; i++)
        if (!isdigit((unsigned char)revision[i]) && !(revision[i] >= 'a' && revision[i] <= 'f')) return 0;
    return 1;
}

static int web_list_is_valid(char *const *web, int count) {
    if (count < 0 || count > TSW_MANIFEST_MAX_WEB) return 0;
    for (int i = 0; i < count; i++)
        if (!web[i] || !url_is_valid(web[i], strnlen(web[i], TSW_MANIFEST_MAX_URL + 1))) return 0;
    return 1;
}

static int record_sizes_are_valid(const tsw_file_record *record, int has_root) {
    if (record->size > TSW_MANIFEST_MAX_SIZE) return 0;
    if (record->size == 0) return memcmp(record->sha256, empty_sha256, 32) == 0 && !has_root;
    if (has_root && record->size <= TSW_MANIFEST_SMALL_FILE) return memcmp(record->pieces_root, record->sha256, 32) == 0;
    return 1;
}

static int validate_file(const tsw_manifest_file *file, char *error, size_t capacity) {
    if (!tsw_path_is_safe(file->path)) return fail(error, capacity, "unsafe path \"%.64s\"", file->path);
    if (!tsw_file_type_is_allowed(file->path)) return fail(error, capacity, "refused file type: %s", file->path);
    if (!tsw_file_role_name(file->role)) return fail(error, capacity, "%s: bad role", file->path);
    if (!record_sizes_are_valid(&file->record, file->has_root))
        return fail(error, capacity, "%s: size, sha256 and root disagree", file->path);
    if (!web_list_is_valid(file->web, file->web_count)) return fail(error, capacity, "%s: bad web seed", file->path);
    const tsw_manifest_ingot *ingot = &file->ingot;
    if (!ingot->present) return 0;
    if (file->record.size == 0 || ingot->record.size == 0 || !record_sizes_are_valid(&ingot->record, 1) ||
        ingot->format < 1 || ingot->format > 255 || !web_list_is_valid(ingot->web, ingot->web_count))
        return fail(error, capacity, "%s: bad Ingot form", file->path);
    return 0;
}

static int compare_text(const void *left, const void *right) {
    return strcmp(*(char *const *)left, *(char *const *)right);
}

/* Lower-cased paths, sorted: equal neighbours = same file on a case-insensitive disk; "p/" prefix = file vs dir. */
static int check_path_collisions(const tsw_manifest *manifest, char *error, size_t capacity) {
    size_t count = manifest->file_count;
    char (*lowered)[TSW_PATH_MAX_LENGTH + 2] = malloc(count * sizeof *lowered);
    char **sorted = malloc(count * sizeof *sorted);
    int result = 0;
    if (!lowered || !sorted) result = fail(error, capacity, "out of memory");
    for (size_t i = 0; result == 0 && i < count; i++) {
        size_t n = 0;
        for (; manifest->files[i].path[n]; n++) lowered[i][n] = (char)tolower((unsigned char)manifest->files[i].path[n]);
        lowered[i][n] = '\0';
        sorted[i] = lowered[i];
    }
    if (result == 0) qsort(sorted, count, sizeof *sorted, compare_text);
    for (size_t i = 0; result == 0 && i < count; i++) {
        size_t length = strlen(sorted[i]);
        if (i + 1 < count && strcmp(sorted[i], sorted[i + 1]) == 0)
            result = fail(error, capacity, "two files differ only in case: %s", sorted[i]);
        for (size_t j = i + 1; result == 0 && j < count && strncmp(sorted[j], sorted[i], length) == 0; j++)
            if (sorted[j][length] == '/') result = fail(error, capacity, "%s is both a file and a directory", sorted[i]);
    }
    free(lowered);
    free(sorted);
    return result;
}

static int validate_files(const tsw_manifest *manifest, char *error, size_t capacity) {
    if (manifest->file_count == 0 || manifest->file_count > TSW_MANIFEST_MAX_FILES)
        return fail(error, capacity, "a manifest lists 1 to %d files", TSW_MANIFEST_MAX_FILES);
    for (size_t i = 0; i < manifest->file_count; i++) {
        if (validate_file(&manifest->files[i], error, capacity) != 0) return -1;
        if (i > 0 && strcmp(manifest->files[i - 1].path, manifest->files[i].path) >= 0)
            return fail(error, capacity, "files not sorted by path, or listed twice: %s", manifest->files[i].path);
    }
    return check_path_collisions(manifest, error, capacity);
}

static int validate(const tsw_manifest *manifest, char *error, size_t capacity) {
    if (!text_is_printable(manifest->name)) return fail(error, capacity, "name has non-printable bytes");
    if (!spdx_is_valid(manifest->licence_spdx)) return fail(error, capacity, "no licence (a manifest must name one)");
    if (manifest->has_source && (!hf_repo_is_valid(manifest->hf_repo) || !revision_is_valid(manifest->hf_revision)))
        return fail(error, capacity, "bad source (hf_repo \"org/name\", revision 40 hex)");
    if (validate_files(manifest, error, capacity) != 0) return -1;
    if (manifest->licence_file[0]) {
        const tsw_manifest_file *licence = tsw_manifest_find_file(manifest, manifest->licence_file);
        if (!licence || licence->role != TSW_ROLE_LICENCE)
            return fail(error, capacity, "licence file %.64s is not a licence entry of the manifest", manifest->licence_file);
    }
    return 0;
}

const tsw_manifest_file *tsw_manifest_find_file(const tsw_manifest *manifest, const char *path) {
    for (size_t i = 0; i < manifest->file_count; i++)
        if (strcmp(manifest->files[i].path, path) == 0) return &manifest->files[i];
    return NULL;
}

/* ---- canonical encoding (keys in byte order) ---- */

static void write_web(tsw_bencode_writer *writer, char *const *web, int count) {
    if (count == 0) return;
    tsw_bencode_write_key(writer, "web");
    tsw_bencode_begin_list(writer);
    for (int i = 0; i < count; i++) tsw_bencode_write_text(writer, web[i]);
    tsw_bencode_end(writer);
}

static void write_ingot(tsw_bencode_writer *writer, const tsw_manifest_ingot *ingot) {
    tsw_bencode_write_key(writer, "ingot");
    tsw_bencode_begin_dict(writer);
    if (ingot->has_base) {
        tsw_bencode_write_key(writer, "base_sha256");
        tsw_bencode_write_string(writer, ingot->base_sha256, 32);
    }
    tsw_bencode_write_key(writer, "format");
    tsw_bencode_write_integer(writer, ingot->format);
    tsw_bencode_write_key(writer, "root");
    tsw_bencode_write_string(writer, ingot->record.pieces_root, 32);
    tsw_bencode_write_key(writer, "sha256");
    tsw_bencode_write_string(writer, ingot->record.sha256, 32);
    tsw_bencode_write_key(writer, "size");
    tsw_bencode_write_integer(writer, (int64_t)ingot->record.size);
    write_web(writer, ingot->web, ingot->web_count);
    tsw_bencode_end(writer);
}

static void write_file(tsw_bencode_writer *writer, const tsw_manifest_file *file) {
    tsw_bencode_begin_dict(writer);
    if (file->ingot.present) write_ingot(writer, &file->ingot);
    tsw_bencode_write_key(writer, "path");
    tsw_bencode_write_text(writer, file->path);
    tsw_bencode_write_key(writer, "role");
    tsw_bencode_write_text(writer, tsw_file_role_name(file->role));
    if (file->has_root) {
        tsw_bencode_write_key(writer, "root");
        tsw_bencode_write_string(writer, file->record.pieces_root, 32);
    }
    tsw_bencode_write_key(writer, "sha256");
    tsw_bencode_write_string(writer, file->record.sha256, 32);
    tsw_bencode_write_key(writer, "size");
    tsw_bencode_write_integer(writer, (int64_t)file->record.size);
    write_web(writer, file->web, file->web_count);
    tsw_bencode_end(writer);
}

static void write_top_level(tsw_bencode_writer *writer, const tsw_manifest *manifest) {
    tsw_bencode_begin_dict(writer);
    tsw_bencode_write_key(writer, "alg");
    tsw_bencode_begin_dict(writer);
    tsw_bencode_write_key(writer, "hash");
    tsw_bencode_write_text(writer, "sha256");
    tsw_bencode_write_key(writer, "tree");
    tsw_bencode_write_text(writer, "bep52");
    tsw_bencode_end(writer);
    tsw_bencode_write_key(writer, "files");
    tsw_bencode_begin_list(writer);
    for (size_t i = 0; i < manifest->file_count; i++) write_file(writer, &manifest->files[i]);
    tsw_bencode_end(writer);
    tsw_bencode_write_key(writer, "licence");
    tsw_bencode_begin_dict(writer);
    if (manifest->licence_file[0]) {
        tsw_bencode_write_key(writer, "file");
        tsw_bencode_write_text(writer, manifest->licence_file);
    }
    tsw_bencode_write_key(writer, "spdx");
    tsw_bencode_write_text(writer, manifest->licence_spdx);
    tsw_bencode_end(writer);
    if (manifest->name[0]) {
        tsw_bencode_write_key(writer, "name");
        tsw_bencode_write_text(writer, manifest->name);
    }
    if (manifest->has_prev) {
        tsw_bencode_write_key(writer, "prev");
        tsw_bencode_write_string(writer, manifest->prev, 32);
    }
    if (manifest->has_source) {
        tsw_bencode_write_key(writer, "source");
        tsw_bencode_begin_dict(writer);
        tsw_bencode_write_key(writer, "hf_repo");
        tsw_bencode_write_text(writer, manifest->hf_repo);
        tsw_bencode_write_key(writer, "revision");
        tsw_bencode_write_text(writer, manifest->hf_revision);
        tsw_bencode_end(writer);
    }
    tsw_bencode_write_key(writer, "tensorswarm");
    tsw_bencode_write_integer(writer, TSW_MANIFEST_VERSION);
    tsw_bencode_end(writer);
}

int tsw_manifest_encode(const tsw_manifest *manifest, tsw_byte_buffer *out, char *error, size_t error_capacity) {
    if (validate(manifest, error, error_capacity) != 0) return -1;
    size_t start = out->length;
    tsw_bencode_writer writer;
    tsw_bencode_writer_init(&writer, out);
    write_top_level(&writer, manifest);
    if (tsw_bencode_writer_status(&writer) != 0 || out->out_of_memory) return fail(error, error_capacity, "cannot encode");
    if (out->length - start > TSW_MANIFEST_MAX_BYTES) return fail(error, error_capacity, "manifest over 1 MiB");
    return 0;
}

/* ---- parsing ---- */

typedef struct {
    const tsw_bencode_document *document;
    char                       *error;
    size_t                      capacity;
} manifest_reader;

static long find_typed(const manifest_reader *reader, long dict, const char *key, tsw_bencode_type type) {
    long value = tsw_bencode_dict_find(reader->document, (size_t)dict, key);
    return value >= 0 && reader->document->nodes[value].type == type ? value : -1;
}

/* Copies a string field into out (NUL-free, < capacity). @return 1 copied, 0 absent, -1 bad. */
static int read_text(const manifest_reader *reader, long dict, const char *key, char *out, size_t capacity) {
    if (tsw_bencode_dict_find(reader->document, (size_t)dict, key) < 0) return 0;
    long value = find_typed(reader, dict, key, TSW_BENCODE_STRING);
    if (value < 0) return -1;
    const tsw_bencode_node *node = &reader->document->nodes[value];
    if (node->string_length >= capacity || memchr(node->string, 0, node->string_length)) return -1;
    memcpy(out, node->string, node->string_length);
    out[node->string_length] = '\0';
    return 1;
}

/* @return 1 copied, 0 absent, -1 present but not 32 bytes. */
static int read_hash(const manifest_reader *reader, long dict, const char *key, uint8_t out[32]) {
    if (tsw_bencode_dict_find(reader->document, (size_t)dict, key) < 0) return 0;
    long value = find_typed(reader, dict, key, TSW_BENCODE_STRING);
    if (value < 0 || reader->document->nodes[value].string_length != 32) return -1;
    memcpy(out, reader->document->nodes[value].string, 32);
    return 1;
}

static int read_size(const manifest_reader *reader, long dict, uint64_t *size) {
    long value = find_typed(reader, dict, "size", TSW_BENCODE_INTEGER);
    if (value < 0 || reader->document->nodes[value].integer < 0) return -1;
    *size = (uint64_t)reader->document->nodes[value].integer;
    return 0;
}

static int read_web(const manifest_reader *reader, long dict, char **web, int *count) {
    if (tsw_bencode_dict_find(reader->document, (size_t)dict, "web") < 0) return 0;
    long list = find_typed(reader, dict, "web", TSW_BENCODE_LIST);
    if (list < 0 || reader->document->nodes[list].child_count > TSW_MANIFEST_MAX_WEB) return -1;
    for (size_t i = 0; i < reader->document->nodes[list].child_count; i++) {
        long item = tsw_bencode_child(reader->document, (size_t)list, i);
        const tsw_bencode_node *node = &reader->document->nodes[item];
        char url[TSW_MANIFEST_MAX_URL + 1];
        if (node->type != TSW_BENCODE_STRING || node->string_length > TSW_MANIFEST_MAX_URL) return -1;
        memcpy(url, node->string, node->string_length);
        url[node->string_length] = '\0';
        if (strlen(url) != node->string_length || tsw_manifest_add_web(web, count, url) != 0) return -1;
    }
    return 0;
}

static int read_ingot(const manifest_reader *reader, long dict, tsw_manifest_ingot *ingot) {
    long format = find_typed(reader, dict, "format", TSW_BENCODE_INTEGER);
    ingot->present = 1;
    if (format < 0 || read_size(reader, dict, &ingot->record.size) != 0) return -1;
    ingot->format = reader->document->nodes[format].integer;
    if (read_hash(reader, dict, "sha256", ingot->record.sha256) != 1 || read_hash(reader, dict, "root", ingot->record.pieces_root) != 1)
        return -1;
    int base = read_hash(reader, dict, "base_sha256", ingot->base_sha256);
    if (base < 0) return -1;
    ingot->has_base = base;
    return read_web(reader, dict, ingot->web, &ingot->web_count);
}

static int read_file(const manifest_reader *reader, long dict, tsw_manifest *manifest) {
    char path[TSW_PATH_MAX_LENGTH + 1], role[16];
    if (reader->document->nodes[dict].type != TSW_BENCODE_DICT) return -1;
    if (read_text(reader, dict, "path", path, sizeof path) != 1 || read_text(reader, dict, "role", role, sizeof role) != 1) return -1;
    tsw_manifest_file *file = tsw_manifest_add_file(manifest, path);
    int role_value = tsw_file_role_parse(role, strlen(role));
    if (!file || role_value < 0) return -1;
    file->role = (tsw_file_role)role_value;
    if (read_size(reader, dict, &file->record.size) != 0 || read_hash(reader, dict, "sha256", file->record.sha256) != 1) return -1;
    int root = read_hash(reader, dict, "root", file->record.pieces_root);
    if (root < 0) return -1;
    file->has_root = root;
    if (read_web(reader, dict, file->web, &file->web_count) != 0) return -1;
    if (tsw_bencode_dict_find(reader->document, (size_t)dict, "ingot") < 0) return 0;
    long ingot = find_typed(reader, dict, "ingot", TSW_BENCODE_DICT);
    return ingot < 0 ? -1 : read_ingot(reader, ingot, &file->ingot);
}

static int read_top_level(const manifest_reader *reader, tsw_manifest *manifest) {
    long version = find_typed(reader, 0, "tensorswarm", TSW_BENCODE_INTEGER);
    if (version < 0 || reader->document->nodes[version].integer != TSW_MANIFEST_VERSION)
        return fail(reader->error, reader->capacity, "not a version %d manifest", TSW_MANIFEST_VERSION);
    long licence = find_typed(reader, 0, "licence", TSW_BENCODE_DICT);
    if (licence < 0 || read_text(reader, licence, "spdx", manifest->licence_spdx, sizeof manifest->licence_spdx) != 1)
        return fail(reader->error, reader->capacity, "no licence (a manifest must name one)");
    if (read_text(reader, licence, "file", manifest->licence_file, sizeof manifest->licence_file) < 0 ||
        read_text(reader, 0, "name", manifest->name, sizeof manifest->name) < 0)
        return fail(reader->error, reader->capacity, "bad licence file or name");
    int prev = read_hash(reader, 0, "prev", manifest->prev);
    if (prev < 0) return fail(reader->error, reader->capacity, "bad prev");
    manifest->has_prev = prev;
    if (tsw_bencode_dict_find(reader->document, 0, "source") >= 0) {
        long source = find_typed(reader, 0, "source", TSW_BENCODE_DICT);
        if (source < 0 || read_text(reader, source, "hf_repo", manifest->hf_repo, sizeof manifest->hf_repo) != 1 ||
            read_text(reader, source, "revision", manifest->hf_revision, sizeof manifest->hf_revision) != 1)
            return fail(reader->error, reader->capacity, "bad source");
        manifest->has_source = 1;
    }
    long files = find_typed(reader, 0, "files", TSW_BENCODE_LIST);
    if (files < 0 || reader->document->nodes[files].child_count > TSW_MANIFEST_MAX_FILES)
        return fail(reader->error, reader->capacity, "files missing or over %d", TSW_MANIFEST_MAX_FILES);
    for (size_t i = 0; i < reader->document->nodes[files].child_count; i++)
        if (read_file(reader, tsw_bencode_child(reader->document, (size_t)files, i), manifest) != 0)
            return fail(reader->error, reader->capacity, "file entry %zu is malformed", i);
    return 0;
}

/* Bencode nodes take at least 2 input bytes each, so a short manifest needs few. */
static size_t node_budget(size_t length) {
    size_t budget = length / 2 + 2;
    return budget < MANIFEST_MAX_NODES ? budget : MANIFEST_MAX_NODES;
}

int tsw_manifest_parse(const uint8_t *bytes, size_t length, tsw_manifest *manifest, char *error, size_t error_capacity) {
    tsw_manifest_init(manifest);
    if (length == 0 || length > TSW_MANIFEST_MAX_BYTES) return fail(error, error_capacity, "manifest is empty or over 1 MiB");
    size_t capacity = node_budget(length);
    tsw_bencode_node *nodes = malloc(capacity * sizeof *nodes);
    if (!nodes) return fail(error, error_capacity, "out of memory");
    tsw_bencode_document document = { nodes, capacity, 0 };
    manifest_reader reader = { &document, error, error_capacity };
    int result = 0;
    if (tsw_bencode_decode(bytes, length, &document) != 0 || nodes[0].type != TSW_BENCODE_DICT)
        result = fail(error, error_capacity, "not canonical bencode, or too many entries");
    if (result == 0) result = read_top_level(&reader, manifest);
    free(nodes);
    tsw_byte_buffer canonical;
    tsw_byte_buffer_init(&canonical);
    if (result == 0) result = tsw_manifest_encode(manifest, &canonical, error, error_capacity);
    if (result == 0 && (canonical.length != length || memcmp(canonical.bytes, bytes, length) != 0))
        result = fail(error, error_capacity, "not in canonical form (unknown field or field order)");
    tsw_byte_buffer_free(&canonical);
    if (result != 0) tsw_manifest_free(manifest);
    return result;
}

void tsw_manifest_id(const uint8_t *bytes, size_t length, uint8_t id[32]) {
    tsw_sha256_digest(bytes, length, id);
}

void tsw_manifest_lookup_key(const uint8_t id[32], uint8_t key[20]) {
    static const char tag[] = "tensorswarm-manifest-v1";
    tsw_sha256_context context;
    uint8_t digest[32];
    tsw_sha256_init(&context);
    tsw_sha256_update(&context, tag, sizeof tag - 1);
    tsw_sha256_update(&context, id, 32);
    tsw_sha256_final(&context, digest);
    memcpy(key, digest, 20);
}

void tsw_manifest_empty_record(tsw_file_record *record) {
    memset(record, 0, sizeof *record);
    memcpy(record->sha256, empty_sha256, 32);
}
