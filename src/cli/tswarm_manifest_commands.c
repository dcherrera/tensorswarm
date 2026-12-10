/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_manifest_commands.c
 * @brief Implementation of `tswarm manifest build | from-hf | show`.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tswarm_manifest_commands.h"
#include "../hash/tsw_hex.h"
#include "../ingot/tsw_ingot_decode.h"
#include "../manifest/tsw_hf_listing.h"
#include "../manifest/tsw_link.h"
#include "../net/tsw_http_get.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define HF_DEFAULT_BASE       "https://huggingface.co"
#define HF_MAX_SMALL_FILE     (64u << 20)   /* non-LFS files are downloaded and hashed; larger ones refused */
#define HF_MAX_PAGES          16
#define BUILD_MAX_DEPTH       16
#define ERROR_TEXT            256

static int usage(void) {
    fprintf(stderr,
            "usage: tswarm manifest build <dir> --licence SPDX [--licence-file PATH] [--name NAME] -o OUT [--ingot]\n"
            "       tswarm manifest from-hf <org/name> [REVISION] [--local DIR [--ingot]] -o OUT\n"
            "                               [--hf-base URL --web-protocols CURL_PROTO]   (tests only)\n"
            "       tswarm manifest show <manifest file>\n");
    return 2;
}

static int write_whole_file(const char *path, const uint8_t *bytes, size_t length) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0644);
    if (fd < 0) return -1;
    size_t done = 0;
    while (done < length) {
        ssize_t wrote = write(fd, bytes + done, length - done);
        if (wrote < 0 && errno == EINTR) continue;
        if (wrote <= 0) break;
        done += (size_t)wrote;
    }
    return close(fd) == 0 && done == length ? 0 : -1;
}

/* Encodes, writes and announces the result. @return exit code. */
static int save_manifest(tsw_manifest *manifest, const char *out_path) {
    char error[ERROR_TEXT], link[200], id_hex[65];
    tsw_byte_buffer bytes;
    tsw_byte_buffer_init(&bytes);
    tsw_manifest_sort_files(manifest);
    int result = tsw_manifest_encode(manifest, &bytes, error, sizeof error);
    if (result != 0) fprintf(stderr, "tswarm: manifest refused: %s\n", error);
    else if (write_whole_file(out_path, bytes.bytes, bytes.length) != 0) {
        fprintf(stderr, "tswarm: cannot write %s\n", out_path);
        result = -1;
    } else {
        uint8_t id[32];
        tsw_manifest_id(bytes.bytes, bytes.length, id);
        tsw_hex_encode(id, 32, id_hex);
        tsw_link_format_manifest(id, bytes.length, link, sizeof link);
        printf("manifest %s\nsize %zu\nfiles %zu\nlink %s\n", id_hex, bytes.length, manifest->file_count, link);
    }
    tsw_byte_buffer_free(&bytes);
    return result == 0 ? 0 : 1;
}

/* ---- build ---- */

typedef struct {
    char   **paths;
    size_t   count;
} path_list;

static int list_append(path_list *list, const char *path) {
    char **grown = realloc(list->paths, (list->count + 1) * sizeof *grown);
    char *copy = strdup(path);
    if (!grown || !copy) {
        free(copy);
        if (grown) list->paths = grown;
        return -1;
    }
    list->paths = grown;
    list->paths[list->count++] = copy;
    return 0;
}

/* Collects regular files under root/relative (hidden entries skipped, symlinked directories not followed). */
static int collect_files(const char *root, const char *relative, int depth, path_list *list) {
    char directory[4096];
    snprintf(directory, sizeof directory, "%s%s%s", root, relative[0] ? "/" : "", relative);
    DIR *handle = opendir(directory);
    if (!handle || depth > BUILD_MAX_DEPTH) {
        if (handle) closedir(handle);
        fprintf(stderr, "tswarm: cannot read directory %s\n", directory);
        return -1;
    }
    int result = 0;
    struct dirent *entry;
    while (result == 0 && (entry = readdir(handle)) != NULL) {
        if (entry->d_name[0] == '.') continue;
        char child[4096], full[4096];
        snprintf(child, sizeof child, "%s%s%s", relative, relative[0] ? "/" : "", entry->d_name);
        if (snprintf(full, sizeof full, "%s/%s", root, child) >= (int)sizeof full) continue;
        struct stat link_status, status;
        if (lstat(full, &link_status) != 0 || stat(full, &status) != 0) continue;
        if (S_ISDIR(status.st_mode) && !S_ISLNK(link_status.st_mode)) result = collect_files(root, child, depth + 1, list);
        else if (S_ISREG(status.st_mode)) result = list_append(list, child);
    }
    closedir(handle);
    return result;
}

static int add_local_file(tsw_manifest *manifest, const char *root, const char *path) {
    char full[4096];
    snprintf(full, sizeof full, "%s/%s", root, path);
    tsw_manifest_file *file = tsw_manifest_add_file(manifest, path);
    if (!file) return -1;
    file->role = tsw_file_type_guess_role(path);
    int computed = tsw_file_record_compute(full, &file->record, NULL);
    if (computed == -2) {   /* empty file: nothing to fetch, but it is part of the model */
        tsw_manifest_empty_record(&file->record);
        return 0;
    }
    if (computed != 0) {
        fprintf(stderr, "tswarm: cannot read %s\n", full);
        return -1;
    }
    file->has_root = 1;
    return 0;
}

/* Default licence file: a top-level licence entry. */
static void pick_licence_file(tsw_manifest *manifest) {
    for (size_t i = 0; i < manifest->file_count && !manifest->licence_file[0]; i++)
        if (manifest->files[i].role == TSW_ROLE_LICENCE && !strchr(manifest->files[i].path, '/'))
            snprintf(manifest->licence_file, sizeof manifest->licence_file, "%s", manifest->files[i].path);
}

/* Keeps allowed, safe paths; prints what it skips. @return 1 keep, 0 skip. */
static int keep_path(const char *path) {
    if (!tsw_path_is_safe(path)) {
        printf("skipped %s (name not allowed: [A-Za-z0-9._-/] only)\n", path);
        return 0;
    }
    if (!tsw_file_type_is_allowed(path)) {
        printf("skipped %s (file type not allowed)\n", path);
        return 0;
    }
    return 1;
}

static int list_has(const path_list *list, const char *path) {
    for (size_t i = 0; i < list->count; i++)
        if (strcmp(list->paths[i], path) == 0) return 1;
    return 0;
}

/* Attaches root/<path>.ingot as the file's Ingot form (spec §6.4). @return 0, or -1. */
static int attach_ingot_form(tsw_manifest_file *file, const char *root) {
    char full[4096];
    uint32_t version;
    int has_base;
    snprintf(full, sizeof full, "%s/%s.ingot", root, file->path);
    if (tsw_ingot_read_header(full, &version, &has_base) != 0 || tsw_file_record_compute(full, &file->ingot.record, NULL) != 0) {
        fprintf(stderr, "tswarm: %s is not a readable .ingot file\n", full);
        return -1;
    }
    if (has_base) {
        printf("skipped Ingot form of %s (delta forms need a base; not supported yet)\n", file->path);
        return 0;
    }
    file->ingot.present = 1;
    file->ingot.format = version;
    printf("ingot %s: %llu of %llu bytes (format %u)\n", file->path, (unsigned long long)file->ingot.record.size,
           (unsigned long long)file->record.size, version);
    return 0;
}

/* Adds the kept files; with ingot, "X.ingot" next to X becomes X's Ingot form instead of a file of its own. */
static int add_local_files(tsw_manifest *manifest, const char *root, const path_list *list, int ingot) {
    for (size_t i = 0; i < list->count; i++) {
        const char *path = list->paths[i];
        size_t length = strlen(path);
        char original[4096];
        snprintf(original, sizeof original, "%.*s", (int)(length > 6 ? length - 6 : 0), path);
        if (ingot && length > 6 && strcmp(path + length - 6, ".ingot") == 0 && list_has(list, original)) continue;
        if (!keep_path(path)) continue;
        if (add_local_file(manifest, root, path) != 0) return -1;
        char sibling[4096];
        snprintf(sibling, sizeof sibling, "%s.ingot", path);
        tsw_manifest_file *file = &manifest->files[manifest->file_count - 1];
        if (ingot && file->record.size > 0 && list_has(list, sibling) && attach_ingot_form(file, root) != 0) return -1;
    }
    return 0;
}

static int run_build(int argc, char **argv) {
    const char *root = argv[3], *out_path = NULL, *licence = NULL, *licence_file = NULL, *name = NULL;
    int ingot = argc > 4 && strcmp(argv[argc - 1], "--ingot") == 0;
    if (ingot) argc--;
    for (int i = 4; i + 1 < argc; i += 2) {
        if (strcmp(argv[i], "--licence") == 0) licence = argv[i + 1];
        else if (strcmp(argv[i], "--licence-file") == 0) licence_file = argv[i + 1];
        else if (strcmp(argv[i], "--name") == 0) name = argv[i + 1];
        else if (strcmp(argv[i], "-o") == 0) out_path = argv[i + 1];
        else return usage();
    }
    if ((argc - 4) % 2 || !out_path || !licence) return usage();
    tsw_manifest manifest;
    tsw_manifest_init(&manifest);
    path_list list = { NULL, 0 };
    int result = collect_files(root, "", 0, &list);
    if (result == 0) result = add_local_files(&manifest, root, &list, ingot);
    snprintf(manifest.licence_spdx, sizeof manifest.licence_spdx, "%s", licence);
    if (licence_file) snprintf(manifest.licence_file, sizeof manifest.licence_file, "%s", licence_file);
    if (name) snprintf(manifest.name, sizeof manifest.name, "%s", name);
    tsw_manifest_sort_files(&manifest);
    if (!licence_file) pick_licence_file(&manifest);
    int exit_code = result == 0 ? save_manifest(&manifest, out_path) : 1;
    for (size_t i = 0; i < list.count; i++) free(list.paths[i]);
    free(list.paths);
    tsw_manifest_free(&manifest);
    return exit_code;
}

/* ---- from-hf ---- */

typedef struct {
    const char *repo;
    const char *revision;
    const char *local_dir;
    int         ingot;          /* --ingot: attach <local>/<path>.ingot as Ingot forms */
    const char *base;
    const char *protocols;
    const char *out_path;
} hf_options;

static int name_is_plain(const char *text, const char *extra) {
    if (!text[0] || strlen(text) > 96) return 0;
    for (; *text; text++)
        if (!((*text >= 'A' && *text <= 'Z') || (*text >= 'a' && *text <= 'z') || (*text >= '0' && *text <= '9') ||
              strchr("._-", *text) || strchr(extra, *text)))
            return 0;
    return 1;
}

static int fetch_reply(const hf_options *options, const char *url, tsw_byte_buffer *body, tsw_byte_buffer *headers) {
    int got = tsw_http_get(url, options->protocols, TSW_HF_MAX_REPLY, body, headers);
    if (got == -2) fprintf(stderr, "tswarm: %s: reply over %u bytes\n", url, TSW_HF_MAX_REPLY);
    else if (got != 0) fprintf(stderr, "tswarm: cannot fetch %s\n", url);
    return got;
}

static int fetch_model_info(const hf_options *options, tsw_hf_listing *listing) {
    char url[1024], error[ERROR_TEXT];
    snprintf(url, sizeof url, "%s/api/models/%s/revision/%s", options->base, options->repo, options->revision);
    tsw_byte_buffer body;
    tsw_byte_buffer_init(&body);
    int result = fetch_reply(options, url, &body, NULL);
    if (result == 0 && tsw_hf_parse_model_info(body.bytes, body.length, listing, error, sizeof error) != 0) {
        fprintf(stderr, "tswarm: %s: %s\n", options->repo, error);
        result = -1;
    }
    tsw_byte_buffer_free(&body);
    return result;
}

static int fetch_tree(const hf_options *options, tsw_hf_listing *listing) {
    char url[4096], error[ERROR_TEXT];
    snprintf(url, sizeof url, "%s/api/models/%s/tree/%s?recursive=true", options->base, options->repo, listing->commit);
    int result = 0, more = 1;
    for (int page = 0; result == 0 && more == 1; page++) {
        tsw_byte_buffer body, headers;
        tsw_byte_buffer_init(&body);
        tsw_byte_buffer_init(&headers);
        result = page < HF_MAX_PAGES ? fetch_reply(options, url, &body, &headers) : -1;
        if (page >= HF_MAX_PAGES) fprintf(stderr, "tswarm: %s: tree listing over %d pages\n", options->repo, HF_MAX_PAGES);
        if (result == 0 && tsw_hf_parse_tree(body.bytes, body.length, listing, error, sizeof error) != 0) {
            fprintf(stderr, "tswarm: %s: %s\n", options->repo, error);
            result = -1;
        }
        if (result == 0) more = tsw_hf_next_page((const char *)headers.bytes, headers.length, url, sizeof url);
        if (more < 0) result = -1;
        tsw_byte_buffer_free(&body);
        tsw_byte_buffer_free(&headers);
    }
    return result;
}

/* Non-LFS file: downloaded from the commit and hashed here (HF gives only a git sha1 for these). */
static int hash_small_file(const hf_options *options, const tsw_hf_listing *listing, tsw_manifest_file *file) {
    char url[1024];
    snprintf(url, sizeof url, "%s/%s/resolve/%s/%s", options->base, options->repo, listing->commit, file->path);
    tsw_byte_buffer body;
    tsw_byte_buffer_init(&body);
    int result = tsw_http_get(url, options->protocols, HF_MAX_SMALL_FILE, &body, NULL);
    if (result != 0) fprintf(stderr, "tswarm: cannot fetch %s\n", url);
    else if (body.length != file->record.size) {
        fprintf(stderr, "tswarm: %s: %zu bytes, the tree said %llu\n", file->path, body.length,
                (unsigned long long)file->record.size);
        result = -1;
    } else if (body.length > 0) {
        result = tsw_file_record_compute_bytes(body.bytes, body.length, &file->record) == 0 ? 0 : -1;
        file->has_root = result == 0;
    } else {
        tsw_manifest_empty_record(&file->record);
    }
    tsw_byte_buffer_free(&body);
    return result;
}

/* LFS file: sha256 from the tree; root from a local copy (checked against that sha256) or, ≤ 16 KiB, = sha256. */
static int add_lfs_root(const hf_options *options, tsw_manifest_file *file) {
    if (file->record.size <= TSW_MANIFEST_SMALL_FILE) {
        memcpy(file->record.pieces_root, file->record.sha256, 32);
        file->has_root = 1;
        return 0;
    }
    if (!options->local_dir) return 0;
    char full[4096];
    snprintf(full, sizeof full, "%s/%s", options->local_dir, file->path);
    if (access(full, R_OK) != 0) return 0;
    tsw_file_record local;
    if (tsw_file_record_compute(full, &local, NULL) != 0) return 0;
    if (local.size != file->record.size || memcmp(local.sha256, file->record.sha256, 32) != 0) {
        fprintf(stderr, "tswarm: %s differs from the Hugging Face file (sha256 or size)\n", full);
        return -1;
    }
    memcpy(file->record.pieces_root, local.pieces_root, 32);
    file->has_root = 1;
    return 0;
}

static int add_hf_files(const hf_options *options, const tsw_hf_listing *listing, tsw_manifest *manifest) {
    int weights = 0;
    for (size_t i = 0; i < listing->file_count; i++) {
        const tsw_hf_file *entry = &listing->files[i];
        if (!entry->path[0]) {
            printf("skipped a file with a long or non-ASCII name\n");
            continue;
        }
        if (!keep_path(entry->path)) continue;
        tsw_manifest_file *file = tsw_manifest_add_file(manifest, entry->path);
        if (!file) return -1;
        file->role = tsw_file_type_guess_role(entry->path);
        file->record.size = entry->size;
        weights += file->role == TSW_ROLE_WEIGHTS;
        int result;
        if (entry->is_lfs) {
            memcpy(file->record.sha256, entry->sha256, 32);
            result = add_lfs_root(options, file);
        } else {
            result = hash_small_file(options, listing, file);
        }
        char sibling[4096];
        snprintf(sibling, sizeof sibling, "%s/%s.ingot", options->local_dir ? options->local_dir : "", entry->path);
        if (result == 0 && options->ingot && file->record.size > 0 && access(sibling, R_OK) == 0)
            result = attach_ingot_form(file, options->local_dir);
        if (result != 0) return -1;
        printf("%s %s %llu%s\n", entry->is_lfs ? "lfs" : "hashed", entry->path, (unsigned long long)entry->size,
               file->has_root || file->record.size == 0 ? "" : " (no root: peers supply it)");
    }
    if (weights == 0) fprintf(stderr, "tswarm: %s: no allowed weight files (.safetensors, .gguf)\n", options->repo);
    return weights > 0 ? 0 : -1;
}

static int parse_hf_options(int argc, char **argv, hf_options *options) {
    memset(options, 0, sizeof *options);
    options->repo = argv[3];
    options->revision = "main";
    options->base = HF_DEFAULT_BASE;
    int i = 4;
    if (i < argc && argv[i][0] != '-') options->revision = argv[i++];
    for (; i < argc; i++) {
        if (strcmp(argv[i], "--ingot") == 0) {
            options->ingot = 1;
            continue;
        }
        if (i + 1 >= argc) return -1;
        if (strcmp(argv[i], "--local") == 0) options->local_dir = argv[i + 1];
        else if (strcmp(argv[i], "--hf-base") == 0) options->base = argv[i + 1];
        else if (strcmp(argv[i], "--web-protocols") == 0) options->protocols = argv[i + 1];
        else if (strcmp(argv[i], "-o") == 0) options->out_path = argv[i + 1];
        else return -1;
        i++;
    }
    if (!options->out_path || (options->ingot && !options->local_dir)) return -1;
    return name_is_plain(options->repo, "/") && strchr(options->repo, '/') && name_is_plain(options->revision, "") ? 0 : -1;
}

static int run_from_hf(int argc, char **argv) {
    hf_options options;
    if (argc < 4 || parse_hf_options(argc, argv, &options) != 0) return usage();
    tsw_hf_listing listing;
    tsw_hf_listing_init(&listing);
    tsw_manifest manifest;
    tsw_manifest_init(&manifest);
    int result = fetch_model_info(&options, &listing);
    if (result == 0 && (listing.gated || listing.is_private)) {
        fprintf(stderr, "tswarm: %s is %s on Hugging Face: its owner has not allowed open re-sharing; refused\n",
                options.repo, listing.gated ? "gated" : "private");
        result = -1;
    }
    if (result == 0 && !listing.licence_spdx[0]) {
        fprintf(stderr, "tswarm: %s names no licence; refused (a manifest must name one)\n", options.repo);
        result = -1;
    }
    if (result == 0) result = fetch_tree(&options, &listing);
    if (result == 0) {
        printf("repo %s\ncommit %s\nlicence %s\n", options.repo, listing.commit, listing.licence_spdx);
        snprintf(manifest.name, sizeof manifest.name, "%s", options.repo);
        snprintf(manifest.licence_spdx, sizeof manifest.licence_spdx, "%s", listing.licence_spdx);
        snprintf(manifest.hf_repo, sizeof manifest.hf_repo, "%s", options.repo);
        snprintf(manifest.hf_revision, sizeof manifest.hf_revision, "%s", listing.commit);
        manifest.has_source = 1;
        result = add_hf_files(&options, &listing, &manifest);
    }
    if (result == 0) {
        tsw_manifest_sort_files(&manifest);
        pick_licence_file(&manifest);
    }
    int exit_code = result == 0 ? save_manifest(&manifest, options.out_path) : 1;
    tsw_manifest_free(&manifest);
    tsw_hf_listing_free(&listing);
    return exit_code;
}

/* ---- show / load ---- */

int tswarm_manifest_load(const char *path, tsw_manifest *manifest, uint8_t id[32], uint8_t **bytes_out, size_t *length_out) {
    char error[ERROR_TEXT];
    int fd = open(path, O_RDONLY);
    struct stat status;
    if (fd < 0 || fstat(fd, &status) != 0 || !S_ISREG(status.st_mode) || status.st_size <= 0 ||
        (uint64_t)status.st_size > TSW_MANIFEST_MAX_BYTES) {
        if (fd >= 0) close(fd);
        fprintf(stderr, "tswarm: cannot read %s (or it is over 1 MiB)\n", path);
        return -1;
    }
    size_t length = (size_t)status.st_size;
    uint8_t *bytes = malloc(length);
    ssize_t got = bytes ? read(fd, bytes, length) : -1;
    close(fd);
    int result = got == (ssize_t)length ? tsw_manifest_parse(bytes, length, manifest, error, sizeof error) : -1;
    if (result != 0) fprintf(stderr, "tswarm: %s: %s\n", path, got == (ssize_t)length ? error : "read failed");
    if (result == 0 && id) tsw_manifest_id(bytes, length, id);
    if (result == 0 && bytes_out) {
        *bytes_out = bytes;
        *length_out = length;
    } else {
        free(bytes);
    }
    return result;
}

void tswarm_manifest_print_header(const tsw_manifest *manifest, const uint8_t id[32], size_t length) {
    char id_hex[65], link[200];
    tsw_hex_encode(id, 32, id_hex);
    tsw_link_format_manifest(id, length, link, sizeof link);
    uint8_t key[20];
    char key_hex[41];
    tsw_manifest_lookup_key(id, key);
    tsw_hex_encode(key, 20, key_hex);
    printf("manifest %s\nlink %s\ndht key %s\n", id_hex, link, key_hex);
    if (manifest->name[0]) printf("name %s\n", manifest->name);
    if (manifest->licence_file[0]) printf("licence %s (file %s)\n", manifest->licence_spdx, manifest->licence_file);
    else printf("licence %s\n", manifest->licence_spdx);
    if (manifest->has_source) printf("source huggingface.co/%s @ %s\n", manifest->hf_repo, manifest->hf_revision);
}

static int run_show(const char *path) {
    tsw_manifest manifest;
    uint8_t id[32];
    uint8_t *bytes;
    size_t length;
    if (tswarm_manifest_load(path, &manifest, id, &bytes, &length) != 0) return 1;
    tswarm_manifest_print_header(&manifest, id, length);
    for (size_t i = 0; i < manifest.file_count; i++) {
        const tsw_manifest_file *file = &manifest.files[i];
        char sha[65], root[65];
        tsw_hex_encode(file->record.sha256, 32, sha);
        tsw_hex_encode(file->record.pieces_root, 32, root);
        printf("file %s %s %llu sha256 %s root %s%s\n", file->path, tsw_file_role_name(file->role),
               (unsigned long long)file->record.size, sha, file->has_root ? root : "-", file->ingot.present ? " ingot" : "");
    }
    free(bytes);
    tsw_manifest_free(&manifest);
    return 0;
}

int tswarm_manifest_command(int argc, char **argv) {
    if (argc >= 4 && strcmp(argv[2], "build") == 0) return run_build(argc, argv);
    if (argc >= 4 && strcmp(argv[2], "from-hf") == 0) return run_from_hf(argc, argv);
    if (argc == 4 && strcmp(argv[2], "show") == 0) return run_show(argv[3]);
    return usage();
}
