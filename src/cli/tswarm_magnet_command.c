/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_magnet_command.c
 * @brief Implementation of `tswarm magnet <file>... | --manifest-file M | tswarm:f/...`.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tswarm_magnet_command.h"
#include "tswarm_manifest_commands.h"
#include "../hash/tsw_hex.h"
#include "../manifest/tsw_link.h"
#include "../record/tsw_file_record.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAGNET_MAX_WEB       16
#define MAGNET_MAX_PEERS     16
#define MAGNET_MAX_FILES     4096
#define MAGNET_TEXT          (64 * 1024)
#define HF_RESOLVE_BASE      "https://huggingface.co"

typedef struct {
    const char *webs[MAGNET_MAX_WEB];
    int         web_count;
    const char *peers[MAGNET_MAX_PEERS];
    int         peer_count;
    const char *manifest_file;
    int         no_hf_web;
    const char *targets[MAGNET_MAX_FILES];   /* files or a tswarm:f/ link */
    int         target_count;
} magnet_options;

static int usage(void) {
    fprintf(stderr,
            "usage: tswarm magnet <file>... [--web URL]... [--peer HOST:PORT]...\n"
            "       tswarm magnet --manifest-file M [--peer HOST:PORT]... [--no-hf-web]\n"
            "       tswarm magnet tswarm:f/<sha256>?s=<size>&r=<root> [--web URL]... [--peer HOST:PORT]...\n"
            "Prints one BitTorrent v2 magnet per file (magnet:?xt=urn:btmh:...): any BitTorrent v2 client (qBittorrent,\n"
            "Deluge, libtorrent 2) can fetch the file from TensorSwarm seeders with it. There is no v1 (btih) form:\n"
            "TensorSwarm makes v2 torrents only. Publisher names, Ingot forms and model manifests need tswarm: links.\n");
    return 2;
}

/* A web seed: https, printable, no spaces, ≤ 2048 bytes (what tswarm's own link parser takes). */
static int web_ok(const char *url) {
    size_t length = strlen(url);
    if (length > 2048 || strncmp(url, "https://", 8) != 0) return 0;
    for (size_t i = 0; i < length; i++)
        if ((unsigned char)url[i] <= ' ' || (unsigned char)url[i] >= 0x7f) return 0;
    return 1;
}

/* A peer: host:port from [A-Za-z0-9.:[]-], written into magnets unescaped. */
static int peer_ok(const char *peer) {
    size_t length = strlen(peer);
    if (length == 0 || length >= TSW_LINK_MAX_ENDPOINT || !strrchr(peer, ':')) return 0;
    for (size_t i = 0; i < length; i++) {
        char c = peer[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strchr(".:[]-", c))) return 0;
    }
    return 1;
}

static int parse_options(int argc, char **argv, magnet_options *options) {
    memset(options, 0, sizeof *options);
    for (int i = 2; i < argc; i++) {
        const char *value = i + 1 < argc ? argv[i + 1] : NULL;
        if (strcmp(argv[i], "--no-hf-web") == 0) options->no_hf_web = 1;
        else if (strcmp(argv[i], "--web") == 0 && value && options->web_count < MAGNET_MAX_WEB && web_ok(value))
            options->webs[options->web_count++] = argv[++i];
        else if (strcmp(argv[i], "--peer") == 0 && value && options->peer_count < MAGNET_MAX_PEERS && peer_ok(value))
            options->peers[options->peer_count++] = argv[++i];
        else if (strcmp(argv[i], "--manifest-file") == 0 && value && !options->manifest_file) options->manifest_file = argv[++i];
        else if (argv[i][0] != '-' && options->target_count < MAGNET_MAX_FILES) options->targets[options->target_count++] = argv[i];
        else return -1;
    }
    if (options->manifest_file ? options->target_count != 0 || options->web_count != 0 : options->target_count == 0) return -1;
    return 0;
}

/* Prints the magnet of one record. @return 0, or -1. */
static int print_magnet(const tsw_file_record *record, const char *name, const char *const *webs, int web_count,
                        const magnet_options *options) {
    uint8_t infohash[32];
    char *text = malloc(MAGNET_TEXT);
    int result = text && tsw_file_record_infohash_v2(record, infohash) == 0 &&
                 tsw_link_format_magnet(infohash, record->size, name, webs, web_count, options->peers, options->peer_count,
                                        text, MAGNET_TEXT) == 0 ? 0 : -1;
    if (result == 0) printf("%s\n", text);
    else fprintf(stderr, "tswarm: cannot make the magnet of %s\n", name);
    free(text);
    return result;
}

static int magnet_of_manifest(const magnet_options *options) {
    tsw_manifest manifest;
    if (tswarm_manifest_load(options->manifest_file, &manifest, NULL, NULL, NULL) != 0) return 1;
    int failures = 0;
    for (size_t i = 0; i < manifest.file_count; i++) {
        const tsw_manifest_file *file = &manifest.files[i];
        if (file->record.size == 0) {
            fprintf(stderr, "tswarm: %s is empty: no torrent, nothing to fetch\n", file->path);
            continue;
        }
        if (!file->has_root) {   /* the infohash commits to the root */
            fprintf(stderr, "tswarm: %s has no root in the manifest (build it from local files: --local DIR)\n", file->path);
            failures++;
            continue;
        }
        char hf_url[4096];
        const char *webs[TSW_MANIFEST_MAX_WEB + 1];
        int web_count = 0;
        for (int w = 0; w < file->web_count; w++) webs[web_count++] = file->web[w];
        if (manifest.has_source && !options->no_hf_web) {
            int written = snprintf(hf_url, sizeof hf_url, "%s/%s/resolve/%s/%s", HF_RESOLVE_BASE, manifest.hf_repo,
                                   manifest.hf_revision, file->path);
            if (written > 0 && (size_t)written < sizeof hf_url) webs[web_count++] = hf_url;
        }
        if (print_magnet(&file->record, file->path, webs, web_count, options) != 0) failures++;
    }
    tsw_manifest_free(&manifest);
    return failures ? 1 : 0;
}

static int magnet_of_link(const char *text, const magnet_options *options) {
    tsw_link link;
    if (tsw_link_parse(text, &link) != 0 || link.kind != TSW_LINK_FILE || !link.has_size) {
        fprintf(stderr, "tswarm: %s: not a tswarm:f/ link with a size (for tswarm:m/ or tswarm:k/ links, save the manifest "
                        "with `tswarm get <link> --resolve-only --save-manifest M`, then `tswarm magnet --manifest-file M`)\n", text);
        return -1;
    }
    if (!link.has_root) {
        fprintf(stderr, "tswarm: %s has no root (r=): the magnet's infohash needs it\n", text);
        return -1;
    }
    tsw_file_record record;
    memcpy(record.sha256, link.hash, 32);
    memcpy(record.pieces_root, link.root, 32);
    record.size = link.size;
    const char *webs[TSW_LINK_MAX_SOURCES + MAGNET_MAX_WEB];
    int web_count = 0;
    for (int i = 0; i < link.web_count; i++) webs[web_count++] = link.web[i];
    for (int i = 0; i < options->web_count; i++) webs[web_count++] = options->webs[i];
    char name[65];
    tsw_hex_encode(link.hash, 32, name);
    return print_magnet(&record, name, webs, web_count, options);
}

static int magnet_of_file(const char *path, const magnet_options *options) {
    tsw_file_record record;
    int result = tsw_file_record_compute(path, &record, NULL);
    if (result == -1) fprintf(stderr, "tswarm: cannot read %s\n", path);
    if (result == -2) fprintf(stderr, "tswarm: %s is empty (empty files have no torrent)\n", path);
    if (result == -3) fprintf(stderr, "tswarm: out of memory hashing %s\n", path);
    if (result != 0) return -1;
    const char *slash = strrchr(path, '/');
    return print_magnet(&record, slash ? slash + 1 : path, options->webs, options->web_count, options);
}

int tswarm_magnet_command(int argc, char **argv) {
    magnet_options options;
    if (parse_options(argc, argv, &options) != 0) return usage();
    if (options.manifest_file) return magnet_of_manifest(&options);
    int failures = 0;
    for (int i = 0; i < options.target_count; i++) {
        const char *target = options.targets[i];
        int is_link = strncmp(target, "tswarm:", 7) == 0 || strncmp(target, "magnet:", 7) == 0;
        if ((is_link ? magnet_of_link(target, &options) : magnet_of_file(target, &options)) != 0) failures++;
    }
    return failures ? 1 : 0;
}
