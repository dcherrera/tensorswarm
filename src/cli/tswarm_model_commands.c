/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_model_commands.c
 * @brief Implementation of `tswarm seed <dir> --manifest` and `tswarm get` for whole models.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tswarm_model_commands.h"
#include "tswarm_dht_commands.h"
#include "tswarm_manifest_commands.h"
#include "tswarm_publisher_commands.h"
#include "../hash/tsw_hex.h"
#include "../ingot/tsw_ingot_decode.h"
#include "../manifest/tsw_link.h"
#include "../manifest/tsw_manifest.h"
#include "../net/tsw_tcp_socket.h"
#include "../transfer/tsw_fetch.h"
#include "../transfer/tsw_manifest_fetch.h"
#include "../transfer/tsw_seeder.h"
#include "tswarm_progress.h"
#include "tswarm_seed_options.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#define MODEL_MAX_ENDPOINTS    64
#define MODEL_MAX_WEB          (TSW_MANIFEST_MAX_WEB + 2)
#define HF_RESOLVE_BASE        "https://huggingface.co"
#define MODEL_DECODE_THREADS   2

/* ---- seed ---- */

typedef struct {
    tsw_served_file     *files;
    size_t               file_count;
    tsw_served_manifest  manifests[TSW_SEEDER_MAX_MANIFESTS];
    size_t               manifest_count;
    const char          *cache_dir;        /* record cache, NULL: none */
    char                 cache_buffer[4096];
} seed_state;

static int already_served(const seed_state *state, const uint8_t sha256[32]) {
    for (size_t i = 0; i < state->file_count; i++)
        if (memcmp(state->files[i].record.sha256, sha256, 32) == 0) return 1;
    return 0;
}

/* Serves path when its bytes match record (and root, when known); says why not otherwise. @return 0, or -1 (memory). */
static int serve_if_matching(seed_state *state, const char *path, const char *name, const tsw_file_record *record, int has_root) {
    if (record->size == 0 || already_served(state, record->sha256)) return 0;
    if (access(path, R_OK) != 0) {
        printf("missing %s (not served)\n", name);
        return 0;
    }
    tsw_served_file *grown = realloc(state->files, (state->file_count + 1) * sizeof *grown);
    if (!grown) return -1;
    state->files = grown;
    tsw_served_file *served = &state->files[state->file_count];
    if (tsw_served_file_open_cached(path, state->cache_dir, served) != 0) return 0;
    if (served->record.size != record->size || memcmp(served->record.sha256, record->sha256, 32) != 0 ||
        (has_root && memcmp(served->record.pieces_root, record->pieces_root, 32) != 0)) {
        printf("differs %s (sha256 or size is not the manifest's; not served)\n", name);
        tsw_served_file_close(served);
        return 0;
    }
    state->file_count++;
    printf("serving %s\n", name);
    return 0;
}

/* Every manifest file present under dir, and its `.ingot` form when present. */
static int add_manifest_files(seed_state *state, const char *dir, const tsw_manifest *manifest) {
    for (size_t i = 0; i < manifest->file_count; i++) {
        const tsw_manifest_file *entry = &manifest->files[i];
        char path[4096], name[TSW_PATH_MAX_LENGTH + 8];
        snprintf(path, sizeof path, "%s/%s", dir, entry->path);
        if (serve_if_matching(state, path, entry->path, &entry->record, entry->has_root) != 0) return -1;
        if (!entry->ingot.present) continue;
        snprintf(path, sizeof path, "%s/%s.ingot", dir, entry->path);
        snprintf(name, sizeof name, "%s.ingot", entry->path);
        if (access(path, R_OK) == 0 && serve_if_matching(state, path, name, &entry->ingot.record, 1) != 0) return -1;
    }
    return 0;
}

static void raise_open_file_limit(void) {
    struct rlimit limit;
    if (getrlimit(RLIMIT_NOFILE, &limit) == 0 && limit.rlim_cur < limit.rlim_max) {
        limit.rlim_cur = limit.rlim_max > 65536 ? 65536 : limit.rlim_max;
        setrlimit(RLIMIT_NOFILE, &limit);
    }
}

/* --file: a plain file served by its own record (no manifest). @return 0, or -1 (memory). */
static int serve_plain_file(seed_state *state, const char *path) {
    tsw_served_file *grown = realloc(state->files, (state->file_count + 1) * sizeof *grown);
    if (!grown) return -1;
    state->files = grown;
    tsw_served_file *served = &state->files[state->file_count];
    if (tsw_served_file_open_cached(path, state->cache_dir, served) != 0) return 0;
    if (served->record.size == 0 || already_served(state, served->record.sha256)) {
        tsw_served_file_close(served);
        return 0;
    }
    state->file_count++;
    printf("serving %s\n", path);
    return 0;
}

/* <dir> --manifest M... [--dir D --manifest M...]... [--file F]...: manifests' files under the dir named before them. */
static int load_seed_manifests(int argc, char **argv, seed_state *state, tswarm_seed_options *seed, tswarm_dht_options *dht) {
    const char *dir = argv[2];
    for (int i = 3; i < argc; i++) {   /* files are hashed as they are named: the cache's options first */
        if (strcmp(argv[i], "--state-dir") == 0 && i + 1 < argc) dht->state_dir = argv[i + 1];
        if (strcmp(argv[i], "--no-record-cache") == 0) seed->no_record_cache = 1;
    }
    state->cache_dir = tswarm_seed_record_cache(seed, dht, state->cache_buffer, sizeof state->cache_buffer);
    for (int i = 3; i < argc; i++) {
        int dht_option = tswarm_dht_parse_option(argc, argv, &i, dht);
        int seed_option = dht_option == 0 ? tswarm_seed_parse_option(argc, argv, &i, seed) : 0;
        if (dht_option < 0 || seed_option < 0) return -1;
        if (dht_option == 1 || seed_option == 1) continue;
        if (i + 1 >= argc) return -1;
        if (strcmp(argv[i], "--dir") == 0) dir = argv[++i];
        else if (strcmp(argv[i], "--file") == 0) {
            if (serve_plain_file(state, argv[++i]) != 0) return -2;
        } else if (strcmp(argv[i], "--manifest") == 0 && state->manifest_count < TSW_SEEDER_MAX_MANIFESTS) {
            tsw_manifest manifest;
            uint8_t *bytes;
            size_t length;
            if (tswarm_manifest_load(argv[++i], &manifest, NULL, &bytes, &length) != 0) return -2;
            tsw_served_manifest_set(&state->manifests[state->manifest_count++], bytes, length);
            int added = add_manifest_files(state, dir, &manifest);
            tsw_manifest_free(&manifest);
            if (added != 0) return -2;
        } else {
            return -1;
        }
    }
    return state->manifest_count > 0 || state->file_count > 0 ? 0 : -1;
}

static void free_seed_state(seed_state *state) {
    for (size_t i = 0; i < state->file_count; i++) tsw_served_file_close(&state->files[i]);
    for (size_t i = 0; i < state->manifest_count; i++) free(state->manifests[i].bytes);
    free(state->files);
    memset(state, 0, sizeof *state);
}

static int serve_seed_state(seed_state *state, tswarm_seed_options *seed, tswarm_dht_options *dht, int stop_when_ratio_met) {
    state->manifest_count = tswarm_publisher_add_releases(dht, state->manifests, state->manifest_count, TSW_SEEDER_MAX_MANIFESTS);
    for (size_t i = 0; i < state->manifest_count; i++) {
        if (!state->manifests[i].listed) continue;
        char hex[65];
        tsw_hex_encode(state->manifests[i].id, 32, hex);
        printf("manifest %s\n", hex);
    }
    tsw_seed_set set = { state->files, state->file_count, state->manifests, state->manifest_count };
    return tswarm_seed_serve(seed, dht, &set, stop_when_ratio_met);
}

int tswarm_seed_model_command(int argc, char **argv) {
    seed_state state;
    memset(&state, 0, sizeof state);
    tswarm_seed_options seed;
    tswarm_seed_options_init(&seed);
    tswarm_dht_options dht;
    tswarm_dht_options_init(&dht);
    raise_open_file_limit();
    int loaded = load_seed_manifests(argc, argv, &state, &seed, &dht);
    if (loaded == -1) fprintf(stderr, "usage: tswarm seed <dir> --manifest M... [--dir D --manifest M...]... [--file F]... [seeding options]\n"
                                     "                  [DHT options]\n");
    if (loaded != 0) {
        free_seed_state(&state);
        return loaded == -1 ? 2 : 1;
    }
    int result = serve_seed_state(&state, &seed, &dht, seed.caps.ratio > 0);
    free_seed_state(&state);
    return result;
}

/* After a verified model download: seed its files (and the manifest) until the ratio target (spec §9). */
static int seed_downloaded_model(const tsw_manifest *manifest, const char *dir, tswarm_seed_options *seed, tswarm_dht_options *dht) {
    if (!seed->ratio_given) seed->caps.ratio = TSW_SEED_DEFAULT_GET_RATIO;
    if (seed->caps.ratio <= 0) {
        fprintf(stderr, "tswarm: get seeds until a ratio; use --no-seed to skip seeding\n");
        return -1;
    }
    seed_state state;
    memset(&state, 0, sizeof state);
    state.cache_dir = tswarm_seed_record_cache(seed, dht, state.cache_buffer, sizeof state.cache_buffer);
    tsw_byte_buffer bytes;
    tsw_byte_buffer_init(&bytes);
    char error[256];
    if (tsw_manifest_encode(manifest, &bytes, error, sizeof error) != 0 || bytes.out_of_memory) {
        fprintf(stderr, "tswarm: cannot re-encode the manifest for seeding: %s\n", error);
        tsw_byte_buffer_free(&bytes);
        return -1;
    }
    tsw_served_manifest_set(&state.manifests[state.manifest_count++], bytes.bytes, bytes.length);
    int result = add_manifest_files(&state, dir, manifest) == 0 ? serve_seed_state(&state, seed, dht, 1) : 1;
    free_seed_state(&state);
    return result == 0 ? 0 : -1;
}

/* ---- get ---- */

typedef struct {
    tsw_link            link;
    int                 have_link;
    const char         *manifest_file;
    const char         *output_dir;
    const char         *web_base;           /* tests: file:// copy of the model; base + "/" + path */
    const char         *web_protocols;
    int                 web_streams;
    int                 web_race;           /* web seeds and peers race (default peers first) */
    uint64_t            peer_floor_rate;    /* --web-floor; 0: the library default */
    int                 no_hf_web;
    int                 no_ingot;           /* fetch originals even when a manifest lists an Ingot form */
    int                 keep_ingot;         /* keep the .ingot after decoding (to seed the Ingot form) */
    const char         *ingot_web_base;     /* tests: base + "/" + path + ".ingot" */
    char                endpoints[MODEL_MAX_ENDPOINTS][128];   /* link + --peer + manifest swarm */
    int                 endpoint_count;
    tswarm_dht_options  dht;
    tswarm_seed_options seed;
    tswarm_dht_session *session;
    tsw_utp            *utp;                /* outgoing uTP while downloading; NULL: TCP only */
    tswarm_progress     progress;           /* --progress lines */
    int                 resolve_only;       /* print the manifest and its files, fetch nothing */
    const char         *save_manifest;      /* write the manifest's canonical bytes here */
    const char         *record_cache_dir;   /* fetched files' records go here (NULL: --no-record-cache or no state dir) */
    char                record_cache[4096];
} model_get;

static int add_endpoint(model_get *get, const char *endpoint) {
    for (int i = 0; i < get->endpoint_count; i++)
        if (strcmp(get->endpoints[i], endpoint) == 0) return 0;
    if (get->endpoint_count >= MODEL_MAX_ENDPOINTS || strlen(endpoint) >= sizeof get->endpoints[0]) return -1;
    snprintf(get->endpoints[get->endpoint_count++], sizeof get->endpoints[0], "%s", endpoint);
    return 0;
}

static int parse_get_option(model_get *get, const char *option, const char *value) {
    if (strcmp(option, "-o") == 0) get->output_dir = value;
    else if (strcmp(option, "--manifest-file") == 0) get->manifest_file = value;
    else if (strcmp(option, "--peer") == 0) return add_endpoint(get, value);
    else if (strcmp(option, "--web-base") == 0) get->web_base = value;
    else if (strcmp(option, "--ingot-web-base") == 0) get->ingot_web_base = value;
    else if (strcmp(option, "--save-manifest") == 0) get->save_manifest = value;
    else if (strcmp(option, "--web-protocols") == 0) get->web_protocols = value;
    else if (strcmp(option, "--web-streams") == 0) {
        get->web_streams = atoi(value);
        if (get->web_streams < 1 || get->web_streams > TSW_FETCH_MAX_WEB_STREAMS) return -1;
    } else if (strcmp(option, "--web-floor") == 0) {
        if (tsw_seed_parse_size(value, &get->peer_floor_rate) != 0 || get->peer_floor_rate == 0) return -1;
    } else return -1;
    return 0;
}

static int parse_get_options(int argc, char **argv, model_get *get) {
    int i = 2;
    if (strncmp(argv[2], "tswarm:", 7) == 0) {
        if (tsw_link_parse(argv[2], &get->link) != 0 || get->link.kind != TSW_LINK_MANIFEST) return -1;
        get->have_link = 1;
        for (int p = 0; p < get->link.peer_count; p++) add_endpoint(get, get->link.peers[p]);
        i = 3;
    }
    for (; i < argc; i++) {
        int dht_option = tswarm_dht_parse_option(argc, argv, &i, &get->dht);
        int seed_option = dht_option == 0 ? tswarm_seed_parse_option(argc, argv, &i, &get->seed) : 0;
        if (dht_option < 0 || seed_option < 0) return -1;
        if (dht_option == 1 || seed_option == 1) continue;
        if (strcmp(argv[i], "--no-hf-web") == 0 || strcmp(argv[i], "--no-ingot") == 0 || strcmp(argv[i], "--keep-ingot") == 0) {
            if (argv[i][5] == 'h') get->no_hf_web = 1;
            else if (argv[i][2] == 'n') get->no_ingot = 1;
            else get->keep_ingot = 1;
            continue;
        }
        if (strcmp(argv[i], "--progress") == 0 || strcmp(argv[i], "--resolve-only") == 0 || strcmp(argv[i], "--web-race") == 0) {
            if (argv[i][2] == 'p') get->progress.enabled = 1;
            else if (argv[i][2] == 'r') get->resolve_only = 1;
            else get->web_race = 1;
            continue;
        }
        if (i + 1 >= argc || parse_get_option(get, argv[i], argv[i + 1]) != 0) return -1;
        i++;
    }
    return (get->output_dir || get->resolve_only) && (get->have_link || get->manifest_file) ? 0 : -1;
}

/* Manifest from the given file (checked against the link's id, if any) or from peers. @return 0, or -1. */
static int obtain_manifest(model_get *get, tsw_manifest *manifest, uint8_t id[32], size_t *length) {
    if (get->manifest_file) {
        uint8_t *bytes;
        if (tswarm_manifest_load(get->manifest_file, manifest, id, &bytes, length) != 0) return -1;
        free(bytes);
        if (get->have_link && memcmp(id, get->link.hash, 32) != 0) {
            fprintf(stderr, "tswarm: %s is not the manifest the link names\n", get->manifest_file);
            tsw_manifest_free(manifest);
            return -1;
        }
        return 0;
    }
    memcpy(id, get->link.hash, 32);
    if (get->session) {
        uint8_t key[20];
        tsw_manifest_lookup_key(id, key);
        get->endpoint_count = tswarm_dht_session_find(get->session, key, "K_man", get->endpoints, get->endpoint_count,
                                                      MODEL_MAX_ENDPOINTS);
    }
    tsw_byte_buffer bytes;
    tsw_byte_buffer_init(&bytes);
    int result = -1;
    for (int i = 0; i < get->endpoint_count && result != 0; i++) {
        int fetched = tsw_manifest_fetch(get->endpoints[i], id, get->utp, get->dht.utp_only, &bytes);
        if (fetched == -2) printf("manifest from %s: wrong bytes (not this id), dropped\n", get->endpoints[i]);
        char error[256];
        if (fetched == 0 && tsw_manifest_parse(bytes.bytes, bytes.length, manifest, error, sizeof error) != 0)
            printf("manifest from %s refused: %s\n", get->endpoints[i], error);
        else if (fetched == 0) {
            printf("manifest from %s (%zu bytes)\n", get->endpoints[i], bytes.length);
            *length = bytes.length;
            result = 0;
        }
    }
    if (result != 0) fprintf(stderr, "tswarm: no peer served the manifest\n");
    tsw_byte_buffer_free(&bytes);
    return result;
}

/* Opens dir_fd/path's parent directories one component at a time, creating missing ones, never following a symlink.
 * @return the parent directory's descriptor and *name = the last component, or -1. */
static int open_parent_safely(int root_fd, const char *path, const char **name) {
    int fd = dup(root_fd);
    const char *component = path;
    for (const char *slash = strchr(component, '/'); fd >= 0 && slash; slash = strchr(component, '/')) {
        char part[TSW_PATH_MAX_LENGTH + 1];
        size_t length = (size_t)(slash - component);
        memcpy(part, component, length);
        part[length] = '\0';
        if (mkdirat(fd, part, 0755) != 0 && errno != EEXIST) {
            close(fd);
            return -1;
        }
        int next = openat(fd, part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
        close(fd);
        fd = next;
        component = slash + 1;
    }
    *name = component;
    return fd;
}

/* @return 1 when the file is already in place and verified. */
static int already_verified(const char *path, const tsw_manifest_file *file) {
    struct stat status;
    tsw_file_record local;
    if (lstat(path, &status) != 0 || !S_ISREG(status.st_mode) || (uint64_t)status.st_size != file->record.size) return 0;
    return tsw_file_record_compute(path, &local, NULL) == 0 && memcmp(local.sha256, file->record.sha256, 32) == 0;
}

typedef struct {
    char        urls[MODEL_MAX_WEB][4096];
    const char *pointers[MODEL_MAX_WEB];
    int         count;
} web_list;

static void build_web_list(const model_get *get, const tsw_manifest *manifest, const tsw_manifest_file *file, web_list *webs) {
    webs->count = 0;
    for (int i = 0; i < file->web_count && webs->count < MODEL_MAX_WEB; i++)
        snprintf(webs->urls[webs->count++], sizeof webs->urls[0], "%s", file->web[i]);
    if (manifest->has_source && !get->no_hf_web && webs->count < MODEL_MAX_WEB)
        snprintf(webs->urls[webs->count++], sizeof webs->urls[0], "%s/%s/resolve/%s/%s", HF_RESOLVE_BASE, manifest->hf_repo,
                 manifest->hf_revision, file->path);
    if (get->web_base && webs->count < MODEL_MAX_WEB)
        snprintf(webs->urls[webs->count++], sizeof webs->urls[0], "%s/%s", get->web_base, file->path);
    for (int i = 0; i < webs->count; i++) webs->pointers[i] = webs->urls[i];
}

/* Fetches one record to path from the shared peers, holders of its K_file and the given web seeds. */
static int fetch_record(model_get *get, const tsw_file_record *record, int has_root, web_list *webs, const char *path,
                        tsw_ingot_decoder *decoder, tsw_fetch_report *report) {
    char endpoints[MODEL_MAX_ENDPOINTS][128];
    const char *peers[MODEL_MAX_ENDPOINTS];
    int count = get->endpoint_count;
    memcpy(endpoints, get->endpoints, sizeof endpoints);
    if (get->session) {
        uint8_t key[20];
        tsw_file_record_lookup_key(record->sha256, key);
        count = tswarm_dht_session_find(get->session, key, "K_file", endpoints, count, MODEL_MAX_ENDPOINTS);
    }
    for (int i = 0; i < count; i++) peers[i] = endpoints[i];
    if (count == 0 && webs->count == 0) return -1;
    tsw_fetch_request request = { .output_path = path, .size = record->size, .have_root = has_root,
                                  .peer_endpoints = peers, .peer_count = count, .web_urls = webs->pointers,
                                  .web_count = webs->count, .web_protocols = get->web_protocols,
                                  .web_streams = get->web_streams, .web_race = get->web_race,
                                  .peer_floor_rate = get->peer_floor_rate, .download_rate = get->seed.caps.download_rate,
                                  .listen_port = get->dht.listen_port, .no_pex = !get->dht.pex_enabled,
                                  .utp = get->utp, .utp_only = get->dht.utp_only,
                                  .verified_prefix = decoder ? tsw_ingot_decoder_feed : NULL, .verified_prefix_context = decoder,
                                  .progress = get->progress.enabled ? tswarm_progress_fetch : NULL, .progress_context = &get->progress,
                                  .record_cache_dir = decoder && !get->keep_ingot ? NULL : get->record_cache_dir };
    memcpy(request.sha256, record->sha256, 32);
    memcpy(request.root, record->pieces_root, 32);
    char bad_roots[4096];
    if (tswarm_dht_state_file(&get->dht, "bad_roots", bad_roots, sizeof bad_roots) == 0) request.bad_roots_path = bad_roots;
    return tsw_fetch_run(&request, report);
}

static int fetch_one_file(model_get *get, const tsw_manifest *manifest, const tsw_manifest_file *file, const char *path) {
    web_list *webs = malloc(sizeof *webs);
    if (!webs) return -1;
    build_web_list(get, manifest, file, webs);
    tsw_fetch_report report;
    memset(&report, 0, sizeof report);
    int result = fetch_record(get, &file->record, file->has_root, webs, path, NULL, &report);
    printf("%s %s: %llu bytes from peers, %llu from web seeds\n", result == 0 ? "verified" : "failed", file->path,
           (unsigned long long)report.bytes_from_peers, (unsigned long long)report.bytes_from_web);
    fflush(stdout);
    free(webs);
    return result;
}

static int ingot_form_usable(const model_get *get, const tsw_manifest_file *file) {
    const tsw_manifest_ingot *ingot = &file->ingot;
    return !get->no_ingot && ingot->present && !ingot->has_base && ingot->format >= 2 && ingot->format <= 5;
}

/* The Ingot form (spec §6.4): its verified prefix streams into the decoder; the rebuilt file must be the original. */
static int fetch_ingot_form(model_get *get, const tsw_manifest_file *file, const char *path) {
    const tsw_manifest_ingot *ingot = &file->ingot;
    char ingot_path[8300], leftover[8400];
    snprintf(ingot_path, sizeof ingot_path, "%s.ingot", path);
    web_list *webs = malloc(sizeof *webs);
    if (!webs) return -1;
    webs->count = 0;
    for (int i = 0; i < ingot->web_count && webs->count < MODEL_MAX_WEB; i++)
        snprintf(webs->urls[webs->count++], sizeof webs->urls[0], "%s", ingot->web[i]);
    if (get->ingot_web_base) snprintf(webs->urls[webs->count++], sizeof webs->urls[0], "%s/%s.ingot", get->ingot_web_base, file->path);
    for (int i = 0; i < webs->count; i++) webs->pointers[i] = webs->urls[i];
    tsw_ingot_decoder *decoder = tsw_ingot_decoder_start(path, file->record.sha256, file->record.size, ingot->record.size,
                                                         MODEL_DECODE_THREADS);
    tsw_fetch_report report;
    memset(&report, 0, sizeof report);
    int fetched = decoder ? fetch_record(get, &ingot->record, 1, webs, ingot_path, decoder, &report) : -1;
    int result = decoder ? tsw_ingot_decoder_finish(decoder, fetched == 0) : -1;
    if (result == 0)
        printf("verified %s via its Ingot form (%llu of %llu bytes): %llu bytes from peers, %llu from web seeds\n", file->path,
               (unsigned long long)ingot->record.size, (unsigned long long)file->record.size,
               (unsigned long long)report.bytes_from_peers, (unsigned long long)report.bytes_from_web);
    if (result != 0 || !get->keep_ingot) unlink(ingot_path);
    snprintf(leftover, sizeof leftover, "%s.part", ingot_path);
    if (result != 0) unlink(leftover);
    snprintf(leftover, sizeof leftover, "%s.part.state", ingot_path);
    if (result != 0) unlink(leftover);
    fflush(stdout);
    free(webs);
    return result;
}

/* One manifest entry into place under root_fd. @return 0, or -1. */
static int place_file(model_get *get, const tsw_manifest *manifest, int root_fd, const tsw_manifest_file *file) {
    const char *name;
    int parent = open_parent_safely(root_fd, file->path, &name);
    struct stat status;
    if (parent < 0 || (fstatat(parent, name, &status, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(status.st_mode))) {
        fprintf(stderr, "tswarm: %s: a directory on the way is missing, a symlink, or not a plain file; refused\n", file->path);
        if (parent >= 0) close(parent);
        return -1;
    }
    int result = 0;
    get->progress.file_size = file->record.size;
    if (file->record.size == 0) {
        int fd = openat(parent, name, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0644);
        result = fd >= 0 ? close(fd) : -1;
        printf("%s %s (empty)\n", result == 0 ? "verified" : "failed", file->path);
    } else {
        char path[8192];
        snprintf(path, sizeof path, "%s/%s", get->output_dir, file->path);
        if (already_verified(path, file)) printf("verified %s (already in place)\n", file->path);
        else if (ingot_form_usable(get, file) && fetch_ingot_form(get, file, path) == 0) result = 0;
        else {
            if (ingot_form_usable(get, file)) printf("Ingot form of %s unavailable or wrong; fetching the original\n", file->path);
            result = fetch_one_file(get, manifest, file, path);
        }
    }
    close(parent);
    if (result == 0) tswarm_progress_file_done(&get->progress, file->record.size);
    return result;
}

static int fetch_all_files(model_get *get, const tsw_manifest *manifest) {
    if (mkdir(get->output_dir, 0755) != 0 && errno != EEXIST) {
        fprintf(stderr, "tswarm: cannot create %s\n", get->output_dir);
        return -1;
    }
    int root_fd = open(get->output_dir, O_RDONLY | O_DIRECTORY);
    if (root_fd < 0) {
        fprintf(stderr, "tswarm: cannot open %s\n", get->output_dir);
        return -1;
    }
    int failed = 0;
    for (size_t i = 0; i < manifest->file_count; i++) failed += place_file(get, manifest, root_fd, &manifest->files[i]) != 0;
    close(root_fd);
    printf("%s: %zu files, %d failed\n", failed ? "failed" : "verified", manifest->file_count, failed);
    return failed ? -1 : 0;
}

/* --resolve-only: the files and their total (the licence is in the header above), and the manifest saved. */
static int list_and_save_manifest(const model_get *get, const tsw_manifest *manifest) {
    for (size_t i = 0; i < manifest->file_count; i++)
        printf("file %s %llu\n", manifest->files[i].path, (unsigned long long)manifest->files[i].record.size);
    printf("total %llu\n", (unsigned long long)get->progress.total);
    if (!get->save_manifest) return 0;
    tsw_byte_buffer bytes;
    tsw_byte_buffer_init(&bytes);
    char error[256];
    int result = tsw_manifest_encode(manifest, &bytes, error, sizeof error) == 0 && !bytes.out_of_memory ? 0 : -1;
    int fd = result == 0 ? open(get->save_manifest, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600) : -1;
    if (fd < 0 || write(fd, bytes.bytes, bytes.length) != (ssize_t)bytes.length) result = -1;
    if (fd >= 0 && close(fd) != 0) result = -1;
    if (result != 0) fprintf(stderr, "tswarm: cannot save the manifest to %s\n", get->save_manifest);
    tsw_byte_buffer_free(&bytes);
    return result;
}

int tswarm_get_model_command(int argc, char **argv) {
    model_get *get = calloc(1, sizeof *get);
    if (!get) return 1;
    get->progress.last_permille = -1;
    tswarm_dht_options_init(&get->dht);
    tswarm_seed_options_init(&get->seed);
    if (parse_get_options(argc, argv, get) != 0) {
        fprintf(stderr, "usage: tswarm get tswarm:m/<id> | --manifest-file M  -o DIR [--peer HOST:PORT]...\n"
                        "                  [--no-hf-web] [--web-streams N] [--web-race] [--web-floor RATE] [--progress] [--resolve-only [--save-manifest PATH]]\n"
                        "                  [--mode seed|leech|web] [seeding options] [DHT options]\n");
        free(get);
        return 2;
    }
    tswarm_mode_apply(get->seed.mode, &get->seed.no_seed, &get->dht);
    if (get->seed.mode == TSWARM_MODE_WEB) {
        if (get->endpoint_count > 0) fprintf(stderr, "tswarm: --mode web: %d peer(s) not contacted\n", get->endpoint_count);
        get->endpoint_count = 0;
        if (!get->manifest_file) {
            fprintf(stderr, "tswarm: --mode web needs --manifest-file (a manifest by link comes from peers)\n");
            free(get);
            return 1;
        }
    }
    tswarm_first_use_notice(&get->dht, get->seed.mode);
    get->dht.listen_port = get->seed.no_seed ? 0 : (uint16_t)get->seed.port;
    get->record_cache_dir = tswarm_seed_record_cache(&get->seed, &get->dht, get->record_cache, sizeof get->record_cache);
    if (tswarm_discovery_enabled(&get->dht)) get->session = tswarm_dht_session_open(&get->dht);
    get->utp = tswarm_utp_open_client(&get->dht);
    tsw_manifest manifest;
    uint8_t id[32];
    size_t length = 0;
    int result = obtain_manifest(get, &manifest, id, &length);
    if (result == 0) {
        tswarm_manifest_print_header(&manifest, id, length);
        for (size_t i = 0; i < manifest.file_count; i++) get->progress.total += manifest.files[i].record.size;
        fflush(stdout);
        result = get->resolve_only ? list_and_save_manifest(get, &manifest) : fetch_all_files(get, &manifest);
        tswarm_dht_session_close(get->session);
        get->session = NULL;
        tsw_utp_stop(get->utp);
        get->utp = NULL;
        if (result == 0 && !get->seed.no_seed && !get->resolve_only) result = seed_downloaded_model(&manifest, get->output_dir, &get->seed, &get->dht);
        tsw_manifest_free(&manifest);
    }
    tswarm_dht_session_close(get->session);
    tsw_utp_stop(get->utp);
    free(get);
    return result == 0 ? 0 : 1;
}
