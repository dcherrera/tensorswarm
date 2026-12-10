/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_publisher_commands.c
 * @brief Implementation of `tswarm keygen | publish | resolve`, `get tswarm:k/...` and the seeder's release objects.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tswarm_publisher_commands.h"
#include "tswarm_manifest_commands.h"
#include "tswarm_model_commands.h"
#include "../hash/tsw_hex.h"
#include "../hash/tsw_sha256.h"
#include "../manifest/tsw_link.h"
#include "../manifest/tsw_manifest.h"
#include "../publisher/tsw_key_file.h"
#include "../publisher/tsw_key_set.h"
#include "../publisher/tsw_release_record.h"
#include "../publisher/tsw_release_store.h"
#include "../transfer/tsw_manifest_fetch.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#define PUBLISHER_MAX_ENDPOINTS 32
#define KEY_FILE_NAME           "publisher.key"
#define KEY_SET_FILE_NAME       "publisher.keyset"

static const char *state_dir_of(tswarm_dht_options *dht) {
    char probe[4096];
    return tswarm_dht_state_file(dht, "names", probe, sizeof probe) == 0 ? dht->state_dir : NULL;
}

static int write_public_file(const char *path, const uint8_t *bytes, size_t length) {
    FILE *file = fopen(path, "wbx");
    if (!file) return -1;
    int failed = fwrite(bytes, 1, length, file) != length;
    failed |= fclose(file) != 0;
    return failed ? -1 : 0;
}

/* Reads a whole small file (≤ max bytes) into out. @return 0, or -1. */
static int read_file(const char *path, size_t max, tsw_byte_buffer *out) {
    FILE *file = fopen(path, "rb");
    if (!file) return -1;
    uint8_t chunk[4096];
    size_t got;
    while ((got = fread(chunk, 1, sizeof chunk, file)) > 0 && out->length + got <= max) tsw_byte_buffer_append(out, chunk, got);
    int failed = got > 0 || ferror(file) || out->out_of_memory;
    fclose(file);
    return failed ? -1 : 0;
}

static void print_key_set_line(const uint8_t id[32]) {
    char hex[65];
    tsw_hex_encode(id, 32, hex);
    printf("key set %s\nlinks tswarm:k/%s/<name>\n", hex, hex);
}

int tswarm_keygen_command(int argc, char **argv) {
    if (argc != 4 || strcmp(argv[2], "-o") != 0) {
        fprintf(stderr, "usage: tswarm keygen -o DIR\n");
        return 2;
    }
    const char *dir = argv[3];
    char key_path[4096], key_set_path[4096];
    if (mkdir(dir, 0700) != 0 && errno != EEXIST) {
        fprintf(stderr, "tswarm: cannot create %s\n", dir);
        return 1;
    }
    snprintf(key_path, sizeof key_path, "%s/%s", dir, KEY_FILE_NAME);
    snprintf(key_set_path, sizeof key_set_path, "%s/%s", dir, KEY_SET_FILE_NAME);
    tsw_hybrid_secret secret;
    tsw_hybrid_public keys;
    tsw_byte_buffer key_set_bytes;
    tsw_byte_buffer_init(&key_set_bytes);
    tsw_key_set key_set;
    int result = tsw_hybrid_secret_generate(&secret) == 0 && tsw_hybrid_public_derive(&secret, &keys) == 0 &&
                 tsw_key_set_encode(&keys, &key_set_bytes) == 0 &&
                 tsw_key_set_parse(key_set_bytes.bytes, key_set_bytes.length, &key_set) == 0 ? 0 : 1;
    if (result != 0) fprintf(stderr, "tswarm: cannot generate keys (no OS randomness?)\n");
    if (result == 0 && tsw_key_file_write(key_path, &secret) != 0) {
        fprintf(stderr, "tswarm: cannot create %s (it may already exist; keys are never overwritten)\n", key_path);
        result = 1;
    }
    tsw_hybrid_secret_wipe(&secret);
    if (result == 0 && write_public_file(key_set_path, key_set_bytes.bytes, key_set_bytes.length) != 0) {
        fprintf(stderr, "tswarm: cannot create %s\n", key_set_path);
        result = 1;
    }
    if (result == 0) {
        printf("secret key %s (mode 0600: keep it private, back it up)\npublic key set %s\n", key_path, key_set_path);
        print_key_set_line(key_set.id);
    }
    tsw_byte_buffer_free(&key_set_bytes);
    return result;
}

/* Loads DIR's secret and key set and checks they belong together. @return 0, or -1 with a message. */
static int load_publisher(const char *dir, tsw_hybrid_secret *secret, tsw_byte_buffer *key_set_bytes, tsw_key_set *key_set) {
    char path[4096];
    snprintf(path, sizeof path, "%s/%s", dir, KEY_FILE_NAME);
    int read = tsw_key_file_read(path, secret);
    if (read == -2) fprintf(stderr, "tswarm: %s is readable by others; run chmod 600 on it\n", path);
    else if (read != 0) fprintf(stderr, "tswarm: cannot read the secret key %s\n", path);
    if (read != 0) return -1;
    snprintf(path, sizeof path, "%s/%s", dir, KEY_SET_FILE_NAME);
    tsw_hybrid_public derived;
    if (read_file(path, TSW_KEY_SET_MAX_SIZE, key_set_bytes) != 0 ||
        tsw_key_set_parse(key_set_bytes->bytes, key_set_bytes->length, key_set) != 0) {
        fprintf(stderr, "tswarm: cannot read the key set %s\n", path);
        tsw_hybrid_secret_wipe(secret);
        return -1;
    }
    if (tsw_hybrid_public_derive(secret, &derived) != 0 || memcmp(&derived, &key_set->keys, sizeof derived) != 0) {
        fprintf(stderr, "tswarm: %s does not belong to the secret key in %s\n", path, dir);
        tsw_hybrid_secret_wipe(secret);
        return -1;
    }
    return 0;
}

typedef struct {
    const char *manifest_path;
    const char *key_dir;
    const char *name;
    int64_t     seq;
} publish_options;

static int parse_publish_options(int argc, char **argv, publish_options *options, tswarm_dht_options *dht) {
    memset(options, 0, sizeof *options);
    if (argc < 3) return -1;
    options->manifest_path = argv[2];
    for (int i = 3; i < argc; i++) {
        int dht_option = tswarm_dht_parse_option(argc, argv, &i, dht);
        if (dht_option < 0) return -1;
        if (dht_option == 1) continue;
        if (i + 1 >= argc) return -1;
        const char *value = argv[++i];
        if (strcmp(argv[i - 1], "--key") == 0) options->key_dir = value;
        else if (strcmp(argv[i - 1], "--name") == 0) options->name = value;
        else if (strcmp(argv[i - 1], "--seq") == 0) {
            char *end;
            long long seq = strtoll(value, &end, 10);
            if (*end || seq < 1) return -1;
            options->seq = seq;
        } else return -1;
    }
    return options->key_dir && options->name ? 0 : -1;
}

/* The default seq: above the stored one, and at least the current time (a lost store still moves forward). */
static int64_t next_seq(const char *state_dir, const tsw_key_set *key_set, const char *name) {
    tsw_byte_buffer bytes;
    tsw_byte_buffer_init(&bytes);
    tsw_release stored;
    int64_t seq = (int64_t)time(NULL);
    if (tsw_release_store_load(state_dir, key_set, name, &bytes, &stored) == 0 && stored.seq >= seq) seq = stored.seq + 1;
    tsw_byte_buffer_free(&bytes);
    return seq;
}

/* Signs the release and stores it as this machine's newest. @return 0, or -1 with a message. */
static int sign_and_store(const publish_options *options, const char *state_dir, const tsw_hybrid_secret *secret,
                          const tsw_byte_buffer *key_set_bytes, const tsw_key_set *key_set, tsw_release *release) {
    tsw_byte_buffer record;
    tsw_byte_buffer_init(&record);
    int result = tsw_release_sign(release, secret, &record);
    if (result != 0) fprintf(stderr, "tswarm: cannot sign the release record\n");
    int offered = result == 0 ? tsw_release_store_offer(state_dir, key_set, options->name, record.bytes, record.length) : -1;
    if (result == 0 && offered == 0) fprintf(stderr, "tswarm: seq %lld is not above the stored release's seq\n", (long long)release->seq);
    if (result == 0 && offered < 0) fprintf(stderr, "tswarm: cannot store the release record in %s\n", state_dir);
    if (offered == 1 && tsw_key_set_store_save(state_dir, key_set_bytes->bytes, key_set_bytes->length) != 0) {
        fprintf(stderr, "tswarm: cannot store the key set in %s\n", state_dir);
        offered = -1;
    }
    tsw_byte_buffer_free(&record);
    return offered == 1 ? 0 : -1;
}

int tswarm_publish_command(int argc, char **argv) {
    publish_options options;
    tswarm_dht_options dht;
    tswarm_dht_options_init(&dht);
    if (parse_publish_options(argc, argv, &options, &dht) != 0) {
        fprintf(stderr, "usage: tswarm publish <manifest file> --key DIR --name NAME [--seq N] [--state-dir DIR]\n");
        return 2;
    }
    if (!tsw_release_name_valid(options.name)) {
        fprintf(stderr, "tswarm: a name is 1-%d characters of A-Z a-z 0-9 . _ -\n", TSW_RELEASE_NAME_MAX);
        return 2;
    }
    tsw_manifest manifest;
    uint8_t *manifest_bytes;
    size_t manifest_length;
    tsw_release release;
    memset(&release, 0, sizeof release);
    if (tswarm_manifest_load(options.manifest_path, &manifest, release.manifest_id, &manifest_bytes, &manifest_length) != 0) return 1;
    tsw_manifest_free(&manifest);
    free(manifest_bytes);
    const char *state_dir = state_dir_of(&dht);
    tsw_hybrid_secret secret;
    tsw_byte_buffer key_set_bytes;
    tsw_byte_buffer_init(&key_set_bytes);
    tsw_key_set key_set;
    if (!state_dir || load_publisher(options.key_dir, &secret, &key_set_bytes, &key_set) != 0) {
        tsw_byte_buffer_free(&key_set_bytes);
        return 1;
    }
    memcpy(release.key_set_id, key_set.id, 32);
    snprintf(release.name, sizeof release.name, "%s", options.name);
    release.seq = options.seq ? options.seq : next_seq(state_dir, &key_set, options.name);
    release.manifest_size = manifest_length;
    release.algorithms = TSW_ALGORITHMS_REQUIRED;
    int result = sign_and_store(&options, state_dir, &secret, &key_set_bytes, &key_set, &release);
    tsw_hybrid_secret_wipe(&secret);
    tsw_byte_buffer_free(&key_set_bytes);
    if (result != 0) return 1;
    char key_hex[65], manifest_hex[65];
    tsw_hex_encode(key_set.id, 32, key_hex);
    tsw_hex_encode(release.manifest_id, 32, manifest_hex);
    printf("release %s seq %lld manifest %s\nlink tswarm:k/%s/%s\n", release.name, (long long)release.seq, manifest_hex, key_hex,
           release.name);
    printf("announce it: tswarm seed <dir> --manifest %s (serves the release with the manifest)\n", options.manifest_path);
    return 0;
}

/* ---- resolve ---- */

typedef struct {
    tsw_link            link;
    uint8_t             slot[32];
    char                endpoints[PUBLISHER_MAX_ENDPOINTS][128];
    int                 endpoint_count;
    char                holders[PUBLISHER_MAX_ENDPOINTS][128];   /* endpoints that served a verified record */
    int                 holder_count;
    int                 rejected;
    tswarm_dht_options  dht;
} resolve_state;

static void add_endpoint(resolve_state *state, const char *endpoint) {
    for (int i = 0; i < state->endpoint_count; i++)
        if (strcmp(state->endpoints[i], endpoint) == 0) return;
    if (state->endpoint_count < PUBLISHER_MAX_ENDPOINTS)
        snprintf(state->endpoints[state->endpoint_count++], sizeof state->endpoints[0], "%s", endpoint);
}

/* Discovery options and --peer; with skip_unknown, every other argument is left for the model get. */
static int parse_resolve_options(int argc, char **argv, resolve_state *state, int skip_unknown) {
    if (tsw_link_parse(argv[2], &state->link) != 0 || state->link.kind != TSW_LINK_PUBLISHER ||
        !tsw_release_name_valid(state->link.name))
        return -1;
    for (int i = 0; i < state->link.peer_count; i++) add_endpoint(state, state->link.peers[i]);
    for (int i = 3; i < argc; i++) {
        int dht_option = tswarm_dht_parse_option(argc, argv, &i, &state->dht);
        if (dht_option < 0) return -1;
        if (dht_option == 1) continue;
        if (strcmp(argv[i], "--peer") == 0 && i + 1 < argc) add_endpoint(state, argv[++i]);
        else if (!skip_unknown) return -1;
    }
    tsw_release_slot(state->link.hash, state->link.name, state->slot);
    return 0;
}

/* One holder: its key set when we have none yet, then its release record, offered to the store. */
static void ask_holder(resolve_state *state, const char *state_dir, const char *endpoint, tsw_utp *utp) {
    tsw_get_session session;
    if (tsw_get_session_open(&session, endpoint, state->slot, utp, state->dht.utp_only) != 0) return;
    tsw_byte_buffer bytes;
    tsw_byte_buffer_init(&bytes);
    tsw_key_set key_set;
    int have_key_set = tsw_key_set_store_load(state_dir, state->link.hash, &bytes, &key_set) == 0;
    if (!have_key_set && tsw_get_session_fetch(&session, state->link.hash, TSW_KEY_SET_MAX_SIZE, &bytes) == 0 &&
        tsw_key_set_parse(bytes.bytes, bytes.length, &key_set) == 0 && memcmp(key_set.id, state->link.hash, 32) == 0)
        have_key_set = tsw_key_set_store_save(state_dir, bytes.bytes, bytes.length) == 0;
    if (have_key_set && tsw_get_session_fetch(&session, state->slot, TSW_RELEASE_MAX_SIZE, &bytes) == 0) {
        int offered = tsw_release_store_offer(state_dir, &key_set, state->link.name, bytes.bytes, bytes.length);
        if (offered < 0) {
            fprintf(stderr, "tswarm: %s sent a release record that does not verify (ignored)\n", endpoint);
            state->rejected++;
        } else if (state->holder_count < PUBLISHER_MAX_ENDPOINTS) {
            snprintf(state->holders[state->holder_count++], sizeof state->holders[0], "%s", endpoint);
        }
    }
    tsw_byte_buffer_free(&bytes);
    tsw_get_session_close(&session);
}

/* Asks every holder found, then reads the newest verified release now stored. @return 0, or -1 with a message. */
static int resolve_name(resolve_state *state, tsw_release *release) {
    const char *state_dir = state_dir_of(&state->dht);
    if (!state_dir) return -1;
    if (tswarm_discovery_enabled(&state->dht)) {
        tswarm_dht_session *session = tswarm_dht_session_open(&state->dht);
        if (session) {
            state->endpoint_count = tswarm_dht_session_find(session, state->slot, "K_pub", state->endpoints, state->endpoint_count,
                                                            PUBLISHER_MAX_ENDPOINTS);
            tswarm_dht_session_close(session);
        }
    }
    tsw_utp *utp = tswarm_utp_open_client(&state->dht);
    for (int i = 0; i < state->endpoint_count; i++) ask_holder(state, state_dir, state->endpoints[i], utp);
    tsw_utp_stop(utp);
    tsw_byte_buffer bytes;
    tsw_byte_buffer_init(&bytes);
    tsw_key_set key_set;
    int found = tsw_key_set_store_load(state_dir, state->link.hash, &bytes, &key_set) == 0 &&
                tsw_release_store_load(state_dir, &key_set, state->link.name, &bytes, release) == 0;
    tsw_byte_buffer_free(&bytes);
    if (!found) fprintf(stderr, "tswarm: no verified release of %s from %d holder(s)\n", state->link.name, state->endpoint_count);
    return found ? 0 : -1;
}

static void print_release(const resolve_state *state, const tsw_release *release) {
    char manifest_hex[65], link[200];
    tsw_hex_encode(release->manifest_id, 32, manifest_hex);
    tsw_link_format_manifest(release->manifest_id, release->manifest_size, link, sizeof link);
    printf("name %s seq %lld manifest %s (%d of %d holders answered, %d rejected)\nlink %s\n", release->name,
           (long long)release->seq, manifest_hex, state->holder_count, state->endpoint_count, state->rejected, link);
}

int tswarm_resolve_command(int argc, char **argv) {
    static resolve_state state;
    memset(&state, 0, sizeof state);
    tswarm_dht_options_init(&state.dht);
    if (argc < 3 || parse_resolve_options(argc, argv, &state, 0) != 0) {
        fprintf(stderr, "usage: tswarm resolve tswarm:k/<key set id>/<name> [--peer HOST:PORT]... [discovery options]\n");
        return 2;
    }
    tsw_release release;
    if (resolve_name(&state, &release) != 0) return 1;
    print_release(&state, &release);
    return 0;
}

int tswarm_get_name_command(int argc, char **argv) {
    static resolve_state state;
    memset(&state, 0, sizeof state);
    tswarm_dht_options_init(&state.dht);
    if (parse_resolve_options(argc, argv, &state, 1) != 0) {
        fprintf(stderr, "usage: tswarm get tswarm:k/<key set id>/<name> -o DIR [options]\n");
        return 2;
    }
    tsw_release release;
    if (resolve_name(&state, &release) != 0) return 1;
    print_release(&state, &release);
    static char link[200];
    tsw_link_format_manifest(release.manifest_id, release.manifest_size, link, sizeof link);
    char **model_argv = calloc((size_t)argc + 2 * PUBLISHER_MAX_ENDPOINTS + 1, sizeof *model_argv);
    if (!model_argv) return 1;
    int model_argc = 0;
    for (int i = 0; i < argc; i++) model_argv[model_argc++] = i == 2 ? link : argv[i];
    for (int i = 0; i < state.holder_count; i++) {   /* holders of the record likely hold the manifest */
        model_argv[model_argc++] = "--peer";
        model_argv[model_argc++] = state.holders[i];
    }
    int result = tswarm_get_model_command(model_argc, model_argv);
    free(model_argv);
    return result;
}

/* ---- seeding stored releases ---- */

typedef struct {
    const char          *state_dir;
    tsw_served_manifest *objects;
    size_t               count;
    size_t               capacity;
    size_t               listed_count;    /* the manifests: objects[0 .. listed_count) */
} release_collector;

static int add_object(release_collector *collector, const uint8_t *bytes, size_t length, const uint8_t id[32], const uint8_t key[20]) {
    if (collector->count >= collector->capacity) return -1;
    uint8_t *copy = malloc(length);
    if (!copy) return -1;
    memcpy(copy, bytes, length);
    tsw_served_object_set(&collector->objects[collector->count++], copy, length, id, key);
    return 0;
}

static void collect_release(void *context, const uint8_t *bytes, size_t length) {
    release_collector *collector = context;
    tsw_release release;
    tsw_signature_object signature;
    if (tsw_release_parse(bytes, length, &release, &signature) != 0) return;
    int served = 0;
    for (size_t i = 0; i < collector->listed_count && !served; i++)
        served = collector->objects[i].listed && memcmp(collector->objects[i].id, release.manifest_id, 32) == 0;
    if (!served || collector->count + 2 > collector->capacity) return;
    tsw_byte_buffer key_set_bytes;
    tsw_byte_buffer_init(&key_set_bytes);
    tsw_key_set key_set;
    uint8_t slot[32];
    tsw_release_slot(release.key_set_id, release.name, slot);
    if (tsw_key_set_store_load(collector->state_dir, release.key_set_id, &key_set_bytes, &key_set) == 0 &&
        tsw_release_verify(bytes, length, &key_set, release.name, &release) == 0 &&
        add_object(collector, bytes, length, slot, slot) == 0 &&
        add_object(collector, key_set_bytes.bytes, key_set_bytes.length, key_set.id, slot) == 0)
        printf("release %s seq %lld\n", release.name, (long long)release.seq);
    tsw_byte_buffer_free(&key_set_bytes);
}

size_t tswarm_publisher_add_releases(tswarm_dht_options *dht, tsw_served_manifest *objects, size_t count, size_t capacity) {
    release_collector collector = { state_dir_of(dht), objects, count, capacity, count };
    if (collector.state_dir) tsw_release_store_each(collector.state_dir, collect_release, &collector);
    return collector.count;
}
