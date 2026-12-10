/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_main.c
 * @brief The `tswarm` command line: `record`, `seed`, `get`, `dht`, `manifest`, `daemon`, `keygen`, `publish`, `resolve`.
 *
 * @status Phase 3: peers by address and through the Mainline DHT; manifests.
 * @issues None
 * @todo None
 */

#include "../hash/tsw_hex.h"
#include "../net/tsw_tcp_socket.h"
#include "../record/tsw_file_record.h"
#include "../transfer/tsw_fetch.h"
#include "../transfer/tsw_seeder.h"
#include "tswarm_daemon_client.h"
#include "tswarm_dht_commands.h"
#include "tswarm_manifest_commands.h"
#include "tswarm_model_commands.h"
#include "tswarm_progress.h"
#include "tswarm_publisher_commands.h"
#include "tswarm_seed_options.h"
#include "../manifest/tsw_link.h"
#include "../transfer/tsw_peer_source.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CLI_MAX_SOURCES         32

static int print_usage(void) {
    fprintf(stderr,
            "usage: tswarm record <file>\n"
            "       tswarm seed <file> [seeding options] [DHT options]\n"
            "       tswarm get <sha256 | tswarm:f/... | magnet:?...> --size N -o PATH [--root HEX] [--peer HOST:PORT]... [--web URL]... [--progress]\n"
            "       tswarm get tswarm:m/<id> | --manifest-file M  -o DIR [--peer HOST:PORT]... [--no-hf-web]\n"
            "       tswarm seed <dir> --manifest M... [--dir D --manifest M...]... [--file F]... [seeding options]\n"
            "                  [--web-streams N] [--web-protocols CURL_PROTO] [seeding options] [DHT options]\n"
            "       (get: peers first; web seeds take what no peer has, help while peers deliver under\n"
            "        --web-floor RATE, default 1M per second, and join the endgame; --web-race: no preference)\n"
            "       (get seeds what it downloaded until --seed-ratio, default 1.0; --no-seed exits at once)\n"
            "       tswarm get <link> [--state-dir DIR]   (no -o: through the running tswarmd)\n"
            "       tswarm daemon url | status | ls | add <link> | accept | pause | resume | remove <id>\n"
            "       tswarm dht lookup | node ...\n"
            "       tswarm manifest build | from-hf | show ...\n"
            "       tswarm keygen -o DIR\n"
            "       tswarm publish <manifest file> --key DIR --name NAME [--seq N]\n"
            "       tswarm resolve tswarm:k/<key set id>/<name> [--peer HOST:PORT]...\n"
            "       tswarm get tswarm:k/<key set id>/<name> -o DIR [model get options]\n"
            "Discovery options: --no-dht  --dht-node HOST:PORT...  --no-public-bootstrap  --state-dir DIR  --no-lsd  --no-pex\n"
            "Transport options: --no-utp  --utp-only  --map-port (PCP / NAT-PMP / UPnP)  --nat-gateway IP[:PORT]\n"
            "  --relay HOST:PORT (BEP 55 introducer)  --no-relay-links\n"
            "(state, incl. dht.dat, in ~/.tensorswarm by default)\n" TSWARM_SEED_OPTIONS_USAGE);
    return 2;
}

static void print_record(const tsw_file_record *record) {
    char sha_text[65], root_text[65], infohash_text[65];
    uint8_t infohash[32];
    tsw_file_record_infohash_v2(record, infohash);
    tsw_hex_encode(record->sha256, 32, sha_text);
    tsw_hex_encode(record->pieces_root, 32, root_text);
    tsw_hex_encode(infohash, 32, infohash_text);
    printf("sha256 %s\nsize %llu\nroot %s\ninfohash_v2 %s\n", sha_text, (unsigned long long)record->size, root_text,
           infohash_text);
}

static int run_record_command(const char *path) {
    tsw_file_record record;
    int result = tsw_file_record_compute(path, &record, NULL);
    if (result == -1) fprintf(stderr, "tswarm: cannot read %s\n", path);
    if (result == -2) fprintf(stderr, "tswarm: %s is empty (empty files have no record)\n", path);
    if (result == -3) fprintf(stderr, "tswarm: out of memory hashing %s\n", path);
    if (result != 0) return 1;
    print_record(&record);
    return 0;
}

static int run_seed_command(int argc, char **argv) {
    const char *path = argv[2];
    tswarm_dht_options dht;
    tswarm_dht_options_init(&dht);
    tswarm_seed_options seed;
    tswarm_seed_options_init(&seed);
    for (int i = 3; i < argc; i++) {
        int dht_option = tswarm_dht_parse_option(argc, argv, &i, &dht);
        int seed_option = dht_option == 0 ? tswarm_seed_parse_option(argc, argv, &i, &seed) : 0;
        if (dht_option < 0 || seed_option < 0 || (dht_option == 0 && seed_option == 0)) return print_usage();
    }
    tsw_served_file served;
    if (tsw_served_file_open(path, &served) != 0) return 1;
    print_record(&served.record);
    tsw_seed_set set = { &served, 1, NULL, 0 };
    int result = tswarm_seed_serve(&seed, &dht, &set, seed.caps.ratio > 0);
    tsw_served_file_close(&served);
    return result;
}

static tsw_link first_link;   /* tswarm:f/ or magnet link given instead of a sha256 */

/* argv[2]: a sha256, a tswarm:f/ link or a magnet link. @return 0, or -1. */
static int apply_first_argument(const char *text, tsw_fetch_request *request, const char **peers, const char **webs) {
    if (strncmp(text, "tswarm:", 7) != 0 && strncmp(text, "magnet:", 7) != 0) return tsw_hex_decode(text, request->sha256, 32);
    if (tsw_link_parse(text, &first_link) != 0 || (first_link.kind != TSW_LINK_FILE && first_link.kind != TSW_LINK_MAGNET)) return -1;
    if (first_link.kind == TSW_LINK_FILE) memcpy(request->sha256, first_link.hash, 32);
    if (first_link.has_size) request->size = first_link.size;
    if (first_link.has_root) {
        memcpy(request->root, first_link.root, 32);
        request->have_root = 1;
    }
    for (int i = 0; i < first_link.peer_count; i++) peers[request->peer_count++] = first_link.peers[i];
    for (int i = 0; i < first_link.web_count; i++) webs[request->web_count++] = first_link.web[i];
    return 0;
}

/* Magnet: the infohash commits to sha256, size and root, so the first peer whose record hashes to it anchors all
 * three. @return 0 with request->sha256/root set, or -1. */
static int resolve_magnet_record(tsw_fetch_request *request) {
    tsw_file_record probe = { .size = request->size };
    uint64_t piece_count = tsw_file_record_piece_count(&probe);
    for (int i = 0; i < request->peer_count; i++) {
        tsw_peer_source source;
        uint8_t infohash[32];
        int opened = tsw_peer_source_open(&source, request->peer_endpoints[i], first_link.hash, piece_count, NULL) == 0;
        int matches = opened && source.remote.has_record && source.remote.record.size == request->size &&
                      tsw_file_record_infohash_v2(&source.remote.record, infohash) == 0 && memcmp(infohash, first_link.hash, 32) == 0;
        if (matches) {
            memcpy(request->sha256, source.remote.record.sha256, 32);
            memcpy(request->root, source.remote.record.pieces_root, 32);
            request->have_root = 1;
        }
        tsw_peer_source_close(&source);
        if (matches) return 0;
    }
    fprintf(stderr, "tswarm: no peer told a record matching the magnet's infohash\n");
    return -1;
}

/* Seeds the file just downloaded until its ratio target (spec §9: seeding on by default, with caps). */
static int seed_after_get(tswarm_seed_options *seed, tswarm_dht_options *dht, const char *path) {
    if (!seed->ratio_given) seed->caps.ratio = TSW_SEED_DEFAULT_GET_RATIO;
    if (seed->caps.ratio <= 0) {
        fprintf(stderr, "tswarm: get seeds until a ratio; use --no-seed to skip seeding\n");
        return 2;
    }
    tsw_served_file served;
    if (tsw_served_file_open(path, &served) != 0) return 1;
    tsw_seed_set set = { &served, 1, NULL, 0 };
    int result = tswarm_seed_serve(seed, dht, &set, 1);
    tsw_served_file_close(&served);
    return result;
}

/* Parses get's options into request. @return 0, or -1 on a usage error. */
static int parse_get_options(int argc, char **argv, tsw_fetch_request *request, const char **peers, const char **webs,
                             tswarm_dht_options *dht, tswarm_seed_options *seed, int *progress) {
    if (apply_first_argument(argv[2], request, peers, webs) != 0) return -1;
    for (int i = 3; i < argc; i++) {
        int dht_option = tswarm_dht_parse_option(argc, argv, &i, dht);
        int seed_option = dht_option == 0 ? tswarm_seed_parse_option(argc, argv, &i, seed) : 0;
        if (dht_option < 0 || seed_option < 0) return -1;
        if (dht_option == 1 || seed_option == 1) continue;
        const char *option = argv[i];
        if (strcmp(option, "--progress") == 0 || strcmp(option, "--web-race") == 0) {
            if (option[2] == 'p') *progress = 1;
            else request->web_race = 1;
            continue;
        }
        const char *value = i + 1 < argc ? argv[i + 1] : NULL;
        if (!value) return -1;
        i++;
        if (strcmp(option, "--size") == 0) request->size = strtoull(value, NULL, 10);
        else if (strcmp(option, "-o") == 0) request->output_path = value;
        else if (strcmp(option, "--root") == 0) {
            if (tsw_hex_decode(value, request->root, 32) != 0) return -1;
            request->have_root = 1;
        } else if (strcmp(option, "--peer") == 0 && request->peer_count < CLI_MAX_SOURCES) peers[request->peer_count++] = value;
        else if (strcmp(option, "--web") == 0 && request->web_count < CLI_MAX_SOURCES) webs[request->web_count++] = value;
        else if (strcmp(option, "--web-protocols") == 0) request->web_protocols = value;
        else if (strcmp(option, "--web-streams") == 0) {
            request->web_streams = atoi(value);
            if (request->web_streams < 1 || request->web_streams > TSW_FETCH_MAX_WEB_STREAMS) return -1;
        } else if (strcmp(option, "--web-floor") == 0) {
            if (tsw_seed_parse_size(value, &request->peer_floor_rate) != 0 || request->peer_floor_rate == 0) return -1;
        }
        else return -1;
    }
    return (request->size > 0 && request->output_path) ? 0 : -1;
}

static int run_get_command(int argc, char **argv) {
    const char *peers[CLI_MAX_SOURCES], *webs[CLI_MAX_SOURCES];
    static char endpoints[CLI_MAX_SOURCES][128];
    char bad_roots_path[4096];
    tswarm_dht_options dht;
    tswarm_dht_options_init(&dht);
    tsw_fetch_request request;
    memset(&request, 0, sizeof request);
    request.peer_endpoints = peers;
    request.web_urls = webs;
    tswarm_seed_options seed;
    tswarm_progress progress = { .last_permille = -1 };
    tswarm_seed_options_init(&seed);
    if (parse_get_options(argc, argv, &request, peers, webs, &dht, &seed, &progress.enabled) != 0) return print_usage();
    if (progress.enabled) {
        progress.total = progress.file_size = request.size;
        request.progress = tswarm_progress_fetch;
        request.progress_context = &progress;
    }
    request.download_rate = seed.caps.download_rate;
    dht.listen_port = seed.no_seed ? 0 : (uint16_t)seed.port;
    request.listen_port = dht.listen_port;
    request.no_pex = !dht.pex_enabled;
    if (tswarm_dht_state_file(&dht, "bad_roots", bad_roots_path, sizeof bad_roots_path) == 0) request.bad_roots_path = bad_roots_path;
    if (strncmp(argv[2], "magnet:", 7) == 0) {
        tswarm_dht_session *session = tswarm_discovery_enabled(&dht) ? tswarm_dht_session_open(&dht) : NULL;
        if (session) {   /* a magnet names only K_v2 */
            int count = 0;
            for (; count < request.peer_count; count++) snprintf(endpoints[count], sizeof endpoints[0], "%s", peers[count]);
            count = tswarm_dht_session_find(session, first_link.hash, "K_v2", endpoints, count, CLI_MAX_SOURCES);
            for (int i = 0; i < count; i++) peers[i] = endpoints[i];
            request.peer_count = count;
            tswarm_dht_session_close(session);
        }
        if (resolve_magnet_record(&request) != 0) return 1;
    } else if (tswarm_discovery_enabled(&dht)) {   /* peers given by address first, then holders found on the DHT / LAN */
        tsw_file_record record = { .size = request.size };
        memcpy(record.sha256, request.sha256, 32);
        memcpy(record.pieces_root, request.root, 32);
        int count = 0;
        for (; count < request.peer_count; count++) snprintf(endpoints[count], sizeof endpoints[0], "%s", peers[count]);
        count = tswarm_dht_find_peers(&dht, &record, request.have_root, endpoints, count, CLI_MAX_SOURCES);
        for (int i = 0; i < count; i++) peers[i] = endpoints[i];
        request.peer_count = count;
    }
    request.utp = tswarm_utp_open_client(&dht);
    request.utp_only = dht.utp_only;
    tsw_fetch_report report;
    int result = tsw_fetch_run(&request, &report);
    tsw_utp_stop(request.utp);
    printf("%s: %llu bytes from peers, %llu from web seeds, %llu pieces reused, %d sources dropped, root %s\n",
           result == 0 ? "verified" : "failed", (unsigned long long)report.bytes_from_peers,
           (unsigned long long)report.bytes_from_web, (unsigned long long)report.pieces_reused, report.sources_dropped,
           request.have_root ? "given" : report.root_was_claimed ? "claimed by peers" : "none (final sha256 only)");
    if (result != 0) return 1;
    return seed.no_seed ? 0 : seed_after_get(&seed, &dht, request.output_path);
}

static int has_argument(int argc, char **argv, const char *name) {
    for (int i = 2; i < argc; i++)
        if (strcmp(argv[i], name) == 0) return 1;
    return 0;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc == 3 && strcmp(argv[1], "record") == 0) return run_record_command(argv[2]);
    if (argc >= 3 && strcmp(argv[1], "seed") == 0)
        return has_argument(argc, argv, "--manifest") || has_argument(argc, argv, "--file") ? tswarm_seed_model_command(argc, argv) : run_seed_command(argc, argv);
    if (argc >= 3 && strcmp(argv[1], "get") == 0 && strncmp(argv[2], "tswarm:k/", 9) == 0) return tswarm_get_name_command(argc, argv);
    if (argc >= 3 && strcmp(argv[1], "get") == 0 && !has_argument(argc, argv, "-o") && !has_argument(argc, argv, "--resolve-only"))
        return tswarm_daemon_get_command(argc, argv);
    if (argc >= 3 && strcmp(argv[1], "get") == 0)
        return strncmp(argv[2], "tswarm:m/", 9) == 0 || has_argument(argc, argv, "--manifest-file") ? tswarm_get_model_command(argc, argv)
                                                                                         : run_get_command(argc, argv);
    if (argc >= 2 && strcmp(argv[1], "daemon") == 0) return tswarm_daemon_command(argc, argv);
    if (argc >= 2 && strcmp(argv[1], "dht") == 0) return tswarm_dht_command(argc, argv);
    if (argc >= 2 && strcmp(argv[1], "manifest") == 0) return tswarm_manifest_command(argc, argv);
    if (argc >= 2 && strcmp(argv[1], "keygen") == 0) return tswarm_keygen_command(argc, argv);
    if (argc >= 2 && strcmp(argv[1], "publish") == 0) return tswarm_publish_command(argc, argv);
    if (argc >= 2 && strcmp(argv[1], "resolve") == 0) return tswarm_resolve_command(argc, argv);
    return print_usage();
}
