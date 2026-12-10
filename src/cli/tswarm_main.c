/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_main.c
 * @brief The `tswarm` command line: `record`, `seed`, `get`, `dht`.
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
#include "tswarm_dht_commands.h"
#include "tswarm_manifest_commands.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CLI_DEFAULT_PORT        6881
#define CLI_MAX_CONNECTIONS     40
#define CLI_MAX_SOURCES         32

static int print_usage(void) {
    fprintf(stderr,
            "usage: tswarm record <file>\n"
            "       tswarm seed <file> [--listen PORT] [DHT options]\n"
            "       tswarm get <sha256> --size N -o PATH [--root HEX] [--peer HOST:PORT]... [--web URL]...\n"
            "                  [--web-streams N] [--web-protocols CURL_PROTO] [DHT options]\n"
            "       tswarm dht lookup | node ...\n"
            "       tswarm manifest build | from-hf | show ...\n"
            "DHT options: --no-dht  --dht-node HOST:PORT...  --no-public-bootstrap  --state-dir DIR\n"
            "(state, incl. dht.dat, in ~/.tensorswarm by default)\n");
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
    long port = CLI_DEFAULT_PORT;
    tswarm_dht_options dht;
    tswarm_dht_options_init(&dht);
    for (int i = 3; i < argc; i++) {
        int dht_option = tswarm_dht_parse_option(argc, argv, &i, &dht);
        if (dht_option < 0) return print_usage();
        if (dht_option == 1) continue;
        if (strcmp(argv[i], "--listen") == 0 && i + 1 < argc) port = strtol(argv[++i], NULL, 10);
        else return print_usage();
    }
    if (port <= 0 || port > 65535) return print_usage();
    tsw_served_file served;
    if (tsw_served_file_open(path, &served) != 0) return 1;
    int listen_fd = tsw_tcp_listen((uint16_t)port);
    if (listen_fd < 0) {
        fprintf(stderr, "tswarm: cannot listen on port %ld\n", port);
        tsw_served_file_close(&served);
        return 1;
    }
    print_record(&served.record);
    printf("seeding on port %ld\n", port);
    fflush(stdout);
    if (dht.enabled && tswarm_dht_start_announcer(&dht, &served.record, (uint16_t)port) != 0)
        fprintf(stderr, "tswarm: DHT unavailable; seeding to peers that know this address only\n");
    tsw_seeder_run(&served, listen_fd, CLI_MAX_CONNECTIONS);
    fprintf(stderr, "tswarm: accept failed; seeding stopped\n");
    tsw_served_file_close(&served);
    return 1;
}

/* Parses get's options into request. @return 0, or -1 on a usage error. */
static int parse_get_options(int argc, char **argv, tsw_fetch_request *request, const char **peers, const char **webs,
                             tswarm_dht_options *dht) {
    if (tsw_hex_decode(argv[2], request->sha256, 32) != 0) return -1;
    for (int i = 3; i < argc; i++) {
        int dht_option = tswarm_dht_parse_option(argc, argv, &i, dht);
        if (dht_option < 0) return -1;
        if (dht_option == 1) continue;
        const char *option = argv[i];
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
    if (parse_get_options(argc, argv, &request, peers, webs, &dht) != 0) return print_usage();
    if (tswarm_dht_state_file(&dht, "bad_roots", bad_roots_path, sizeof bad_roots_path) == 0) request.bad_roots_path = bad_roots_path;
    if (dht.enabled) {   /* peers given by address first, then holders found through the DHT */
        tsw_file_record record = { .size = request.size };
        memcpy(record.sha256, request.sha256, 32);
        memcpy(record.pieces_root, request.root, 32);
        int count = 0;
        for (; count < request.peer_count; count++) snprintf(endpoints[count], sizeof endpoints[0], "%s", peers[count]);
        count = tswarm_dht_find_peers(&dht, &record, request.have_root, endpoints, count, CLI_MAX_SOURCES);
        for (int i = 0; i < count; i++) peers[i] = endpoints[i];
        request.peer_count = count;
    }
    tsw_fetch_report report;
    int result = tsw_fetch_run(&request, &report);
    printf("%s: %llu bytes from peers, %llu from web seeds, %llu pieces reused, %d sources dropped, root %s\n",
           result == 0 ? "verified" : "failed", (unsigned long long)report.bytes_from_peers,
           (unsigned long long)report.bytes_from_web, (unsigned long long)report.pieces_reused, report.sources_dropped,
           request.have_root ? "given" : report.root_was_claimed ? "claimed by peers" : "none (final sha256 only)");
    return result == 0 ? 0 : 1;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc == 3 && strcmp(argv[1], "record") == 0) return run_record_command(argv[2]);
    if (argc >= 3 && strcmp(argv[1], "seed") == 0) return run_seed_command(argc, argv);
    if (argc >= 3 && strcmp(argv[1], "get") == 0) return run_get_command(argc, argv);
    if (argc >= 2 && strcmp(argv[1], "dht") == 0) return tswarm_dht_command(argc, argv);
    if (argc >= 2 && strcmp(argv[1], "manifest") == 0) return tswarm_manifest_command(argc, argv);
    return print_usage();
}
