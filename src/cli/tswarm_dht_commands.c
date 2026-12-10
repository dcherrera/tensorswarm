/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_dht_commands.c
 * @brief Implementation of the CLI's DHT options, discovery, announcer and `dht` commands.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tswarm_dht_commands.h"
#include "../dht/tsw_dht_runner.h"
#include "../hash/tsw_hex.h"
#include "../net/tsw_clock.h"
#include "../net/tsw_lsd.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#define DHT_READY_NODES        16
#define DHT_READY_TIMEOUT_MS   10000
#define DHT_LOOKUP_TIMEOUT_MS  45000
#define DHT_REANNOUNCE_SECONDS (30 * 60)    /* libtorrent practice; BEP 5 sets no peer TTL (spec §5) */
#define DHT_MAX_FOUND          (2 * TSW_DHT_LOOKUP_MAX_PEERS)
#define LSD_WAIT_MS            2000    /* answers to a LAN search, when nothing else was found */

void tswarm_dht_options_init(tswarm_dht_options *options) {
    memset(options, 0, sizeof *options);
    options->enabled = 1;
    options->use_public_routers = 1;
    options->lsd_enabled = 1;
    options->pex_enabled = 1;
    options->utp_enabled = 1;
    options->relay_links = 1;
}

int tswarm_discovery_enabled(const tswarm_dht_options *options) {
    return options->enabled || options->lsd_enabled;
}

int tswarm_dht_parse_option(int argc, char **argv, int *index, tswarm_dht_options *options) {
    const char *option = argv[*index];
    if (strcmp(option, "--no-dht") == 0) options->enabled = 0;
    else if (strcmp(option, "--no-public-bootstrap") == 0) options->use_public_routers = 0;
    else if (strcmp(option, "--no-lsd") == 0) options->lsd_enabled = 0;
    else if (strcmp(option, "--no-pex") == 0) options->pex_enabled = 0;
    else if (strcmp(option, "--no-utp") == 0) options->utp_enabled = 0;
    else if (strcmp(option, "--utp-only") == 0) options->utp_only = 1;
    else if (strcmp(option, "--map-port") == 0) options->map_port = 1;
    else if (strcmp(option, "--no-relay-links") == 0) options->relay_links = 0;
    else if (strcmp(option, "--test-unreachable") == 0) options->test_unreachable = 1;
    else if (strcmp(option, "--relay") == 0) {
        if (*index + 1 >= argc || options->relay_count >= TSWARM_DHT_MAX_NODES) return -1;
        options->relays[options->relay_count++] = argv[++*index];
    }
    else if (strcmp(option, "--nat-gateway") == 0 || strcmp(option, "--upnp-ssdp") == 0) {
        if (*index + 1 >= argc) return -1;
        if (option[2] == 'n') options->nat_gateway = argv[++*index];
        else options->upnp_target = argv[++*index];
    }
    else if (strcmp(option, "--lsd-port") == 0) {
        long port = *index + 1 < argc ? strtol(argv[++*index], NULL, 10) : 0;
        if (port <= 0 || port > 65535) return -1;
        options->lsd_port = (uint16_t)port;
    }
    else if (strcmp(option, "--dht-node") == 0 || strcmp(option, "--state-dir") == 0) {
        if (*index + 1 >= argc) return -1;
        const char *value = argv[++*index];
        if (option[2] == 's') options->state_dir = value;
        else if (options->node_count < TSWARM_DHT_MAX_NODES) options->nodes[options->node_count++] = value;
        else return -1;
    } else {
        return 0;
    }
    return 1;
}

int tswarm_dht_state_file(tswarm_dht_options *options, const char *name, char *path, size_t capacity) {
    if (!options->state_dir) {
        const char *home = getenv("HOME");
        if (!home) return -1;
        snprintf(options->state_dir_buffer, sizeof options->state_dir_buffer, "%s/.tensorswarm", home);
        options->state_dir = options->state_dir_buffer;
    }
    if (mkdir(options->state_dir, 0700) != 0 && errno != EEXIST) {
        fprintf(stderr, "tswarm: cannot create %s\n", options->state_dir);
        return -1;
    }
    return snprintf(path, capacity, "%s/%s", options->state_dir, name) < (int)capacity ? 0 : -1;
}

static tsw_dht_runner *open_runner(tswarm_dht_options *options, uint16_t port, int read_only) {
    char state_path[4096];
    tsw_dht_runner_config config = { .port = port, .read_only = read_only, .enforce_bep42 = 1,
                                     .bootstrap_endpoints = options->nodes, .bootstrap_count = options->node_count,
                                     .use_public_routers = options->use_public_routers };
    if (tswarm_dht_state_file(options, "dht.dat", state_path, sizeof state_path) == 0) config.state_path = state_path;
    return tsw_dht_runner_start(&config);
}

/* Appends found peers not already listed. @return new count. */
static int append_endpoints(const tsw_dht_found_peer *found, int found_count, char (*endpoints)[128], int count, int max) {
    for (int i = 0; i < found_count && count < max; i++) {
        char text[128];
        tsw_dht_address_format(&found[i].address, text, sizeof text);
        int duplicate = 0;
        for (int e = 0; e < count && !duplicate; e++) duplicate = strcmp(endpoints[e], text) == 0;
        if (!duplicate) snprintf(endpoints[count++], 128, "%s", text);
    }
    return count;
}

static void print_lookup(const char *what, int peers, const tsw_dht_lookup_summary *summary) {
    printf("dht: %s: %d peers, %d queries, %d responses (%d from BEP 42 ids), %lld ms\n", what, peers, summary->queries,
           summary->responses, summary->checked_responses, (long long)summary->elapsed_ms);
}

struct tswarm_dht_session {
    tsw_dht_runner     *runner;
    tsw_lsd            *lsd;
    tsw_dht_found_peer *found;
};

static tsw_lsd *open_lsd(const tswarm_dht_options *options, uint16_t port) {
    tsw_lsd_config config = { .announce_port = port ? port : TSWARM_DEFAULT_LISTEN_PORT, .group_port = options->lsd_port };
    return tsw_lsd_start(&config);
}

tswarm_dht_session *tswarm_dht_session_open(tswarm_dht_options *options) {
    tswarm_dht_session *session = calloc(1, sizeof *session);
    if (!session) return NULL;
    session->found = malloc(DHT_MAX_FOUND * sizeof *session->found);
    if (options->enabled) session->runner = open_runner(options, 0, 1);
    if (options->lsd_enabled) session->lsd = open_lsd(options, options->listen_port);
    if (!session->found || (!session->runner && !session->lsd)) {
        tswarm_dht_session_close(session);
        return NULL;
    }
    if (session->runner)
        printf("dht: %d nodes in the routing table\n", tsw_dht_runner_wait_ready(session->runner, DHT_READY_NODES, DHT_READY_TIMEOUT_MS));
    fflush(stdout);
    return session;
}

int tswarm_dht_session_find(tswarm_dht_session *session, const uint8_t key[20], const char *label, char (*endpoints)[128],
                            int count, int max) {
    if (session->lsd) tsw_lsd_want(session->lsd, key);
    if (session->runner) {
        tsw_dht_lookup_summary summary;
        int got = tsw_dht_runner_lookup(session->runner, key, 0, session->found, DHT_MAX_FOUND, DHT_LOOKUP_TIMEOUT_MS, &summary);
        print_lookup(label, got, &summary);
        count = append_endpoints(session->found, got, endpoints, count, max);
    }
    if (session->lsd) {
        if (count == 0) tsw_clock_sleep_ms(LSD_WAIT_MS);
        int before = count;
        count = tsw_lsd_peers(session->lsd, key, endpoints, count, max);
        printf("lsd: %s: %d peers on the LAN\n", label, count - before);
    }
    fflush(stdout);
    return count;
}

void tswarm_dht_session_close(tswarm_dht_session *session) {
    if (!session) return;
    tsw_lsd_stop(session->lsd);
    if (session->runner) {
        tsw_dht_stats stats;
        tsw_dht_runner_stats(session->runner, &stats);
        printf("dht: traffic %llu packets / %llu bytes out, %llu packets / %llu bytes in\n", (unsigned long long)stats.packets_out,
               (unsigned long long)stats.bytes_out, (unsigned long long)stats.packets_in, (unsigned long long)stats.bytes_in);
        fflush(stdout);
        tsw_dht_runner_stop(session->runner);
    }
    free(session->found);
    free(session);
}

int tswarm_dht_find_peers(tswarm_dht_options *options, const tsw_file_record *record, int have_root,
                          char (*endpoints)[128], int count, int max) {
    tswarm_dht_session *session = tswarm_dht_session_open(options);
    if (!session) return count;
    uint8_t keys[2][32];
    tsw_file_record_lookup_key(record->sha256, keys[0]);
    if (have_root) tsw_file_record_infohash_v2(record, keys[1]);
    for (int k = 0; k < (have_root ? 2 : 1); k++)
        count = tswarm_dht_session_find(session, keys[k], k == 0 ? "K_file" : "K_v2", endpoints, count, max);
    tswarm_dht_session_close(session);
    return count;
}

void tswarm_dht_add_file_keys(tswarm_dht_announce_list *list, const tsw_file_record *record) {
    uint8_t infohash[32];
    if (list->count + 2 > TSWARM_DHT_MAX_ANNOUNCE) return;
    tsw_file_record_lookup_key(record->sha256, list->keys[list->count]);
    snprintf(list->labels[list->count++], sizeof list->labels[0], "K_file");
    tsw_file_record_infohash_v2(record, infohash);
    memcpy(list->keys[list->count], infohash, 20);
    snprintf(list->labels[list->count++], sizeof list->labels[0], "K_v2");
}

typedef struct {
    tsw_dht_runner           *runner;
    tswarm_dht_announce_list  list;
    uint16_t                  port;
    tswarm_dht_options       *options;   /* lives for the process */
} announcer;

static void *announcer_thread(void *argument) {
    announcer *state = argument;
    tsw_dht_found_peer *found = malloc(DHT_MAX_FOUND * sizeof *found);
    if (!found) return NULL;
    tsw_dht_runner_wait_ready(state->runner, DHT_READY_NODES, DHT_READY_TIMEOUT_MS);
    for (;;) {   /* one key after another: the lookups spread over the 30 minutes on their own */
        for (int k = 0; k < state->list.count; k++) {
            tsw_dht_lookup_summary summary;
            int got = tsw_dht_runner_lookup(state->runner, state->list.keys[k], state->port, found, DHT_MAX_FOUND,
                                            DHT_LOOKUP_TIMEOUT_MS, &summary);
            printf("dht: announced %s to %d nodes (%d queries, %d other holders, %lld ms)\n", state->list.labels[k],
                   summary.announces, summary.queries, got, (long long)summary.elapsed_ms);
            fflush(stdout);
            for (int i = 0; i < got && state->options->holders_found && strcmp(state->list.labels[k], "K_file") == 0; i++) {
                char endpoint[128];
                tsw_dht_address_format(&found[i].address, endpoint, sizeof endpoint);
                state->options->holders_found(state->options->holders_context, endpoint);
            }
        }
        struct timespec pause = { DHT_REANNOUNCE_SECONDS, 0 };
        nanosleep(&pause, NULL);
    }
}

tsw_dht_runner *tswarm_dht_start_announcer(tswarm_dht_options *options, const tswarm_dht_announce_list *list, uint16_t port,
                                           uint16_t announce_port) {
    announcer *state = malloc(sizeof *state);
    if (!state) return NULL;
    state->runner = open_runner(options, port, 0);
    state->list = *list;
    state->port = announce_port;
    state->options = options;
    pthread_t thread;
    if (!state->runner || pthread_create(&thread, NULL, announcer_thread, state) != 0) {
        if (state->runner) tsw_dht_runner_stop(state->runner);
        free(state);
        return NULL;
    }
    pthread_detach(thread);   /* runs for the life of `tswarm seed` */
    return state->runner;
}

tsw_utp *tswarm_utp_open_client(const tswarm_dht_options *options) {
    if (!options->utp_enabled) return NULL;
    tsw_utp_config config = { .port = 0 };
    return tsw_utp_start(&config);
}

static int utp_from_runner(void *context, const uint8_t *datagram, size_t length, const struct sockaddr *from, socklen_t from_length) {
    return tsw_utp_receive(context, datagram, length, from, from_length);
}

tsw_utp *tswarm_utp_open_listener(const tswarm_dht_options *options, tsw_dht_runner *runner, uint16_t port) {
    if (!options->utp_enabled) return NULL;
    tsw_utp_config config = { .port = port, .accept_incoming = 1, .drop_unsolicited = options->test_unreachable };
    if (runner) {
        config.send = tsw_dht_runner_send_datagram;
        config.send_context = runner;
    }
    tsw_utp *utp = tsw_utp_start(&config);
    if (utp && runner) tsw_dht_runner_set_foreign_receiver(runner, utp_from_runner, utp);
    return utp;
}

int tswarm_lsd_start_holder(tswarm_dht_options *options, const tswarm_dht_announce_list *list, uint16_t port) {
    tsw_lsd *lsd = open_lsd(options, port);
    if (!lsd) return -1;
    for (int k = 0; k < list->count; k++) tsw_lsd_hold(lsd, list->keys[k]);
    return 0;   /* runs for the life of the seeding process */
}

/* `--key HEX`: a raw 20-byte DHT key (any torrent's v1 infohash), for measuring the DHT itself. */
static int run_raw_lookup(const char *key_text, tswarm_dht_options *options) {
    uint8_t key[TSW_DHT_ID_SIZE];
    if (tsw_hex_decode(key_text, key, sizeof key) != 0) return -1;
    tsw_dht_runner *runner = open_runner(options, 0, 1);
    tsw_dht_found_peer *found = malloc(DHT_MAX_FOUND * sizeof *found);
    if (runner && found) {
        printf("dht: %d nodes in the routing table\n", tsw_dht_runner_wait_ready(runner, DHT_READY_NODES, DHT_READY_TIMEOUT_MS));
        tsw_dht_lookup_summary summary;
        int got = tsw_dht_runner_lookup(runner, key, 0, found, DHT_MAX_FOUND, DHT_LOOKUP_TIMEOUT_MS, &summary);
        print_lookup("key", got, &summary);
    }
    free(found);
    if (runner) tsw_dht_runner_stop(runner);
    return runner ? 0 : 1;
}

static int run_lookup(int argc, char **argv, tswarm_dht_options *options) {
    if (argc >= 5 && strcmp(argv[3], "--key") == 0) {
        for (int i = 5; i < argc; i++)
            if (tswarm_dht_parse_option(argc, argv, &i, options) != 1) return -1;
        return run_raw_lookup(argv[4], options);
    }
    tsw_file_record record;
    memset(&record, 0, sizeof record);
    int have_root = 0;
    if (argc < 4 || tsw_hex_decode(argv[3], record.sha256, 32) != 0) return -1;
    for (int i = 4; i < argc; i++) {
        int dht_option = tswarm_dht_parse_option(argc, argv, &i, options);
        if (dht_option < 0) return -1;
        if (dht_option == 1) continue;
        if (i + 1 >= argc) return -1;
        if (strcmp(argv[i], "--size") == 0) record.size = strtoull(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--root") == 0 && tsw_hex_decode(argv[++i], record.pieces_root, 32) == 0) have_root = 1;
        else return -1;
    }
    if (have_root && record.size == 0) return -1;
    char (*endpoints)[128] = malloc(DHT_MAX_FOUND * sizeof *endpoints);
    if (!endpoints) return 1;
    int count = tswarm_dht_find_peers(options, &record, have_root, endpoints, 0, DHT_MAX_FOUND);
    for (int i = 0; i < count; i++) printf("peer %s\n", endpoints[i]);
    free(endpoints);
    return 0;
}

static int run_node(int argc, char **argv, tswarm_dht_options *options) {
    long port = 0;
    for (int i = 3; i < argc; i++) {
        int dht_option = tswarm_dht_parse_option(argc, argv, &i, options);
        if (dht_option < 0) return -1;
        if (dht_option == 1) continue;
        if (strcmp(argv[i], "--listen") == 0 && i + 1 < argc) port = strtol(argv[++i], NULL, 10);
        else return -1;
    }
    if (port <= 0 || port > 65535) return -1;
    tsw_dht_runner *runner = open_runner(options, (uint16_t)port, 0);
    if (!runner) return 1;
    printf("dht node on UDP port %ld\n", port);
    fflush(stdout);
    for (;;) {
        struct timespec pause = { 60, 0 };
        nanosleep(&pause, NULL);
        tsw_dht_stats stats;
        tsw_dht_runner_stats(runner, &stats);
        printf("dht: %d + %d nodes, %llu queries answered\n", stats.nodes_v4, stats.nodes_v6, (unsigned long long)stats.queries_answered);
        fflush(stdout);
    }
}

int tswarm_dht_command(int argc, char **argv) {
    tswarm_dht_options options;
    tswarm_dht_options_init(&options);
    int result = -1;
    if (argc >= 3 && strcmp(argv[2], "lookup") == 0) result = run_lookup(argc, argv, &options);
    else if (argc >= 3 && strcmp(argv[2], "node") == 0) result = run_node(argc, argv, &options);
    if (result < 0)
        fprintf(stderr, "usage: tswarm dht lookup <sha256> [--size N --root HEX] [DHT options]\n"
                        "       tswarm dht lookup --key HEX40 [DHT options]\n"
                        "       tswarm dht node --listen PORT [DHT options]\n"
                        "DHT options: --dht-node HOST:PORT... --no-public-bootstrap --state-dir DIR\n");
    return result < 0 ? 2 : result;
}
