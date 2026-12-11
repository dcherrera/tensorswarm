/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_seed_options.c
 * @brief Implementation of the shared seeding options and the serve step.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tswarm_seed_options.h"
#include "../nat/tsw_port_mapper.h"
#include "../transfer/tsw_relay_link.h"
#include "../net/tsw_tcp_socket.h"
#include "../transfer/tsw_choker.h"

#include <pthread.h>
#include <signal.h>
#include <errno.h>
#include <stdio.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void tswarm_seed_options_init(tswarm_seed_options *options) {
    memset(options, 0, sizeof *options);
    tsw_seed_caps_default(&options->caps);
    options->port = TSWARM_DEFAULT_LISTEN_PORT;
}

static int parse_count(const char *text, int low, int high, int *out) {
    char *end = NULL;
    long value = strtol(text, &end, 10);
    if (!end || *end || end == text || value < low || value > high) return -1;
    *out = (int)value;
    return 0;
}

static int parse_ratio(const char *text, double *ratio) {
    char *end = NULL;
    double value = strtod(text, &end);
    if (!end || *end || end == text || !(value >= 0) || value > 1e6) return -1;
    *ratio = value;
    return 0;
}

int tswarm_seed_parse_option(int argc, char **argv, int *index, tswarm_seed_options *options) {
    const char *option = argv[*index];
    if (strcmp(option, "--no-seed") == 0 || strcmp(option, "--no-record-cache") == 0) {
        if (option[5] == 's') options->no_seed = 1;
        else options->no_record_cache = 1;
        return 1;
    }
    static const char *const with_value[] = { "--listen", "--seed-ratio", "--max-upload-rate", "--max-download-rate",
                                              "--monthly-upload", "--seed-hours", "--max-connections",
                                              "--max-connections-per-ip", "--upload-slots", "--max-seeded-files",
                                              "--mode" };
    int known = -1;
    for (int i = 0; i < (int)(sizeof with_value / sizeof with_value[0]); i++)
        if (strcmp(option, with_value[i]) == 0) known = i;
    if (known < 0) return 0;
    if (*index + 1 >= argc) return -1;
    const char *value = argv[++*index];
    tsw_seed_caps *caps = &options->caps;
    int port = 0, result;
    switch (known) {
    case 0: result = parse_count(value, 1, 65535, &port); options->port = port; break;
    case 1: result = parse_ratio(value, &caps->ratio); options->ratio_given = 1; break;
    case 2: result = tsw_seed_parse_size(value, &caps->upload_rate); break;
    case 3: result = tsw_seed_parse_size(value, &caps->download_rate); break;
    case 4: result = tsw_seed_parse_size(value, &caps->monthly_upload); break;
    case 5: result = tsw_seed_parse_hours(value, &caps->hours_start, &caps->hours_end); break;
    case 6: result = parse_count(value, 1, TSW_CHOKER_MAX_PEERS, &caps->max_connections); break;
    case 7: result = parse_count(value, 1, TSW_CHOKER_MAX_PEERS, &caps->max_connections_per_ip); break;
    case 8: result = parse_count(value, 1, 64, &caps->upload_slots); break;
    case 9: result = parse_count(value, 1, 1 << 20, &caps->max_files); break;
    default: result = tswarm_mode_parse(value, &options->mode); break;
    }
    return result == 0 ? 1 : -1;
}

const char *tswarm_seed_record_cache(const tswarm_seed_options *options, tswarm_dht_options *dht, char *path, size_t capacity) {
    if (options->no_record_cache || tswarm_dht_state_file(dht, "records", path, capacity) != 0) return NULL;
    if (mkdir(path, 0700) != 0 && errno != EEXIST) {
        fprintf(stderr, "tswarm: cannot create %s; files are hashed on each start\n", path);
        return NULL;
    }
    return path;
}

/* port: the local listen port (DHT socket, LSD); announce_port: the one peers reach us on (mapped). @return the
 * announcing DHT node (its port carries uTP too), or NULL. */
static tsw_dht_runner *announce_set(tswarm_dht_options *dht, const tsw_seed_set *set, uint16_t port, uint16_t announce_port) {
    tswarm_dht_announce_list *list = calloc(1, sizeof *list);
    if (!list) return NULL;
    for (size_t i = 0; i < set->manifest_count && list->count < TSWARM_DHT_MAX_ANNOUNCE; i++) {
        int repeated = 0;   /* a key set and its release record share K_pub */
        for (int k = 0; k < list->count && !repeated; k++) repeated = memcmp(list->keys[k], set->manifests[i].lookup_key, 20) == 0;
        if (repeated) continue;
        memcpy(list->keys[list->count], set->manifests[i].lookup_key, 20);
        snprintf(list->labels[list->count++], sizeof list->labels[0], "%s", set->manifests[i].listed ? "K_man" : "K_pub");
    }
    for (size_t i = 0; i < set->file_count; i++) tswarm_dht_add_file_keys(list, &set->files[i].record);
    tsw_dht_runner *runner = dht->enabled ? tswarm_dht_start_announcer(dht, list, port, announce_port) : NULL;
    if (dht->enabled && !runner) fprintf(stderr, "tswarm: DHT unavailable; seeding to peers that know this address only\n");
    if (dht->lsd_enabled && tswarm_lsd_start_holder(dht, list, port) != 0)
        fprintf(stderr, "tswarm: not announcing on the LAN (LSD unavailable)\n");
    free(list);
    return runner;
}

static int utp_accept(void *context, struct sockaddr_storage *from) { return tsw_utp_accept(context, from); }

/* Relay links (BEP 55): the announcer's holders reach them through this, once they exist. */
static pthread_mutex_t relay_links_lock = PTHREAD_MUTEX_INITIALIZER;
static tsw_relay_links *relay_links;

static void offer_holder(void *context, const char *endpoint) {
    (void)context;
    pthread_mutex_lock(&relay_links_lock);
    tsw_relay_links_offer(relay_links, endpoint);
    pthread_mutex_unlock(&relay_links_lock);
}

/* Links to relays: every --relay, and DHT holders unless a port mapping made us reachable or --no-relay-links. */
static void start_relay_links(const tswarm_dht_options *dht, tsw_utp *utp, const tsw_seed_set *set, uint16_t port, int mapped) {
    int automatic = dht->relay_links && dht->enabled && !mapped;
    if (!utp || set->file_count == 0 || (dht->relay_count == 0 && !automatic)) return;
    tsw_relay_links_config config = { .utp = utp, .piece_count = tsw_file_record_piece_count(&set->files[0].record),
                                      .listen_port = port };
    memcpy(config.key, set->files[0].lookup_key, 20);
    tsw_relay_links *links = tsw_relay_links_start(&config);
    for (int i = 0; links && i < dht->relay_count; i++) tsw_relay_links_offer(links, dht->relays[i]);
    if (automatic) {
        pthread_mutex_lock(&relay_links_lock);
        relay_links = links;
        pthread_mutex_unlock(&relay_links_lock);
    }
}

#define MAPPING_WAIT_MS 15000

static volatile sig_atomic_t stop_requested;
static void request_stop(int signal_number) { (void)signal_number; stop_requested = 1; }

/* --map-port: maps the listen port, prints the result and catches SIGINT / SIGTERM so the mapping is deleted on
 * exit. @return the mapper (NULL: off); *announce_port becomes the external TCP port when one was mapped. */
static tsw_port_mapper *start_port_mapping(const tswarm_dht_options *dht, uint16_t port, uint16_t *announce_port, int *mapped) {
    *announce_port = port;
    *mapped = 0;
    if (!dht->map_port) return NULL;
    tsw_port_mapper_config config = { .port = port, .gateway = dht->nat_gateway, .ssdp_target = dht->upnp_target };
    tsw_port_mapper *mapper = tsw_port_mapper_start(&config);
    if (!mapper) return NULL;
    static const char *const methods[] = { "none", "PCP", "NAT-PMP", "UPnP" };
    tsw_port_mapper_status status;
    if (tsw_port_mapper_wait(mapper, MAPPING_WAIT_MS, &status)) {
        printf("port mapping: %s, external %s TCP %u, UDP %u, lifetime %u s\n", methods[status.method],
               status.external_ip[0] ? status.external_ip : "(address not given)", status.external_tcp_port,
               status.external_udp_port, status.lifetime);
        *announce_port = status.external_tcp_port;
        *mapped = 1;
    } else {
        printf("port mapping: none (no PCP, NAT-PMP or UPnP gateway mapped port %u; retrying every 5 minutes)\n", port);
    }
    fflush(stdout);
    signal(SIGINT, request_stop);
    signal(SIGTERM, request_stop);
    return mapper;
}

int tswarm_seed_mode_refused(const tswarm_seed_options *options) {
    if (options->mode == TSWARM_MODE_SEED) return 0;
    fprintf(stderr, "tswarm: --mode %s never serves; seeding refused\n", tswarm_mode_name(options->mode));
    return 1;
}

int tswarm_seed_serve(tswarm_seed_options *options, tswarm_dht_options *dht, const tsw_seed_set *set, int stop_when_ratio_met) {
    if (tswarm_seed_mode_refused(options)) return 1;
    tswarm_first_use_notice(dht, options->mode);
    int listen_fd = dht->test_unreachable ? -1 : tsw_tcp_listen((uint16_t)options->port);   /* unreachable: TCP refused */
    if (listen_fd < 0 && !dht->test_unreachable) {
        fprintf(stderr, "tswarm: cannot listen on port %ld\n", options->port);
        return 1;
    }
    options->caps.no_pex = !dht->pex_enabled;
    char monthly_path[4096];
    const char *monthly = tswarm_dht_state_file(dht, "upload_month", monthly_path, sizeof monthly_path) == 0 ? monthly_path : NULL;
    tsw_seeder *seeder = tsw_seeder_new(set, &options->caps, monthly);
    if (!seeder) {
        if (listen_fd >= 0) close(listen_fd);
        fprintf(stderr, "tswarm: out of memory\n");
        return 1;
    }
    printf("seeding %zu files on port %ld", set->file_count, options->port);
    if (options->caps.ratio > 0) printf(" until ratio %.2f", options->caps.ratio);
    printf("\n");
    fflush(stdout);
    uint16_t announce_port;
    int mapped;
    tsw_port_mapper *mapper = start_port_mapping(dht, (uint16_t)options->port, &announce_port, &mapped);
    if (mapper) tsw_seeder_set_stop_flag(seeder, &stop_requested);
    dht->holders_found = offer_holder;
    tsw_dht_runner *runner = tswarm_discovery_enabled(dht) ? announce_set(dht, set, (uint16_t)options->port, announce_port) : NULL;
    tsw_seed_listener listeners[2];
    int listener_count = 0;
    if (!dht->test_unreachable) listeners[listener_count++] = tsw_seed_tcp_listener(&listen_fd);
    tsw_utp *utp = tswarm_utp_open_listener(dht, runner, (uint16_t)options->port);
    if (utp) listeners[listener_count++] = (tsw_seed_listener){ tsw_utp_accept_poll_fd(utp), utp_accept, utp, 1 };
    else if (dht->utp_enabled) fprintf(stderr, "tswarm: uTP unavailable; seeding over TCP only\n");
    start_relay_links(dht, utp, set, (uint16_t)options->port, mapped);
    int result = tsw_seeder_run(seeder, listeners, listener_count, stop_when_ratio_met);
    tsw_seeder_stats stats;
    tsw_seeder_get_stats(seeder, &stats);
    printf("seeding %s: %llu bytes uploaded, %d of %zu files at their ratio, %d connections refused by caps\n",
           result == 0 ? "done" : "stopped", (unsigned long long)stats.uploaded, stats.files_done, set->file_count,
           stats.refused);
    if (result < 0) fprintf(stderr, "tswarm: accept failed; seeding stopped\n");
    tsw_port_mapper_stop(mapper);   /* deletes the mappings */
    if (result == 1) return 0;      /* stopped by a signal: exit without waiting for open connections */
    tsw_seeder_free(seeder);
    if (runner) tsw_dht_runner_set_foreign_receiver(runner, NULL, NULL);
    tsw_utp_stop(utp);
    if (listen_fd >= 0) close(listen_fd);
    return result == 0 ? 0 : 1;
}
