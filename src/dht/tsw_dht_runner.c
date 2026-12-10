/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_dht_runner.c
 * @brief Implementation of the UDP driver for the DHT node.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_dht_runner.h"
#include "tsw_dht_state_file.h"
#include "../wire/tsw_peer_id.h"

#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define RUNNER_POLL_MS 50

struct tsw_dht_runner {
    tsw_dht_runner_config config;
    char                  state_path[4096];   /* own copy: the caller's string may not outlive the runner */
    tsw_dht              *dht;
    int                   sockets[2];     /* [0] IPv4, [1] IPv6; -1 when absent */
    pthread_t             thread;
    pthread_mutex_t       lock;
    int                   stopping;
    tsw_dht_foreign_receiver foreign_receiver;   /* under lock */
    void                    *foreign_context;
};

static int64_t monotonic_ms(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static void sleep_ms(int milliseconds) {
    struct timespec pause = { milliseconds / 1000, (long)(milliseconds % 1000) * 1000000L };
    nanosleep(&pause, NULL);
}

static int runner_random(void *context, void *bytes, size_t length) {
    (void)context;
    return tsw_random_bytes(bytes, length);
}

/* Called with the lock held (from inside tsw_dht). */
static int runner_send(void *context, const tsw_dht_address *to, const uint8_t *packet, size_t length) {
    tsw_dht_runner *runner = context;
    int fd = runner->sockets[to->family == 4 ? 0 : 1];
    if (fd < 0) return -1;
    struct sockaddr_storage address;
    socklen_t address_length = tsw_dht_address_to_sockaddr(to, &address);
    return sendto(fd, packet, length, 0, (struct sockaddr *)&address, address_length) == (ssize_t)length ? 0 : -1;
}

static int open_socket(int family, uint16_t port) {
    int fd = socket(family == 4 ? AF_INET : AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_storage address;
    memset(&address, 0, sizeof address);
    socklen_t length;
    if (family == 4) {
        struct sockaddr_in *v4 = (struct sockaddr_in *)&address;
        v4->sin_family = AF_INET;
        v4->sin_port = htons(port);
        length = sizeof *v4;
    } else {
        int only = 1;
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &only, sizeof only);
        struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&address;
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons(port);
        length = sizeof *v6;
    }
    if (bind(fd, (struct sockaddr *)&address, length) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void receive_ready(tsw_dht_runner *runner, int fd) {
    uint8_t packet[TSW_DHT_MAX_PACKET + 1];
    struct sockaddr_storage from;
    socklen_t from_length = sizeof from;
    ssize_t got = recvfrom(fd, packet, sizeof packet, 0, (struct sockaddr *)&from, &from_length);
    if (got <= 0 || got > TSW_DHT_MAX_PACKET) return;   /* oversized datagrams are dropped */
    if (packet[0] != 'd') {   /* not bencode: another protocol on this port (uTP); called under the lock so a
                                 receiver cleared by tsw_dht_runner_set_foreign_receiver is never called after */
        pthread_mutex_lock(&runner->lock);
        if (runner->foreign_receiver)
            runner->foreign_receiver(runner->foreign_context, packet, (size_t)got, (struct sockaddr *)&from, from_length);
        pthread_mutex_unlock(&runner->lock);
        return;
    }
    tsw_dht_address sender;
    if (tsw_dht_address_from_sockaddr((struct sockaddr *)&from, &sender) != 0) return;
    pthread_mutex_lock(&runner->lock);
    tsw_dht_receive(runner->dht, packet, (size_t)got, &sender, monotonic_ms());
    pthread_mutex_unlock(&runner->lock);
}

static void *runner_thread(void *argument) {
    tsw_dht_runner *runner = argument;
    for (int stopping = 0; !stopping; ) {
        struct pollfd fds[2];
        int count = 0;
        for (int f = 0; f < 2; f++)
            if (runner->sockets[f] >= 0) fds[count++] = (struct pollfd){ runner->sockets[f], POLLIN, 0 };
        int ready = poll(fds, (nfds_t)count, RUNNER_POLL_MS);
        for (int i = 0; ready > 0 && i < count; i++)
            if (fds[i].revents & POLLIN) receive_ready(runner, fds[i].fd);
        pthread_mutex_lock(&runner->lock);
        tsw_dht_tick(runner->dht, monotonic_ms());
        stopping = runner->stopping;
        pthread_mutex_unlock(&runner->lock);
    }
    return NULL;
}

/* Bootstrap order (spec §5): saved nodes, user nodes, public routers. */
static void bootstrap(tsw_dht_runner *runner, const tsw_dht_state *state) {
    int64_t now = monotonic_ms();
    for (int i = 0; state && i < state->node_count; i++) tsw_dht_ping(runner->dht, &state->nodes[i].address, now);
    for (int i = 0; i < runner->config.bootstrap_count; i++) {
        tsw_dht_address address;
        if (tsw_dht_address_resolve(runner->config.bootstrap_endpoints[i], 0, &address) == 0) tsw_dht_ping(runner->dht, &address, now);
        else fprintf(stderr, "tswarm: cannot resolve DHT node %s\n", runner->config.bootstrap_endpoints[i]);
    }
    static const char *const routers[] = TSW_DHT_PUBLIC_ROUTERS;
    for (size_t i = 0; runner->config.use_public_routers && i < sizeof routers / sizeof routers[0]; i++)
        for (int f = 0; f < 2; f++) {
            tsw_dht_address address;
            if (runner->sockets[f] >= 0 && tsw_dht_address_resolve(routers[i], f == 0 ? 4 : 6, &address) == 0)
                tsw_dht_bootstrap(runner->dht, &address, now);
        }
}

static int create_node(tsw_dht_runner *runner, const tsw_dht_state *state) {
    int families = (runner->sockets[0] >= 0 ? TSW_DHT_FAMILY_V4 : 0) | (runner->sockets[1] >= 0 ? TSW_DHT_FAMILY_V6 : 0);
    tsw_dht_config config = { .families = families, .read_only = runner->config.read_only,
                              .enforce_bep42 = runner->config.enforce_bep42, .send = runner_send, .send_context = runner,
                              .random = runner_random };
    runner->dht = tsw_dht_new(&config, state ? state->id : NULL, monotonic_ms());
    return runner->dht ? 0 : -1;
}

tsw_dht_runner *tsw_dht_runner_start(const tsw_dht_runner_config *config) {
    tsw_dht_runner *runner = calloc(1, sizeof *runner);
    tsw_dht_state *state = malloc(sizeof *state);
    if (!runner || !state) {
        free(runner);
        free(state);
        return NULL;
    }
    runner->config = *config;
    if (config->state_path) {
        snprintf(runner->state_path, sizeof runner->state_path, "%s", config->state_path);
        runner->config.state_path = runner->state_path;
    }
    int families = config->families ? config->families : TSW_DHT_FAMILY_V4 | TSW_DHT_FAMILY_V6;
    runner->sockets[0] = (families & TSW_DHT_FAMILY_V4) ? open_socket(4, config->port) : -1;
    runner->sockets[1] = (families & TSW_DHT_FAMILY_V6) ? open_socket(6, config->port) : -1;
    int have_state = config->state_path && tsw_dht_state_load(config->state_path, state) == 0;
    if ((runner->sockets[0] < 0 && runner->sockets[1] < 0) || create_node(runner, have_state ? state : NULL) != 0) {
        fprintf(stderr, "tswarm: cannot open the DHT on UDP port %u\n", config->port);
        for (int f = 0; f < 2; f++) if (runner->sockets[f] >= 0) close(runner->sockets[f]);
        free(runner);
        free(state);
        return NULL;
    }
    pthread_mutex_init(&runner->lock, NULL);
    pthread_mutex_lock(&runner->lock);
    bootstrap(runner, have_state ? state : NULL);
    pthread_mutex_unlock(&runner->lock);
    free(state);
    if (pthread_create(&runner->thread, NULL, runner_thread, runner) != 0) {
        fprintf(stderr, "tswarm: cannot start the DHT thread\n");
        runner->stopping = 1;
        tsw_dht_runner_stop(runner);
        return NULL;
    }
    return runner;
}

int tsw_dht_runner_wait_ready(tsw_dht_runner *runner, int nodes, int timeout_ms) {
    tsw_dht_stats stats;
    for (int64_t deadline = monotonic_ms() + timeout_ms;; sleep_ms(RUNNER_POLL_MS)) {
        pthread_mutex_lock(&runner->lock);
        tsw_dht_get_stats(runner->dht, &stats);
        int bootstrapping = tsw_dht_bootstrapping(runner->dht);
        pthread_mutex_unlock(&runner->lock);
        int held = stats.nodes_v4 + stats.nodes_v6;
        if (held >= nodes || (held > 0 && !bootstrapping) || monotonic_ms() >= deadline) return held;
    }
}

int tsw_dht_runner_lookup(tsw_dht_runner *runner, const uint8_t key[TSW_DHT_ID_SIZE], uint16_t announce_port,
                          tsw_dht_found_peer *out, int max, int timeout_ms, tsw_dht_lookup_summary *summary) {
    int64_t started = monotonic_ms();
    pthread_mutex_lock(&runner->lock);
    int handle = tsw_dht_lookup_start(runner->dht, key, announce_port, started);
    pthread_mutex_unlock(&runner->lock);
    memset(summary, 0, sizeof *summary);
    if (handle < 0) return 0;
    for (int done = 0; !done; ) {
        sleep_ms(RUNNER_POLL_MS);
        pthread_mutex_lock(&runner->lock);
        done = tsw_dht_lookup_done(runner->dht, handle) || monotonic_ms() - started >= timeout_ms;
        pthread_mutex_unlock(&runner->lock);
    }
    pthread_mutex_lock(&runner->lock);
    int count = tsw_dht_lookup_peers(runner->dht, handle, out, max);
    tsw_dht_lookup_counts(runner->dht, handle, &summary->queries, &summary->responses, &summary->checked_responses, &summary->announces);
    tsw_dht_lookup_release(runner->dht, handle);
    pthread_mutex_unlock(&runner->lock);
    summary->elapsed_ms = monotonic_ms() - started;
    return count;
}

void tsw_dht_runner_stats(tsw_dht_runner *runner, tsw_dht_stats *stats) {
    pthread_mutex_lock(&runner->lock);
    tsw_dht_get_stats(runner->dht, stats);
    pthread_mutex_unlock(&runner->lock);
}

void tsw_dht_runner_set_foreign_receiver(tsw_dht_runner *runner, tsw_dht_foreign_receiver receiver, void *context) {
    pthread_mutex_lock(&runner->lock);
    runner->foreign_receiver = receiver;
    runner->foreign_context = context;
    pthread_mutex_unlock(&runner->lock);
}

int tsw_dht_runner_send_datagram(void *context, const struct sockaddr *to, socklen_t to_length, const uint8_t *datagram,
                                 size_t length) {
    tsw_dht_runner *runner = context;
    int fd = runner->sockets[to->sa_family == AF_INET ? 0 : 1];
    if (fd < 0) return -1;
    return sendto(fd, datagram, length, 0, to, to_length) == (ssize_t)length ? 0 : -1;
}

static void save_state(tsw_dht_runner *runner) {
    tsw_dht_state *state = malloc(sizeof *state);
    if (!state) return;
    memset(state, 0, sizeof *state);
    memcpy(state->id, tsw_dht_own_id(runner->dht), TSW_DHT_ID_SIZE);
    state->node_count = tsw_dht_export_nodes(runner->dht, 4, state->nodes, TSW_DHT_STATE_MAX_NODES);
    state->node_count += tsw_dht_export_nodes(runner->dht, 6, state->nodes + state->node_count, TSW_DHT_STATE_MAX_NODES);
    if (state->node_count > 0 && tsw_dht_state_save(runner->config.state_path, state) != 0)
        fprintf(stderr, "tswarm: cannot save %s\n", runner->config.state_path);
    free(state);
}

void tsw_dht_runner_stop(tsw_dht_runner *runner) {
    if (!runner) return;
    pthread_mutex_lock(&runner->lock);
    int running = !runner->stopping;
    runner->stopping = 1;
    pthread_mutex_unlock(&runner->lock);
    if (running) pthread_join(runner->thread, NULL);
    if (runner->config.state_path) save_state(runner);
    for (int f = 0; f < 2; f++) if (runner->sockets[f] >= 0) close(runner->sockets[f]);
    tsw_dht_free(runner->dht);
    pthread_mutex_destroy(&runner->lock);
    free(runner);
}
