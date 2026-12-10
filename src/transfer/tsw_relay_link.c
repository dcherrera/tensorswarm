/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_relay_link.c
 * @brief Implementation of the relay links of a seeder behind a NAT.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_relay_link.h"
#include "tsw_peer_source.h"
#include "../net/tsw_clock.h"
#include "../wire/tsw_holepunch_message.h"

#include <arpa/inet.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RETRY_MS            60000
#define MANAGER_TICK_MS     1000
#define PUNCHES_PER_MINUTE  10

typedef struct {
    char    endpoint[128];
    int     linked;          /* a link thread runs for it */
    int64_t retry_at_ms;
} relay_candidate;

struct tsw_relay_links {
    tsw_relay_links_config config;
    pthread_mutex_t        lock;
    relay_candidate        candidates[TSW_RELAY_CANDIDATES];
    int                    candidate_count;
    int                    open_links;
};

typedef struct {
    tsw_relay_links *links;
    int              index;
} link_job;

/* Punches towards the peer a relay introduced, at most PUNCHES_PER_MINUTE per link. */
static void punch(tsw_relay_links *links, const char *relay, const tsw_holepunch_message *message, int64_t *window_start, int *count) {
    int64_t now = tsw_clock_ms();
    if (now - *window_start >= 60000) {
        *window_start = now;
        *count = 0;
    }
    char host[INET6_ADDRSTRLEN];
    if (message->type != TSW_HOLEPUNCH_CONNECT || ++*count > PUNCHES_PER_MINUTE ||
        !inet_ntop(message->is_v6 ? AF_INET6 : AF_INET, message->ip, host, sizeof host)) return;
    printf("relay %s: punching to %s:%u (BEP 55)\n", relay, host, message->port);
    fflush(stdout);
    tsw_utp_punch(links->config.utp, host, message->port);
}

static void hold_link(tsw_relay_links *links, const char *endpoint) {
    tsw_peer_source source;
    tsw_peer_source_options options = { .listen_port = links->config.listen_port, .utp = links->config.utp, .utp_only = 1 };
    if (tsw_peer_source_open(&source, endpoint, links->config.key, links->config.piece_count, &options) != 0 ||
        !source.remote.holepunch_id) {
        tsw_peer_source_close(&source);
        return;
    }
    static const uint8_t not_interested[5] = { 0, 0, 0, 1, 3 };   /* free the relay's upload slot */
    if (tsw_tcp_send_all(source.fd, not_interested, sizeof not_interested, 10000) == 0) {
        pthread_mutex_lock(&links->lock);
        links->open_links++;
        pthread_mutex_unlock(&links->lock);
        printf("relay %s: linked (peers that cannot reach us can be introduced)\n", endpoint);
        fflush(stdout);
        int64_t window_start = tsw_clock_ms();
        int punches = 0;
        while (tsw_peer_source_poll(&source, MANAGER_TICK_MS) == 0) {
            if (!source.holepunch_received) continue;
            source.holepunch_received = 0;
            punch(links, endpoint, &source.holepunch, &window_start, &punches);
        }
        pthread_mutex_lock(&links->lock);
        links->open_links--;
        pthread_mutex_unlock(&links->lock);
    }
    tsw_peer_source_close(&source);
}

static void *link_thread(void *argument) {
    link_job *job = argument;
    tsw_relay_links *links = job->links;
    char endpoint[128];
    pthread_mutex_lock(&links->lock);
    snprintf(endpoint, sizeof endpoint, "%s", links->candidates[job->index].endpoint);
    pthread_mutex_unlock(&links->lock);
    hold_link(links, endpoint);
    pthread_mutex_lock(&links->lock);
    links->candidates[job->index].linked = 0;
    links->candidates[job->index].retry_at_ms = tsw_clock_ms() + RETRY_MS;
    pthread_mutex_unlock(&links->lock);
    free(job);
    return NULL;
}

/* Starts links to candidates while fewer than max_links threads run. */
static void *manager_thread(void *argument) {
    tsw_relay_links *links = argument;
    for (;;) {
        pthread_mutex_lock(&links->lock);
        int running = 0;
        for (int i = 0; i < links->candidate_count; i++) running += links->candidates[i].linked;
        for (int i = 0; i < links->candidate_count && running < links->config.max_links; i++) {
            relay_candidate *candidate = &links->candidates[i];
            if (candidate->linked || tsw_clock_ms() < candidate->retry_at_ms) continue;
            link_job *job = malloc(sizeof *job);
            pthread_t thread;
            if (!job) break;
            *job = (link_job){ links, i };
            candidate->linked = 1;
            if (pthread_create(&thread, NULL, link_thread, job) != 0) {
                candidate->linked = 0;
                free(job);
                break;
            }
            pthread_detach(thread);
            running++;
        }
        pthread_mutex_unlock(&links->lock);
        tsw_clock_sleep_ms(MANAGER_TICK_MS);
    }
    return NULL;
}

tsw_relay_links *tsw_relay_links_start(const tsw_relay_links_config *config) {
    tsw_relay_links *links = calloc(1, sizeof *links);
    if (!links) return NULL;
    links->config = *config;
    if (links->config.max_links <= 0) links->config.max_links = TSW_RELAY_LINKS_DEFAULT;
    pthread_mutex_init(&links->lock, NULL);
    pthread_t thread;
    if (pthread_create(&thread, NULL, manager_thread, links) != 0) {
        pthread_mutex_destroy(&links->lock);
        free(links);
        return NULL;
    }
    pthread_detach(thread);
    return links;
}

void tsw_relay_links_offer(tsw_relay_links *links, const char *endpoint) {
    if (!links || strlen(endpoint) >= sizeof links->candidates[0].endpoint) return;
    pthread_mutex_lock(&links->lock);
    int known = 0;
    for (int i = 0; i < links->candidate_count && !known; i++) known = strcmp(links->candidates[i].endpoint, endpoint) == 0;
    if (!known && links->candidate_count < TSW_RELAY_CANDIDATES) {
        relay_candidate *candidate = &links->candidates[links->candidate_count++];
        memset(candidate, 0, sizeof *candidate);
        snprintf(candidate->endpoint, sizeof candidate->endpoint, "%s", endpoint);
    }
    pthread_mutex_unlock(&links->lock);
}

int tsw_relay_links_open(tsw_relay_links *links) {
    pthread_mutex_lock(&links->lock);
    int open = links->open_links;
    pthread_mutex_unlock(&links->lock);
    return open;
}
