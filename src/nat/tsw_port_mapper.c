/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_port_mapper.c
 * @brief Implementation of the port-mapping thread.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_port_mapper.h"
#include "tsw_gateway.h"
#include "tsw_natpmp.h"
#include "tsw_upnp.h"
#include "../net/tsw_tcp_socket.h"

#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

#define REQUESTED_LIFETIME   7200   /* PCP / NAT-PMP, seconds */
#define UPNP_LEASE           3600
#define RETRY_SECONDS        300    /* after a failed renewal */
#define MIN_RENEW_SECONDS    30
#define UPNP_SEARCH_MS       2000

struct tsw_port_mapper {
    tsw_port_mapper_config  config;
    char                    gateway[64];
    uint16_t                gateway_port;
    char                    ssdp_target[80];
    tsw_port_mapping        mappings[2];   /* [0] TCP, [1] UDP */
    tsw_upnp_gateway        upnp;
    tsw_port_mapper_status  status;
    pthread_t               thread;
    pthread_mutex_t         lock;
    pthread_cond_t          changed;
    int                     stopping;
};

/* PCP or NAT-PMP for TCP and UDP. @return 0 when both mapped. */
static int map_natpmp(tsw_port_mapper *mapper, tsw_port_mapper_status *status) {
    if (mapper->config.no_natpmp || !mapper->gateway[0]) return -1;
    for (int i = 0; i < 2; i++) {
        tsw_port_mapping *mapping = &mapper->mappings[i];
        if (!mapping->method) {
            mapping->protocol = i == 0 ? TSW_MAP_TCP : TSW_MAP_UDP;
            mapping->internal_port = mapping->external_port = mapper->config.port;
        }
        mapping->lifetime = REQUESTED_LIFETIME;
        if (tsw_natpmp_request(mapper->gateway, mapper->gateway_port, mapping, 1) != 0) return -1;
    }
    status->method = mapper->mappings[0].method == 1 ? TSW_MAPPED_PCP : TSW_MAPPED_NATPMP;
    status->external_tcp_port = mapper->mappings[0].external_port;
    status->external_udp_port = mapper->mappings[1].external_port;
    uint32_t lifetime = mapper->mappings[0].lifetime < mapper->mappings[1].lifetime ? mapper->mappings[0].lifetime : mapper->mappings[1].lifetime;
    status->lifetime = lifetime;
    if (!inet_ntop(AF_INET, mapper->mappings[0].external_ip, status->external_ip, sizeof status->external_ip) ||
        strcmp(status->external_ip, "0.0.0.0") == 0) status->external_ip[0] = '\0';
    return 0;
}

static int map_upnp(tsw_port_mapper *mapper, tsw_port_mapper_status *status) {
    if (mapper->config.no_upnp) return -1;
    if (!mapper->upnp.host[0] &&
        tsw_upnp_discover(mapper->ssdp_target[0] ? mapper->ssdp_target : NULL, UPNP_SEARCH_MS, &mapper->upnp) != 0) return -1;
    int error_code;
    if (tsw_upnp_add_mapping(&mapper->upnp, "TCP", mapper->config.port, mapper->config.port, UPNP_LEASE, &error_code) != 0 ||
        tsw_upnp_add_mapping(&mapper->upnp, "UDP", mapper->config.port, mapper->config.port, UPNP_LEASE, &error_code) != 0) {
        if (error_code) fprintf(stderr, "tswarm: UPnP gateway %s refused the port mapping (error %d)\n", mapper->upnp.host, error_code);
        return -1;
    }
    status->method = TSW_MAPPED_UPNP;
    status->external_tcp_port = status->external_udp_port = mapper->config.port;
    status->lifetime = UPNP_LEASE;
    if (tsw_upnp_external_address(&mapper->upnp, status->external_ip, sizeof status->external_ip) != 0) status->external_ip[0] = '\0';
    return 0;
}

/* One mapping round. @return seconds until the next one. */
static int map_once(tsw_port_mapper *mapper) {
    tsw_port_mapper_status status = { .done = 1 };
    int previous = mapper->status.method;
    int mapped = (previous == TSW_MAPPED_UPNP ? -1 : map_natpmp(mapper, &status)) == 0 || map_upnp(mapper, &status) == 0;
    pthread_mutex_lock(&mapper->lock);
    if (mapped || !mapper->status.done) mapper->status = status;
    mapper->status.done = 1;
    pthread_cond_broadcast(&mapper->changed);
    pthread_mutex_unlock(&mapper->lock);
    if (!mapped) return RETRY_SECONDS;
    int renew = status.lifetime ? (int)(status.lifetime / 2) : UPNP_LEASE / 2;
    return renew < MIN_RENEW_SECONDS ? MIN_RENEW_SECONDS : renew;
}

static void unmap(tsw_port_mapper *mapper) {
    if (mapper->status.method == TSW_MAPPED_UPNP) {
        tsw_upnp_delete_mapping(&mapper->upnp, "TCP", mapper->config.port);
        tsw_upnp_delete_mapping(&mapper->upnp, "UDP", mapper->config.port);
    } else if (mapper->status.method != TSW_MAPPED_NONE) {
        for (int i = 0; i < 2; i++) {
            mapper->mappings[i].lifetime = 0;
            tsw_natpmp_request(mapper->gateway, mapper->gateway_port, &mapper->mappings[i], 0);
        }
    }
}

static void *mapper_thread(void *argument) {
    tsw_port_mapper *mapper = argument;
    for (;;) {
        int wait_seconds = map_once(mapper);
        struct timeval now;
        gettimeofday(&now, NULL);
        struct timespec until = { now.tv_sec + wait_seconds, (long)now.tv_usec * 1000 };
        pthread_mutex_lock(&mapper->lock);
        while (!mapper->stopping && pthread_cond_timedwait(&mapper->changed, &mapper->lock, &until) != ETIMEDOUT) { }
        int stopping = mapper->stopping;
        pthread_mutex_unlock(&mapper->lock);
        if (stopping) break;
    }
    unmap(mapper);
    return NULL;
}

tsw_port_mapper *tsw_port_mapper_start(const tsw_port_mapper_config *config) {
    tsw_port_mapper *mapper = calloc(1, sizeof *mapper);
    if (!mapper) return NULL;
    mapper->config = *config;
    if (config->gateway) {
        if (tsw_tcp_parse_endpoint(config->gateway, mapper->gateway, sizeof mapper->gateway, &mapper->gateway_port) != 0)
            snprintf(mapper->gateway, sizeof mapper->gateway, "%s", config->gateway);
    } else if (tsw_default_gateway(mapper->gateway, sizeof mapper->gateway) != 0) {
        mapper->gateway[0] = '\0';
    }
    if (config->ssdp_target) snprintf(mapper->ssdp_target, sizeof mapper->ssdp_target, "%s", config->ssdp_target);
    mapper->config.gateway = mapper->config.ssdp_target = NULL;   /* the caller's strings may not outlive us */
    pthread_mutex_init(&mapper->lock, NULL);
    pthread_cond_init(&mapper->changed, NULL);
    if (pthread_create(&mapper->thread, NULL, mapper_thread, mapper) != 0) {
        pthread_cond_destroy(&mapper->changed);
        pthread_mutex_destroy(&mapper->lock);
        free(mapper);
        return NULL;
    }
    return mapper;
}

int tsw_port_mapper_wait(tsw_port_mapper *mapper, int timeout_ms, tsw_port_mapper_status *status) {
    struct timeval now;
    gettimeofday(&now, NULL);
    int64_t until_us = (int64_t)now.tv_sec * 1000000 + now.tv_usec + (int64_t)timeout_ms * 1000;
    struct timespec until = { (time_t)(until_us / 1000000), (long)(until_us % 1000000) * 1000 };
    pthread_mutex_lock(&mapper->lock);
    while (!mapper->status.done && pthread_cond_timedwait(&mapper->changed, &mapper->lock, &until) != ETIMEDOUT) { }
    *status = mapper->status;
    pthread_mutex_unlock(&mapper->lock);
    return status->method != TSW_MAPPED_NONE;
}

void tsw_port_mapper_stop(tsw_port_mapper *mapper) {
    if (!mapper) return;
    pthread_mutex_lock(&mapper->lock);
    mapper->stopping = 1;
    pthread_cond_broadcast(&mapper->changed);
    pthread_mutex_unlock(&mapper->lock);
    pthread_join(mapper->thread, NULL);
    pthread_cond_destroy(&mapper->changed);
    pthread_mutex_destroy(&mapper->lock);
    free(mapper);
}
