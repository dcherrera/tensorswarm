/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_port_mapper.h
 * @brief Keeps the listen port (TCP and UDP) mapped on the home gateway, opt-in (spec §8): PCP, then NAT-PMP, then
 *        UPnP IGD. Runs on its own thread: maps at start, renews at half the granted lifetime, deletes the mappings
 *        on stop.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_PORT_MAPPER_H
#define TSW_PORT_MAPPER_H

#include <stdint.h>

typedef struct {
    uint16_t    port;            /* internal port, mapped for TCP and UDP */
    const char *gateway;         /* PCP / NAT-PMP server "IPv4" or "IPv4:port" (NULL: the default gateway, port 5351) */
    const char *ssdp_target;     /* UPnP search target "IPv4:port" (NULL: the SSDP multicast group) */
    int         no_natpmp;       /* skip PCP and NAT-PMP */
    int         no_upnp;         /* skip UPnP */
} tsw_port_mapper_config;

enum { TSW_MAPPED_NONE = 0, TSW_MAPPED_PCP = 1, TSW_MAPPED_NATPMP = 2, TSW_MAPPED_UPNP = 3 };

typedef struct {
    int      done;               /* the first attempt finished */
    int      method;             /* TSW_MAPPED_*; NONE when nothing worked */
    char     external_ip[64];    /* "" when the gateway did not say */
    uint16_t external_tcp_port;
    uint16_t external_udp_port;
    uint32_t lifetime;           /* seconds granted (0: permanent UPnP lease) */
} tsw_port_mapper_status;

typedef struct tsw_port_mapper tsw_port_mapper;

/** Starts the mapper thread. @return NULL on OOM or thread failure. */
tsw_port_mapper *tsw_port_mapper_start(const tsw_port_mapper_config *config);

/** Waits up to timeout_ms for the first attempt; copies the status. @return 1 when mapped. */
int tsw_port_mapper_wait(tsw_port_mapper *mapper, int timeout_ms, tsw_port_mapper_status *status);

/** Deletes the mappings it made, stops the thread, frees. NULL is a no-op. */
void tsw_port_mapper_stop(tsw_port_mapper *mapper);

#endif
