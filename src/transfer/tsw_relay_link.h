/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_relay_link.h
 * @brief The target side of BEP 55 for a seeder that peers may not reach (behind a NAT): it keeps a few uTP
 *        connections open to other holders of a file (relays), saying `p` and `ut_holepunch` and not interested.
 *        When a relay sends a connect for a peer that wants us, it starts a uTP connection to that peer from the
 *        listen port, which opens our NAT to it; the peer's own connection then gets through. Candidates come from
 *        the caller (`--relay`, DHT holders); a failed one is retried after a minute. Punches are rate-limited.
 *
 * @status None
 * @issues Links use one file's key (the first seeded file).
 * @todo None
 */

#ifndef TSW_RELAY_LINK_H
#define TSW_RELAY_LINK_H

#include <stdint.h>

#include "../utp/tsw_utp.h"

#define TSW_RELAY_LINKS_DEFAULT  2
#define TSW_RELAY_CANDIDATES     32

typedef struct {
    tsw_utp  *utp;            /* the seeder's engine (its listen port) */
    uint8_t   key[20];        /* lookup key of a seeded file */
    uint64_t  piece_count;
    uint16_t  listen_port;
    int       max_links;      /* 0: TSW_RELAY_LINKS_DEFAULT */
} tsw_relay_links_config;

typedef struct tsw_relay_links tsw_relay_links;

/** @return the manager (its thread runs for the life of the process), or NULL. */
tsw_relay_links *tsw_relay_links_start(const tsw_relay_links_config *config);

/** A holder that may relay for us ("host:port"); duplicates are ignored. */
void tsw_relay_links_offer(tsw_relay_links *links, const char *endpoint);

/** @return links open now. */
int tsw_relay_links_open(tsw_relay_links *links);

#endif
