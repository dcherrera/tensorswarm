/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_dht_runner.h
 * @brief Runs a tsw_dht node over UDP (IPv4 and, when available, IPv6) on its own thread: loads and saves `dht.dat`,
 *        bootstraps in the spec §5 order (saved nodes, user nodes, public routers), and offers blocking lookups.
 *        Other protocols can share its UDP port: datagrams that are not DHT messages (first byte not `d`) go to a
 *        foreign receiver (uTP), which sends through tsw_dht_runner_send_datagram.
 *
 * @status None
 * @issues The IPv6 socket binds the unspecified address (BEP 32 prefers one global address).
 * @todo None
 */

#ifndef TSW_DHT_RUNNER_H
#define TSW_DHT_RUNNER_H

#include <stdint.h>
#include <sys/socket.h>

#include "tsw_dht.h"

/* Public routers run by third parties (re-checked 2026-12-10); contacted for nodes, never stored (BEP 5). */
#define TSW_DHT_PUBLIC_ROUTERS { "router.bittorrent.com:6881", "router.utorrent.com:6881", "dht.transmissionbt.com:6881", \
                                 "dht.libtorrent.org:25401", "dht.aelitis.com:6881" }

typedef struct {
    uint16_t     port;                  /* UDP port (0: any) */
    int          read_only;             /* BEP 43 */
    int          enforce_bep42;
    int          families;              /* 0: both */
    const char  *state_path;            /* dht.dat, NULL: none */
    const char **bootstrap_endpoints;   /* user nodes "host:port" */
    int          bootstrap_count;
    int          use_public_routers;
} tsw_dht_runner_config;

typedef struct {
    int      queries;
    int      responses;
    int      checked_responses;
    int      announces;
    int64_t  elapsed_ms;
} tsw_dht_lookup_summary;

typedef struct tsw_dht_runner tsw_dht_runner;

/** Binds, loads state, starts bootstrapping. @return the runner, or NULL with a message on stderr. */
tsw_dht_runner *tsw_dht_runner_start(const tsw_dht_runner_config *config);

/** Waits until the table holds `nodes` nodes, or bootstrapping has ended with a non-empty table, or timeout.
 *  @return nodes in the table. */
int tsw_dht_runner_wait_ready(tsw_dht_runner *runner, int nodes, int timeout_ms);

/**
 * Looks up key (announcing announce_port when > 0 and not read-only); blocks until done or timeout.
 * @return peers written to out (BEP 42-vouched first).
 */
int tsw_dht_runner_lookup(tsw_dht_runner *runner, const uint8_t key[TSW_DHT_ID_SIZE], uint16_t announce_port,
                          tsw_dht_found_peer *out, int max, int timeout_ms, tsw_dht_lookup_summary *summary);

void tsw_dht_runner_stats(tsw_dht_runner *runner, tsw_dht_stats *stats);

/** Receives datagrams that are not DHT messages. @return 1 when handled. */
typedef int (*tsw_dht_foreign_receiver)(void *context, const uint8_t *datagram, size_t length, const struct sockaddr *from,
                                        socklen_t from_length);

/** Sets (or clears, receiver NULL) the receiver of non-DHT datagrams on the runner's port. */
void tsw_dht_runner_set_foreign_receiver(tsw_dht_runner *runner, tsw_dht_foreign_receiver receiver, void *context);

/** Sends a datagram from the runner's socket of the destination's family (runner is a tsw_dht_runner). @return 0, or -1. */
int tsw_dht_runner_send_datagram(void *runner, const struct sockaddr *to, socklen_t to_length, const uint8_t *datagram,
                                 size_t length);

/** Stops the thread, saves `dht.dat`, closes sockets, frees. */
void tsw_dht_runner_stop(tsw_dht_runner *runner);

#endif
