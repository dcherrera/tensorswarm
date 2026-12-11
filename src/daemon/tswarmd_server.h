/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarmd_server.h
 * @brief tswarmd's HTTP server: listens on loopback (and, only when the user asks, one LAN address), at most
 *        TSWARMD_SERVER_MAX_CONNECTIONS at once, a whole-request deadline (slow clients are cut off), one request per
 *        connection. Serves the WASM UI's files without the token and the API with it (tsw_control_check_*), and runs
 *        the supervision loop: child output, exits, queued work, the seeder.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSWARMD_SERVER_H
#define TSWARMD_SERVER_H

#include <signal.h>
#include <stdint.h>

#include "tswarmd.h"
#include "../control/tsw_control_auth.h"

#define TSWARMD_SERVER_MAX_CONNECTIONS 32
#define TSWARMD_SERVER_DEADLINE_MS     5000
#define TSWARMD_SERVER_MAX_FILE        (16 * 1024 * 1024)

typedef struct {
    int                listen_fds[2];       /* loopback, and the LAN address when bound; -1: none */
    tsw_control_policy policy;
} tswarmd_server;

/** Binds 127.0.0.1:port (and lan_host:port when given). @return 0, or -1 with a message on stderr. */
int tswarmd_server_open(tswarmd_server *server, uint16_t port, const char *lan_host);

/** Runs until *stop is set, then stops every child it started and returns. */
void tswarmd_server_run(tswarmd_server *server, tswarmd *daemon, const volatile sig_atomic_t *stop);

void tswarmd_server_close(tswarmd_server *server);

#endif
