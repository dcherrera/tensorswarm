/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_dht_commands.h
 * @brief DHT parts of the `tswarm` CLI: shared options, peer discovery for `get`, the 30-minute announcer for
 *        `seed`, and the `tswarm dht lookup | node` commands.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSWARM_DHT_COMMANDS_H
#define TSWARM_DHT_COMMANDS_H

#include <stdint.h>

#include "../record/tsw_file_record.h"

#define TSWARM_DHT_MAX_NODES 16

typedef struct {
    int         enabled;                         /* --no-dht clears */
    int         use_public_routers;              /* --no-public-bootstrap clears */
    const char *state_dir;                       /* --state-dir (default ~/.tensorswarm) */
    const char *nodes[TSWARM_DHT_MAX_NODES];     /* --dht-node HOST:PORT */
    int         node_count;
    char        state_dir_buffer[4096];
} tswarm_dht_options;

void tswarm_dht_options_init(tswarm_dht_options *options);

/** Consumes a DHT option at argv[*index]. @return 1 consumed, 0 not a DHT option, -1 bad value. */
int tswarm_dht_parse_option(int argc, char **argv, int *index, tswarm_dht_options *options);

/** Path of a file in the state directory (created 0700 when missing). @return 0, or -1. */
int tswarm_dht_state_file(tswarm_dht_options *options, const char *name, char *path, size_t capacity);

/**
 * Finds holders of the file through the DHT (K_file, and K_v2 when the root is known); appends "host:port"
 * strings to endpoints (skipping ones already there) up to max. @return endpoints now held.
 */
int tswarm_dht_find_peers(tswarm_dht_options *options, const tsw_file_record *record, int have_root,
                          char (*endpoints)[128], int count, int max);

/** Starts a full DHT node on `port` that announces the file under K_file and K_v2 every 30 minutes. @return 0, or -1. */
int tswarm_dht_start_announcer(tswarm_dht_options *options, const tsw_file_record *record, uint16_t port);

/** `tswarm dht lookup <sha256> [--size N --root HEX]` and `tswarm dht node --listen PORT`. */
int tswarm_dht_command(int argc, char **argv);

#endif
