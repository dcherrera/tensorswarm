/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_dht_state_file.h
 * @brief `dht.dat` (spec §5, bootstrap step 1): our node id and good nodes from the last run, canonical bencode
 *        `{"id": 20 bytes, "nodes": compact v4 nodes, "nodes6": compact v6 nodes, "v": 1}`, at most 200 per family.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_DHT_STATE_FILE_H
#define TSW_DHT_STATE_FILE_H

#include <stddef.h>
#include <stdint.h>

#include "tsw_dht_routing_table.h"

#define TSW_DHT_STATE_MAX_NODES 200
#define TSW_DHT_STATE_MAX_BYTES 16384

typedef struct {
    uint8_t      id[TSW_DHT_ID_SIZE];
    tsw_dht_node nodes[2 * TSW_DHT_STATE_MAX_NODES];   /* id and address set */
    int          node_count;
} tsw_dht_state;

/** Parses state bytes (untrusted: the file may be damaged). @return 0, or -1. */
int tsw_dht_state_parse(const uint8_t *bytes, size_t length, tsw_dht_state *state);

/** @return 0, or -1 when the file is missing or invalid. */
int tsw_dht_state_load(const char *path, tsw_dht_state *state);

/** Writes atomically (temporary file + rename), mode 0600. @return 0, or -1. */
int tsw_dht_state_save(const char *path, const tsw_dht_state *state);

#endif
