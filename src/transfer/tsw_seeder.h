/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_seeder.h
 * @brief Serves one verified file to peers over TCP (BEP 3 + 10 + 52): accepts handshakes under the file's sha256
 *        lookup key or its truncated v2 infohash, sends the `tsw` record and a full bitfield, unchokes interested
 *        peers, answers block requests and piece-layer hash requests. One thread per connection, capped.
 *
 * @status Phase 1: no choking algorithm or rate caps yet (Phase 4).
 * @issues None
 * @todo Proof layers > 0 and base layer 0 (block proofs).
 */

#ifndef TSW_SEEDER_H
#define TSW_SEEDER_H

#include <stdint.h>

#include "../record/tsw_file_record.h"

typedef struct {
    int             file_descriptor;
    tsw_file_record record;
    uint8_t        *piece_layer;          /* 32 bytes per 4 MiB piece; NULL for a file of one piece or less */
    uint64_t        piece_layer_count;
    uint8_t         lookup_key[20];
    uint8_t         truncated_infohash[20];
} tsw_served_file;

/** Opens the file, computes its record and piece layer (one read pass). @return 0, or -1 with a message on stderr. */
int  tsw_served_file_open(const char *path, tsw_served_file *served);
void tsw_served_file_close(tsw_served_file *served);

/** Accept loop on `listen_fd`; returns only on an accept error. */
int tsw_seeder_run(const tsw_served_file *served, int listen_fd, int max_connections);

#endif
