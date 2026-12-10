/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_seeder.h
 * @brief Serves verified files and manifests to peers over TCP (BEP 3 + 10 + 52). A connection's BEP 3 handshake
 *        names what it wants: a file (its sha256 lookup key or truncated v2 infohash) or a manifest (K_man). File
 *        connections get the `tsw` record, a full bitfield, blocks and piece-layer hashes; every connection can fetch
 *        held manifests with `tsw_get`. One thread per connection, capped.
 *
 * @status Phase 3: no choking algorithm or rate caps yet (Phase 4).
 * @issues None
 * @todo Proof layers > 0 and base layer 0 (block proofs).
 */

#ifndef TSW_SEEDER_H
#define TSW_SEEDER_H

#include <stddef.h>
#include <stdint.h>

#include "../record/tsw_file_record.h"

#define TSW_SEEDER_MAX_MANIFESTS 64

typedef struct {
    int             file_descriptor;
    tsw_file_record record;
    uint8_t        *piece_layer;          /* 32 bytes per 4 MiB piece; NULL for a file of one piece or less */
    uint64_t        piece_layer_count;
    uint8_t         lookup_key[20];
    uint8_t         truncated_infohash[20];
} tsw_served_file;

typedef struct {
    uint8_t  id[32];
    uint8_t  lookup_key[20];              /* K_man(id) */
    uint8_t *bytes;                       /* canonical manifest bytes (owned) */
    size_t   length;
} tsw_served_manifest;

/** What one seeder serves. Arrays are the caller's and must outlive tsw_seeder_run. */
typedef struct {
    const tsw_served_file     *files;
    size_t                     file_count;
    const tsw_served_manifest *manifests;
    size_t                     manifest_count;   /* ≤ TSW_SEEDER_MAX_MANIFESTS */
} tsw_seed_set;

/** Opens the file, computes its record and piece layer (one read pass). @return 0, or -1 with a message on stderr. */
int  tsw_served_file_open(const char *path, tsw_served_file *served);
void tsw_served_file_close(tsw_served_file *served);

/** Takes ownership of bytes (already parsed and validated by the caller) and fills id and key. */
void tsw_served_manifest_set(tsw_served_manifest *served, uint8_t *bytes, size_t length);

/** Accept loop on `listen_fd`; returns only on an accept error. */
int tsw_seeder_run(const tsw_seed_set *set, int listen_fd, int max_connections);

#endif
