/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_seeder.h
 * @brief Serves verified files, manifests and publisher records to peers over TCP and uTP (BEP 3 + 10 + 52; 29), from any listener
 *        that yields stream fds. A connection's BEP 3 handshake names what it wants: a file (its sha256 lookup key or truncated v2 infohash) or a manifest (K_man). File
 *        connections get the `tsw` record, a full bitfield, blocks, piece-layer hashes with proofs (BEP 52) and the canonical
 *        info dict (BEP 9 `ut_metadata`, for magnet-only clients); every connection can fetch
 *        held manifests with `tsw_get`. One thread per connection. Caps (spec §9, tsw_seed_caps): connections in
 *        total, per IP and still handshaking; a choker picks who is served; upload rate, monthly volume, ratio per
 *        file and active hours are enforced; whole-handshake and whole-message deadlines stop slow senders.
 *        Relays BEP 55 rendezvous between its peers (tsw_relay).
 *
 * @status None
 * @issues None
 * @todo Base layer 0 (block proofs).
 */

#ifndef TSW_SEEDER_H
#define TSW_SEEDER_H

#include <stddef.h>
#include <stdint.h>
#include <signal.h>
#include <sys/socket.h>

#include "../record/tsw_file_record.h"
#include "tsw_seed_caps.h"

#define TSW_SEEDER_MAX_MANIFESTS 64

typedef struct {
    int             file_descriptor;
    tsw_file_record record;
    uint8_t        *piece_layer;          /* 32 bytes per 4 MiB piece; NULL for a file of one piece or less */
    uint64_t        piece_layer_count;
    uint8_t         lookup_key[20];
    uint8_t         truncated_infohash[20];
} tsw_served_file;

/** An object served by `tsw_get`: a manifest (listed in extended handshakes), or a publisher key set or release
 *  record (spec §4.5; found under K_pub, not listed). */
typedef struct {
    uint8_t  id[32];                      /* manifest or key set id (sha256 of bytes), or release slot */
    uint8_t  lookup_key[20];              /* K_man(id), or K_pub */
    uint8_t *bytes;                       /* canonical bytes (owned) */
    size_t   length;
    int      listed;                      /* 1: a manifest, named in extended handshakes */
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
/** As tsw_served_file_open, with the record cache in cache_dir (NULL: none), so a restart
 *  does not re-read files that did not change.. */
int  tsw_served_file_open_cached(const char *path, const char *cache_dir, tsw_served_file *served);
void tsw_served_file_close(tsw_served_file *served);

/** Takes ownership of bytes (already parsed and validated by the caller) and fills id and key. */
void tsw_served_manifest_set(tsw_served_manifest *served, uint8_t *bytes, size_t length);

/** Takes ownership of bytes of an unlisted object (key set, release record) served as id under lookup_key. */
void tsw_served_object_set(tsw_served_manifest *served, uint8_t *bytes, size_t length, const uint8_t id[32],
                           const uint8_t lookup_key[20]);

typedef struct tsw_seeder tsw_seeder;

typedef struct {
    uint64_t uploaded;               /* block and manifest bytes sent this session */
    uint64_t monthly_uploaded;       /* this calendar month, across runs */
    int      connections;            /* open now */
    int      refused;                /* connections refused by a cap */
    int      files_done;             /* files whose ratio target is met */
} tsw_seeder_stats;

/** @param monthly_path upload counter file (NULL: not kept). Serves at most caps->max_files files. @return NULL on OOM. */
tsw_seeder *tsw_seeder_new(const tsw_seed_set *set, const tsw_seed_caps *caps, const char *monthly_path);

/** A source of incoming connections: when poll_fd is readable, accept gives a stream fd and the peer address.
 *  accept returns the fd, -1 when there is nothing to take now, -2 on a fatal error. */
typedef struct {
    int   poll_fd;
    int (*accept)(void *context, struct sockaddr_storage *from);
    void *context;
    int   datagram;   /* uTP: the peer's source port is the UDP endpoint others can punch to (BEP 55) */
} tsw_seed_listener;

/** A TCP listener for tsw_seeder_run; listen_fd must outlive the run. */
tsw_seed_listener tsw_seed_tcp_listener(int *listen_fd);

/**
 * Accept loop over the listeners (TCP, uTP). @param stop_when_ratio_met return once every file met its ratio target
 * (needs caps->ratio > 0). @return 0 when stopped that way, 1 when the stop flag was set, -1 on a fatal accept error.
 */
int tsw_seeder_run(tsw_seeder *seeder, const tsw_seed_listener *listeners, int listener_count, int stop_when_ratio_met);

void tsw_seeder_get_stats(tsw_seeder *seeder, tsw_seeder_stats *stats);

/** tsw_seeder_run returns 1 soon after *flag becomes non-zero (set from a signal handler). */
void tsw_seeder_set_stop_flag(tsw_seeder *seeder, const volatile sig_atomic_t *flag);

/** Stops the connections (waits for them), saves the monthly counter, frees. NULL is a no-op. */
void tsw_seeder_free(tsw_seeder *seeder);

#endif
