/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_fetch.h
 * @brief Fetches one file by its original sha256 (spec §6): peers and web seeds as parallel sources, every piece
 *        verified against the root-checked piece layer before it is written, an in-order window so the final sha256
 *        runs during the download, a bad source dropped at its first bad piece, resume from `<out>.part`, and the
 *        publisher's sha256 checked before the file is renamed into place. Peers first: web seeds take pieces no
 *        serving peer has, fill in while peers deliver under a rate floor, and join the endgame.
 *
 * @status Phase 2: peers by address or found through the DHT (the caller passes them as endpoints).
 * @issues With no root and no peer (web seeds only) pieces are not checked one by one; only the final sha256.
 * @todo None
 */

#ifndef TSW_FETCH_H
#define TSW_FETCH_H

#include <stddef.h>
#include <stdint.h>

#include "../utp/tsw_utp.h"

#define TSW_FETCH_DEFAULT_WEB_STREAMS 4
#define TSW_FETCH_MAX_WEB_STREAMS     16
#define TSW_FETCH_DEFAULT_PEER_FLOOR  (1024u * 1024u)   /* bytes/s: under this, web seeds help peers (spec §7) */
#define TSW_FETCH_PEER_FLOOR_WINDOW_MS 10000

typedef struct {
    const char  *output_path;
    uint8_t      sha256[32];
    uint64_t     size;
    int          have_root;           /* root given by the caller (anchored, spec §6.2) */
    uint8_t      root[32];
    const char **peer_endpoints;      /* "host:port" */
    int          peer_count;
    const char **web_urls;
    int          web_count;
    const char  *web_protocols;       /* curl --proto, default "=https" */
    int          web_streams;         /* parallel ranges per web seed (0: TSW_FETCH_DEFAULT_WEB_STREAMS) */
    int          web_race;            /* web seeds and peers race for every piece; default peers first (spec §7) */
    uint64_t     peer_floor_rate;     /* peers first: web seeds take pieces a serving peer has only while peers deliver
                                         under this (bytes/s over 10 s windows); 0: TSW_FETCH_DEFAULT_PEER_FLOOR */
    const char  *bad_roots_path;      /* claimed roots that failed a check (spec §6.2); NULL: not kept */
    uint64_t     download_rate;       /* bytes/s over all sources, 0: unlimited (spec §9) */
    uint16_t     listen_port;         /* told to peers (BEP 10 `p`) so they can pass us on by PEX; 0: none */
    int          no_pex;              /* ignore peers' PEX messages (BEP 11); default: open them as more sources */
    tsw_utp     *utp;                 /* uTP engine for peers TCP cannot reach (NULL: TCP only) */
    int          utp_only;            /* connect to peers over uTP only */
    /* optional: every verified piece, in file order, as the final hash reads it (the Ingot decoder); non-zero stops */
    int        (*verified_prefix)(void *context, const uint8_t *bytes, size_t length);
    void        *verified_prefix_context;
    /* optional: after each piece joins the verified prefix, the bytes verified so far (of size), from the hashing thread */
    void       (*progress)(void *context, uint64_t verified_bytes, uint64_t size);
    void        *progress_context;
    /* optional: once the file is in place and its pieces were checked against a trusted layer, its record and layer
       go into this record cache (tsw_record_cache.h), so a seeder started next does not read the file again */
    const char  *record_cache_dir;
} tsw_fetch_request;

typedef struct {
    uint64_t bytes_from_peers;
    uint64_t bytes_from_web;
    uint64_t pieces_reused;           /* verified pieces kept from an earlier `.part` */
    int      sources_dropped;         /* sources that sent a bad piece */
    int      root_was_claimed;        /* root came from a peer, not the caller */
    int      peers_from_pex;          /* sources added during the download from peers' PEX messages */
    int      endgame_pieces_lost;     /* endgame: pieces fetched twice whose second copy was not needed */
} tsw_fetch_report;

/** @return 0 when the file is in place with the publisher's sha256, -1 otherwise (reason on stderr). */
int tsw_fetch_run(const tsw_fetch_request *request, tsw_fetch_report *report);

#endif
