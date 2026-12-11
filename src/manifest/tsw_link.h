/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_link.h
 * @brief Links (spec §4.4): `tswarm:f/<sha256>?s=&r=&w=&p=`, `tswarm:m/<manifest id>?s=&p=`,
 *        `tswarm:k/<key set id>/<name>`, and magnet links for the canonical torrent (`xt=urn:btmh:1220<hex>`,
 *        `xl`, `ws`, `x.pe`). Parsing is strict: bounded length, percent-decoding to printable bytes only, web seeds
 *        must be https.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_LINK_H
#define TSW_LINK_H

#include <stddef.h>
#include <stdint.h>

#define TSW_LINK_MAX_LENGTH   16384
#define TSW_LINK_MAX_SOURCES  16
#define TSW_LINK_MAX_URL      2048
#define TSW_LINK_MAX_ENDPOINT 128
#define TSW_LINK_MAX_NAME     128

typedef enum {
    TSW_LINK_FILE,        /* hash = the file's sha256 */
    TSW_LINK_MANIFEST,    /* hash = manifest id */
    TSW_LINK_PUBLISHER,   /* hash = publisher key set id, name set (resolved in Phase 5) */
    TSW_LINK_MAGNET,      /* hash = infohash_v2 of the canonical torrent */
} tsw_link_kind;

typedef struct {
    tsw_link_kind kind;
    int           has_hash;
    uint8_t       hash[32];
    int           has_size;
    uint64_t      size;
    int           has_root;
    uint8_t       root[32];
    char          name[TSW_LINK_MAX_NAME + 1];
    char          web[TSW_LINK_MAX_SOURCES][TSW_LINK_MAX_URL + 1];
    int           web_count;
    char          peers[TSW_LINK_MAX_SOURCES][TSW_LINK_MAX_ENDPOINT];
    int           peer_count;
} tsw_link;

/** Parses a link. @return 0, or -1 (malformed, unknown kind, bad value, repeated s/r, too many sources). */
int tsw_link_parse(const char *text, tsw_link *link);

/** Writes `tswarm:m/<id hex>?s=<size>` into out. @return 0, or -1 when it does not fit. */
int tsw_link_format_manifest(const uint8_t id[32], uint64_t size, char *out, size_t capacity);

/** Writes `tswarm:f/<sha256 hex>?s=<size>[&r=<root hex>]` into out. @return 0, or -1 when it does not fit. */
int tsw_link_format_file(const uint8_t sha256[32], uint64_t size, const uint8_t *root, char *out, size_t capacity);

/**
 * Writes a BitTorrent v2 magnet for a canonical torrent (spec §20.1): `magnet:?xt=urn:btmh:1220<infohash>&dn=<name>
 * &xl=<size>`, then `&ws=` per web seed and `&x.pe=` per peer (host:port). dn and ws are percent-encoded; name may
 * be NULL. @return 0, or -1 when it does not fit.
 */
int tsw_link_format_magnet(const uint8_t infohash[32], uint64_t size, const char *name, const char *const *webs,
                           int web_count, const char *const *peers, int peer_count, char *out, size_t capacity);

#endif
