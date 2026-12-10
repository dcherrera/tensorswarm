/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_lsd_message.h
 * @brief Local Service Discovery announces (BEP 14): an HTTP-like `BT-SEARCH * HTTP/1.1` datagram with `Host`,
 *        `Port`, one or more `Infohash` (40 hex) and an optional `cookie` (to skip our own announces). Strict parse of
 *        untrusted datagrams: size, header form, port range and hash format are checked.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_LSD_MESSAGE_H
#define TSW_LSD_MESSAGE_H

#include <stddef.h>
#include <stdint.h>

#define TSW_LSD_MAX_PACKET     1400
#define TSW_LSD_MAX_KEYS       16      /* infohashes per announce (encode and decode) */
#define TSW_LSD_COOKIE_LENGTH  16

typedef struct {
    uint16_t port;
    uint8_t  keys[TSW_LSD_MAX_KEYS][20];
    int      key_count;
    char     cookie[TSW_LSD_COOKIE_LENGTH + 1];   /* "" when absent */
} tsw_lsd_announce;

/**
 * Encodes an announce of up to TSW_LSD_MAX_KEYS keys. host is the group as "addr:port" ("[addr]:port" for IPv6).
 * @return bytes written (≤ TSW_LSD_MAX_PACKET), or -1.
 */
int tsw_lsd_encode(const char *host, const tsw_lsd_announce *announce, char *out, size_t capacity);

/** Parses a datagram. Unknown headers are ignored; infohashes past TSW_LSD_MAX_KEYS too. @return 0, or -1. */
int tsw_lsd_parse(const uint8_t *packet, size_t length, tsw_lsd_announce *announce);

#endif
