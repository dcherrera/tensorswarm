/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_pex_message.h
 * @brief Peer exchange (BEP 11, `ut_pex`): a bencoded dict of compact peers added and dropped since the last message,
 *        IPv4 (`added`, `added.f`, `dropped`) and IPv6 (`added6`, `added6.f`, `dropped6`). At most 50 peers per list
 *        are read (extra ones are ignored); a list whose length is not a multiple of its entry size is refused.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_PEX_MESSAGE_H
#define TSW_PEX_MESSAGE_H

#include <stddef.h>
#include <stdint.h>

#include "../buffer/tsw_byte_buffer.h"

#define TSW_PEX_MAX_PER_LIST   50
#define TSW_PEX_MAX_PEERS      (2 * TSW_PEX_MAX_PER_LIST)   /* per direction: IPv4 + IPv6 */
#define TSW_PEX_MAX_BODY       8192
#define TSW_PEX_FLAG_SEED      0x02
#define TSW_PEX_FLAG_UTP       0x04
#define TSW_PEX_FLAG_HOLEPUNCH 0x08
#define TSW_PEX_FLAG_REACHABLE 0x10

typedef struct {
    uint8_t  ip[16];       /* IPv4 in the last 4 bytes when !is_v6 */
    int      is_v6;
    uint16_t port;
    uint8_t  flags;
} tsw_pex_peer;

typedef struct {
    tsw_pex_peer added[TSW_PEX_MAX_PEERS];
    int          added_count;
    tsw_pex_peer dropped[TSW_PEX_MAX_PEERS];
    int          dropped_count;
} tsw_pex_message;

/** Encodes (at most 50 peers per list and family; the rest are left out). @return 0, or -1. */
int tsw_pex_encode(const tsw_pex_message *message, tsw_byte_buffer *out);

/** Decodes a peer's `ut_pex` body (≤ TSW_PEX_MAX_BODY bytes); port-0 entries are skipped. @return 0, or -1. */
int tsw_pex_decode(const uint8_t *body, size_t length, tsw_pex_message *message);

#endif
