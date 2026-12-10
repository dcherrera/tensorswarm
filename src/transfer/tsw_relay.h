/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_relay.h
 * @brief The relay side of BEP 55 for a seeder: a registry of its connected peers (address, the endpoint others can
 *        punch to, `ut_holepunch` support) with a small outbox each. A rendezvous from one peer queues a connect
 *        (with the requester's endpoint) for the target and returns a connect (with the target's endpoint) or an
 *        error for the requester. Rendezvous are rate-limited per peer. Thread-safe.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_RELAY_H
#define TSW_RELAY_H

#include <stdint.h>

#include "../wire/tsw_holepunch_message.h"

#define TSW_RELAY_OUTBOX            4
#define TSW_RELAY_RENDEZVOUS_GAP_MS 2000   /* at most one rendezvous per peer per 2 s */

typedef struct tsw_relay tsw_relay;

tsw_relay *tsw_relay_new(int capacity);
void       tsw_relay_free(tsw_relay *relay);

/**
 * Registers or updates a peer. ip is 16 bytes (IPv4 mapped); endpoint_port is where others can reach it with uTP
 * (its UDP source port on a uTP connection, else its `p`; 0: unknown); listen_port is its `p` (how others name it,
 * from PEX; 0: not told). @return its slot, or -1 when full.
 */
int  tsw_relay_join(tsw_relay *relay, int slot, const uint8_t ip[16], uint16_t endpoint_port, uint16_t listen_port,
                    int supports_holepunch);
void tsw_relay_leave(tsw_relay *relay, int slot);

/**
 * Handles a rendezvous from slot. @return 1 with *reply to send back (connect or error), 0 when it is dropped
 * (rate limit, not a rendezvous).
 */
int tsw_relay_rendezvous(tsw_relay *relay, int slot, const tsw_holepunch_message *rendezvous, tsw_holepunch_message *reply,
                         int64_t now_ms);

/** Takes the next message queued for slot by another peer's rendezvous. @return 1 when one was taken. */
int tsw_relay_take(tsw_relay *relay, int slot, tsw_holepunch_message *message);

#endif
