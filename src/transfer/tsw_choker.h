/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_choker.h
 * @brief Who a seeder uploads to (BEP 3 choking, spec §9): a few regular upload slots go to the interested peers we
 *        upload to fastest, re-ranked every 10 s, plus one optimistic slot that rotates every 30 s among the choked
 *        interested peers, so a new peer with nothing to give is still served. I/O-free: time comes in, the caller
 *        sends choke / unchoke when a peer's state changes; the caller holds its own lock.
 *
 * @status None
 * @issues Ranks by our upload rate (the seeding rule); download-side tit-for-tat waits for serving partial files.
 * @todo None
 */

#ifndef TSW_CHOKER_H
#define TSW_CHOKER_H

#include <stdint.h>

#define TSW_CHOKER_MAX_PEERS          256
#define TSW_CHOKER_RECHOKE_MS         10000
#define TSW_CHOKER_OPTIMISTIC_MS      30000
#define TSW_CHOKER_DEFAULT_SLOTS      4

typedef struct {
    int      in_use;
    int      interested;
    int      unchoked;
    int      optimistic;
    uint64_t uploaded_this_period;   /* bytes since the last rechoke */
    uint64_t rate_last_period;       /* bytes in the previous period: the ranking key */
    int64_t  waiting_since_ms;       /* choked and interested since (longest wait wins the optimistic slot) */
} tsw_choker_peer;

typedef struct {
    tsw_choker_peer peers[TSW_CHOKER_MAX_PEERS];
    int             slots;           /* regular upload slots */
    int             paused;          /* schedule / monthly cap: everyone choked */
    int             rechoke_requested;
    int64_t         next_rechoke_ms;
    int64_t         next_optimistic_ms;
} tsw_choker;

void tsw_choker_init(tsw_choker *choker, int slots, int64_t now_ms);

/** @return the peer's slot, or -1 when the table is full. */
int  tsw_choker_add(tsw_choker *choker, int64_t now_ms);
void tsw_choker_remove(tsw_choker *choker, int peer);

/** Interest changes rechoke at the next tick (a free slot is filled at once). */
void tsw_choker_set_interested(tsw_choker *choker, int peer, int interested, int64_t now_ms);
void tsw_choker_uploaded(tsw_choker *choker, int peer, uint64_t bytes);

/** Pauses (1) or resumes (0) all uploads; a change rechokes at the next tick. */
void tsw_choker_set_paused(tsw_choker *choker, int paused);

/** Rechokes when due. Call often; cheap when nothing is due. */
void tsw_choker_tick(tsw_choker *choker, int64_t now_ms);

int  tsw_choker_is_unchoked(const tsw_choker *choker, int peer);

#endif
