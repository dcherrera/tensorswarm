/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_choker.c
 * @brief Implementation of the seeding choker: regular slots by upload rate, one rotating optimistic slot.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_choker.h"

#include <string.h>

void tsw_choker_init(tsw_choker *choker, int slots, int64_t now_ms) {
    memset(choker, 0, sizeof *choker);
    choker->slots = slots > 0 ? slots : TSW_CHOKER_DEFAULT_SLOTS;
    choker->next_rechoke_ms = now_ms;
    choker->next_optimistic_ms = now_ms;
}

int tsw_choker_add(tsw_choker *choker, int64_t now_ms) {
    for (int i = 0; i < TSW_CHOKER_MAX_PEERS; i++)
        if (!choker->peers[i].in_use) {
            memset(&choker->peers[i], 0, sizeof choker->peers[i]);
            choker->peers[i].in_use = 1;
            choker->peers[i].waiting_since_ms = now_ms;
            return i;
        }
    return -1;
}

void tsw_choker_remove(tsw_choker *choker, int peer) {
    if (peer < 0 || peer >= TSW_CHOKER_MAX_PEERS) return;
    int was_unchoked = choker->peers[peer].unchoked;
    memset(&choker->peers[peer], 0, sizeof choker->peers[peer]);
    if (was_unchoked) choker->rechoke_requested = 1;   /* hand its slot on */
}

void tsw_choker_set_interested(tsw_choker *choker, int peer, int interested, int64_t now_ms) {
    if (peer < 0 || peer >= TSW_CHOKER_MAX_PEERS || choker->peers[peer].interested == interested) return;
    choker->peers[peer].interested = interested;
    if (interested) choker->peers[peer].waiting_since_ms = now_ms;
    choker->rechoke_requested = 1;
}

void tsw_choker_uploaded(tsw_choker *choker, int peer, uint64_t bytes) {
    if (peer >= 0 && peer < TSW_CHOKER_MAX_PEERS) choker->peers[peer].uploaded_this_period += bytes;
}

void tsw_choker_set_paused(tsw_choker *choker, int paused) {
    if (choker->paused == paused) return;
    choker->paused = paused;
    choker->rechoke_requested = 1;
}

/* Best choked interested peer that is not yet picked: fastest last period, then longest waiting. */
static int best_candidate(const tsw_choker *choker, const int *picked, int by_wait) {
    int best = -1;
    for (int i = 0; i < TSW_CHOKER_MAX_PEERS; i++) {
        const tsw_choker_peer *peer = &choker->peers[i];
        if (!peer->in_use || !peer->interested || picked[i]) continue;
        if (best < 0) { best = i; continue; }
        const tsw_choker_peer *held = &choker->peers[best];
        int better = by_wait ? peer->waiting_since_ms < held->waiting_since_ms
                             : peer->rate_last_period > held->rate_last_period ||
                               (peer->rate_last_period == held->rate_last_period && peer->waiting_since_ms < held->waiting_since_ms);
        if (better) best = i;
    }
    return best;
}

static void apply_picks(tsw_choker *choker, const int *picked, int optimistic, int64_t now_ms) {
    for (int i = 0; i < TSW_CHOKER_MAX_PEERS; i++) {
        tsw_choker_peer *peer = &choker->peers[i];
        if (!peer->in_use) continue;
        int unchoke = picked[i] != 0;
        if (peer->unchoked != unchoke) peer->waiting_since_ms = now_ms;   /* an idle slot holder loses ties to waiters */
        peer->unchoked = unchoke;
        peer->optimistic = i == optimistic;
    }
}

void tsw_choker_tick(tsw_choker *choker, int64_t now_ms) {
    int period_over = now_ms >= choker->next_rechoke_ms;
    if (!period_over && !choker->rechoke_requested) return;
    choker->rechoke_requested = 0;
    int picked[TSW_CHOKER_MAX_PEERS] = { 0 };
    int optimistic = -1;
    for (int i = 0; period_over && i < TSW_CHOKER_MAX_PEERS; i++) {
        choker->peers[i].rate_last_period = choker->peers[i].uploaded_this_period;
        choker->peers[i].uploaded_this_period = 0;
    }
    if (!choker->paused) {
        for (int slot = 0; slot < choker->slots; slot++) {
            int best = best_candidate(choker, picked, 0);
            if (best < 0) break;
            picked[best] = 1;
        }
        int rotate = now_ms >= choker->next_optimistic_ms;
        for (int i = 0; !rotate && i < TSW_CHOKER_MAX_PEERS; i++)   /* keep the current one until its turn ends */
            if (choker->peers[i].optimistic && choker->peers[i].interested && !picked[i]) optimistic = i;
        if (optimistic < 0) {
            optimistic = best_candidate(choker, picked, 1);
            choker->next_optimistic_ms = now_ms + TSW_CHOKER_OPTIMISTIC_MS;
        }
        if (optimistic >= 0) picked[optimistic] = 1;
    }
    apply_picks(choker, picked, optimistic, now_ms);
    if (period_over) choker->next_rechoke_ms = now_ms + TSW_CHOKER_RECHOKE_MS;
}

int tsw_choker_is_unchoked(const tsw_choker *choker, int peer) {
    return peer >= 0 && peer < TSW_CHOKER_MAX_PEERS && choker->peers[peer].unchoked;
}
