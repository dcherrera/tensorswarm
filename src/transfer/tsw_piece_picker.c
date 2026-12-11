/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_piece_picker.c
 * @brief Implementation of the piece picker: in-order window, peers first, endgame duplicates, peer rate floor.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_piece_picker.h"

#include <stdlib.h>
#include <string.h>

int tsw_piece_picker_init(tsw_piece_picker *picker, uint64_t piece_count, uint64_t window_pieces) {
    memset(picker, 0, sizeof *picker);
    size_t count = (size_t)(piece_count ? piece_count : 1);
    picker->state = calloc(count, 1);
    picker->peer_holders = calloc(count, 1);
    picker->web_holders = calloc(count, 1);
    if (!picker->state || !picker->peer_holders || !picker->web_holders) {
        tsw_piece_picker_destroy(picker);
        return -1;
    }
    picker->piece_count = piece_count;
    picker->window_pieces = window_pieces;
    picker->todo_count = piece_count;
    return 0;
}

void tsw_piece_picker_destroy(tsw_piece_picker *picker) {
    free(picker->state);
    free(picker->peer_holders);
    free(picker->web_holders);
    memset(picker, 0, sizeof *picker);
}

void tsw_piece_picker_mark_done(tsw_piece_picker *picker, uint64_t piece) {
    if (picker->state[piece] == TSW_PIECE_TODO) picker->todo_count--;
    picker->state[piece] = TSW_PIECE_DONE;
}

static int source_has(const tsw_picker_source *source, uint64_t piece) {
    return !source->bitfield || (source->bitfield[piece / 8] & (0x80 >> (piece % 8))) != 0;
}

static int serving_peer_has(const tsw_picker_source *sources, int source_count, uint64_t piece) {
    for (int i = 0; i < source_count; i++)
        if (sources[i].is_peer && sources[i].serving && source_has(&sources[i], piece)) return 1;
    return 0;
}

static void hold(tsw_piece_picker *picker, uint64_t piece, int is_peer) {
    if (picker->state[piece] == TSW_PIECE_TODO) picker->todo_count--;
    picker->state[piece] = TSW_PIECE_IN_FLIGHT;
    if (is_peer) picker->peer_holders[piece]++;
    else picker->web_holders[piece]++;
}

/* Endgame (every remaining piece in flight): a piece held by exactly one source, which a second source may fetch too.
 * A web stream never doubles another web stream (same server, no gain). */
static int endgame_candidate(const tsw_piece_picker *picker, uint64_t piece, int is_peer) {
    int holders = picker->peer_holders[piece] + picker->web_holders[piece];
    return picker->todo_count == 0 && holders == 1 && (is_peer || picker->peer_holders[piece] == 1);
}

long tsw_piece_picker_claim(tsw_piece_picker *picker, uint64_t cursor, const tsw_picker_source *sources, int source_count,
                            int self, int web_assist) {
    const tsw_picker_source *me = &sources[self];
    uint64_t window_end = cursor + picker->window_pieces;
    int may_wait = 0;
    long endgame_piece = -1;
    for (uint64_t piece = cursor; piece < picker->piece_count; piece++) {
        uint8_t state = picker->state[piece];
        if (state == TSW_PIECE_DONE) continue;
        if (state == TSW_PIECE_IN_FLIGHT) may_wait = 1;   /* may come back if its source fails */
        if (!source_has(me, piece)) continue;
        if (state == TSW_PIECE_TODO) may_wait = 1;
        if (piece >= window_end) break;
        if (state == TSW_PIECE_IN_FLIGHT) {
            if (endgame_piece < 0 && endgame_candidate(picker, piece, me->is_peer)) endgame_piece = (long)piece;
            continue;
        }
        if (!me->is_peer && !web_assist && serving_peer_has(sources, source_count, piece)) continue;   /* peers first */
        hold(picker, piece, me->is_peer);
        return (long)piece;
    }
    if (endgame_piece >= 0) {
        hold(picker, (uint64_t)endgame_piece, me->is_peer);
        return endgame_piece;
    }
    return may_wait ? TSW_PICK_WAIT : TSW_PICK_NONE;
}

void tsw_piece_picker_release(tsw_piece_picker *picker, uint64_t piece, int is_peer) {
    uint8_t *holders = is_peer ? picker->peer_holders : picker->web_holders;
    if (holders[piece] > 0) holders[piece]--;
    if (picker->state[piece] != TSW_PIECE_IN_FLIGHT || picker->peer_holders[piece] + picker->web_holders[piece] > 0) return;
    picker->state[piece] = TSW_PIECE_TODO;
    picker->todo_count++;
}

int tsw_piece_picker_complete(tsw_piece_picker *picker, uint64_t piece, int is_peer) {
    uint8_t *holders = is_peer ? picker->peer_holders : picker->web_holders;
    if (holders[piece] > 0) holders[piece]--;
    if (picker->state[piece] == TSW_PIECE_DONE) return 0;
    picker->state[piece] = TSW_PIECE_DONE;
    return 1;
}

int tsw_piece_picker_is_done(const tsw_piece_picker *picker, uint64_t piece) {
    return picker->state[piece] == TSW_PIECE_DONE;
}

void tsw_peer_floor_init(tsw_peer_floor *peer_floor, uint64_t floor_rate, int64_t window_ms, int64_t now_ms) {
    memset(peer_floor, 0, sizeof *peer_floor);
    peer_floor->floor_rate = floor_rate;
    peer_floor->window_ms = window_ms > 0 ? window_ms : 1;
    peer_floor->window_start_ms = now_ms;
}

/* Closes the windows that ended by now; a whole window with no report counts as under the floor; floor 0: never. */
static void roll_windows(tsw_peer_floor *peer_floor, int64_t now_ms) {
    if (now_ms - peer_floor->window_start_ms < peer_floor->window_ms) return;
    int64_t windows = (now_ms - peer_floor->window_start_ms) / peer_floor->window_ms;
    uint64_t needed = peer_floor->floor_rate * (uint64_t)peer_floor->window_ms / 1000u;
    peer_floor->web_assist = peer_floor->floor_rate > 0 && (windows > 1 || peer_floor->window_bytes < needed);
    peer_floor->window_start_ms += windows * peer_floor->window_ms;
    peer_floor->window_bytes = 0;
}

void tsw_peer_floor_add(tsw_peer_floor *peer_floor, uint64_t bytes, int64_t now_ms) {
    roll_windows(peer_floor, now_ms);
    peer_floor->window_bytes += bytes;
}

int tsw_peer_floor_web_assist(tsw_peer_floor *peer_floor, int64_t now_ms) {
    roll_windows(peer_floor, now_ms);
    return peer_floor->web_assist;
}
