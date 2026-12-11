/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_piece_picker.h
 * @brief Which piece a source fetches next (spec §6.3, §7): lowest wanted piece in the in-order window, peers first
 *        (a web seed takes a piece only when no serving peer has it, or while peers deliver under a rate floor),
 *        and an endgame where, once every remaining piece is in flight, a second source may fetch one of them.
 *        No locking: the caller holds its own lock around every call.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_PIECE_PICKER_H
#define TSW_PIECE_PICKER_H

#include <stdint.h>

#define TSW_PICK_WAIT -1   /* nothing to take now; something may come back or become allowed */
#define TSW_PICK_NONE -2   /* nothing left this source can fetch */

#define TSW_PIECE_TODO      0
#define TSW_PIECE_IN_FLIGHT 1
#define TSW_PIECE_DONE      2

typedef struct {
    uint64_t piece_count;
    uint64_t window_pieces;
    uint64_t todo_count;       /* pieces in TSW_PIECE_TODO */
    uint8_t *state;            /* TSW_PIECE_* per piece */
    uint8_t *peer_holders;     /* peer sources fetching the piece now (0..2) */
    uint8_t *web_holders;      /* web seed streams fetching the piece now (0..2) */
} tsw_piece_picker;

/** One source as the picker sees it. */
typedef struct {
    const uint8_t *bitfield;   /* BEP 3 bitfield (high bit = piece 0); NULL: has every piece (a web seed) */
    int            is_peer;
    int            serving;    /* a peer that is connected and unchoked (it can deliver now) */
} tsw_picker_source;

/** @return 0, or -1 (no memory). */
int tsw_piece_picker_init(tsw_piece_picker *picker, uint64_t piece_count, uint64_t window_pieces);
void tsw_piece_picker_destroy(tsw_piece_picker *picker);

/** A piece verified earlier (resume); counts as done. */
void tsw_piece_picker_mark_done(tsw_piece_picker *picker, uint64_t piece);

/** Claims the next piece for sources[self], which holds no piece now. Pieces before `cursor` are done.
 * `web_assist`: web seeds may take pieces a serving peer has (peers are under the floor, or web and peers race).
 * @return the piece, TSW_PICK_WAIT or TSW_PICK_NONE. */
long tsw_piece_picker_claim(tsw_piece_picker *picker, uint64_t cursor, const tsw_picker_source *sources, int source_count,
                            int self, int web_assist);

/** The source gives the piece up (it failed, choked us, or the job ends); back to TODO when no one else holds it. */
void tsw_piece_picker_release(tsw_piece_picker *picker, uint64_t piece, int is_peer);

/** The source verified the piece. @return 1 if it is newly done (write it), 0 if another source finished it first. */
int tsw_piece_picker_complete(tsw_piece_picker *picker, uint64_t piece, int is_peer);

/** @return 1 when the piece is done. */
int tsw_piece_picker_is_done(const tsw_piece_picker *picker, uint64_t piece);

/** Peer delivery over fixed windows: web seeds help when peers delivered under `floor_rate` in the last full window
 * (floor 0: never; web seeds then take only pieces no serving peer has, and the endgame). */
typedef struct {
    uint64_t floor_rate;        /* bytes/s */
    int64_t  window_ms;
    int64_t  window_start_ms;
    uint64_t window_bytes;      /* peer bytes in the current window */
    int      web_assist;        /* the last full window was under the floor */
} tsw_peer_floor;

void tsw_peer_floor_init(tsw_peer_floor *peer_floor, uint64_t floor_rate, int64_t window_ms, int64_t now_ms);
void tsw_peer_floor_add(tsw_peer_floor *peer_floor, uint64_t bytes, int64_t now_ms);
/** Closes finished windows. @return 1 when web seeds may take pieces peers have. */
int tsw_peer_floor_web_assist(tsw_peer_floor *peer_floor, int64_t now_ms);

#endif
