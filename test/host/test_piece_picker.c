/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file test_piece_picker.c
 * @brief Unit tests for the piece picker: in-order window, peers first (web seeds wait for serving peers, take what
 *        no peer has, help under the floor), endgame duplicates, release / complete, and the peer rate floor.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_test_check.h"
#include "../../src/transfer/tsw_piece_picker.h"

#include <string.h>

#define PEER 0
#define WEB  1

/* sources[PEER] has every piece of 16 unless the test changes its bitfield; sources[WEB] is a web seed. */
static uint8_t peer_bits[2];
static tsw_picker_source sources[2];

static void reset_sources(void) {
    memset(peer_bits, 0xff, sizeof peer_bits);
    sources[PEER] = (tsw_picker_source){ peer_bits, 1, 1 };
    sources[WEB] = (tsw_picker_source){ NULL, 0, 0 };
}

static long claim(tsw_piece_picker *picker, int self, int web_assist) {
    return tsw_piece_picker_claim(picker, 0, sources, 2, self, web_assist);
}

static void test_in_order_and_window(void) {
    tsw_piece_picker picker;
    reset_sources();
    TSW_CHECK(tsw_piece_picker_init(&picker, 16, 3) == 0);
    TSW_CHECK(claim(&picker, PEER, 0) == 0);
    TSW_CHECK(claim(&picker, PEER, 0) == 1);
    TSW_CHECK(claim(&picker, PEER, 0) == 2);
    TSW_CHECK(claim(&picker, PEER, 0) == TSW_PICK_WAIT);   /* piece 3 is past the window */
    TSW_CHECK(tsw_piece_picker_claim(&picker, 1, sources, 2, PEER, 0) == 3);
    tsw_piece_picker_destroy(&picker);
}

static void test_peers_first(void) {
    tsw_piece_picker picker;
    reset_sources();
    tsw_piece_picker_init(&picker, 16, 8);
    TSW_CHECK(claim(&picker, WEB, 0) == TSW_PICK_WAIT);    /* a serving peer has every piece */
    TSW_CHECK(claim(&picker, WEB, 1) == 0);                /* under the floor: web seeds help */
    peer_bits[0] = 0xef;                                    /* the peer lacks piece 3 */
    TSW_CHECK(claim(&picker, WEB, 0) == 3);                /* what no peer has goes to the web seed */
    sources[PEER].serving = 0;                              /* the peer choked us */
    TSW_CHECK(claim(&picker, WEB, 0) == 1);
    sources[PEER].serving = 1;
    TSW_CHECK(claim(&picker, PEER, 0) == 2);                /* peers never wait for web seeds */
    tsw_piece_picker_destroy(&picker);
}

static void test_endgame(void) {
    tsw_piece_picker picker;
    reset_sources();
    tsw_piece_picker_init(&picker, 3, 8);
    TSW_CHECK(claim(&picker, PEER, 0) == 0);
    TSW_CHECK(claim(&picker, WEB, 1) == 1);
    TSW_CHECK(claim(&picker, WEB, 0) == TSW_PICK_WAIT);    /* piece 2: a serving peer has it; not endgame yet */
    TSW_CHECK(claim(&picker, PEER, 0) == 2);
    /* every piece in flight: a web seed may double a peer's piece, never another web stream's */
    TSW_CHECK(claim(&picker, WEB, 0) == 0);
    TSW_CHECK(claim(&picker, WEB, 0) == 2);
    TSW_CHECK(claim(&picker, WEB, 0) == TSW_PICK_WAIT);    /* 0 and 2 have two holders, 1 is a web stream's */
    TSW_CHECK(claim(&picker, PEER, 0) == 1);                /* a peer may double a web stream's piece */
    TSW_CHECK(claim(&picker, PEER, 0) == TSW_PICK_WAIT);
    /* first copy wins, the second is dropped; a release after completion leaves the piece done */
    TSW_CHECK(tsw_piece_picker_complete(&picker, 0, 0) == 1);
    TSW_CHECK(tsw_piece_picker_complete(&picker, 0, 1) == 0);
    tsw_piece_picker_release(&picker, 1, 1);
    TSW_CHECK(picker.state[1] == TSW_PIECE_IN_FLIGHT);     /* the web stream still holds it */
    tsw_piece_picker_release(&picker, 1, 0);
    TSW_CHECK(picker.state[1] == TSW_PIECE_TODO && picker.todo_count == 1);
    TSW_CHECK(tsw_piece_picker_complete(&picker, 2, 1) == 1);
    tsw_piece_picker_release(&picker, 2, 0);
    TSW_CHECK(tsw_piece_picker_is_done(&picker, 2));
    TSW_CHECK(claim(&picker, WEB, 0) == TSW_PICK_WAIT);    /* piece 1 again: a serving peer has it */
    TSW_CHECK(claim(&picker, PEER, 0) == 1);
    TSW_CHECK(tsw_piece_picker_complete(&picker, 1, 1) == 1);
    TSW_CHECK(claim(&picker, PEER, 0) == TSW_PICK_NONE);
    TSW_CHECK(claim(&picker, WEB, 0) == TSW_PICK_NONE);
    tsw_piece_picker_destroy(&picker);
}

static void test_missing_pieces(void) {
    tsw_piece_picker picker;
    reset_sources();
    tsw_piece_picker_init(&picker, 4, 8);
    peer_bits[0] = 0xc0;                                    /* the peer has pieces 0 and 1 only */
    tsw_piece_picker_mark_done(&picker, 0);
    tsw_piece_picker_mark_done(&picker, 1);
    TSW_CHECK(picker.todo_count == 2);
    TSW_CHECK(claim(&picker, PEER, 0) == TSW_PICK_NONE);   /* nothing it has is wanted */
    TSW_CHECK(claim(&picker, WEB, 0) == 2);
    TSW_CHECK(claim(&picker, PEER, 0) == TSW_PICK_WAIT);   /* piece 2 may come back to the queue */
    tsw_piece_picker_destroy(&picker);
}

static void test_peer_floor(void) {
    tsw_peer_floor floor_state;
    tsw_peer_floor_init(&floor_state, 1000, 1000, 0);       /* 1,000 B/s over 1 s windows */
    TSW_CHECK(tsw_peer_floor_web_assist(&floor_state, 999) == 0);   /* no full window yet */
    tsw_peer_floor_add(&floor_state, 500, 500);
    TSW_CHECK(tsw_peer_floor_web_assist(&floor_state, 1000) == 1);  /* 500 B in the window: under */
    tsw_peer_floor_add(&floor_state, 1000, 1500);
    TSW_CHECK(tsw_peer_floor_web_assist(&floor_state, 1999) == 1);  /* window still open */
    TSW_CHECK(tsw_peer_floor_web_assist(&floor_state, 2000) == 0);  /* 1,000 B: at the floor */
    tsw_peer_floor_add(&floor_state, 5000, 4500);           /* windows 2-4 passed unreported */
    TSW_CHECK(tsw_peer_floor_web_assist(&floor_state, 4500) == 1);
    TSW_CHECK(tsw_peer_floor_web_assist(&floor_state, 5000) == 0);  /* 5,000 B in window 4 */
    tsw_peer_floor_init(&floor_state, 0, 1000, 0);           /* floor 0: never */
    TSW_CHECK(tsw_peer_floor_web_assist(&floor_state, 10000) == 0);
}

int main(void) {
    test_in_order_and_window();
    test_peers_first();
    test_endgame();
    test_missing_pieces();
    test_peer_floor();
    return TSW_TEST_REPORT("test_piece_picker");
}
