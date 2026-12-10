/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file test_seed_policy.c
 * @brief Unit tests for the seeding policy pieces: rate limiter arithmetic, choker slots / optimistic rotation /
 *        pause, cap parsing, active hours and the monthly upload counter.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_test_check.h"
#include "../../src/transfer/tsw_choker.h"
#include "../../src/transfer/tsw_rate_limiter.h"
#include "../../src/transfer/tsw_seed_caps.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void test_rate_limiter(void) {
    tsw_rate_limiter limiter;
    tsw_rate_limiter_init(&limiter, 1000000);   /* 1 MB/s */
    TSW_CHECK(tsw_rate_limiter_charge(&limiter, 500000, 0) == 500);        /* starts with no credit */
    TSW_CHECK(tsw_rate_limiter_charge(&limiter, 500000, 500) == 500);      /* debt paid at 500 ms, new debt */
    TSW_CHECK(tsw_rate_limiter_charge(&limiter, 0, 1000) == 0);
    /* a long pause earns at most the burst (250 ms of rate) */
    TSW_CHECK(tsw_rate_limiter_charge(&limiter, 250000, 60000) == 0);
    TSW_CHECK(tsw_rate_limiter_charge(&limiter, 1000, 60000) == 1);
    /* after a pause: 250 kB of burst credit, then 100 charges of 10 kB wait out the other 750 kB at the rate */
    int64_t now = 120000, waited = 0;
    tsw_rate_limiter_charge(&limiter, 0, now);
    for (int i = 0; i < 100; i++) {
        int64_t wait = tsw_rate_limiter_charge(&limiter, 10000, now);
        now += wait;
        waited += wait;
    }
    TSW_CHECK(waited >= 740 && waited <= 750);
    tsw_rate_limiter_destroy(&limiter);
    tsw_rate_limiter unlimited;
    tsw_rate_limiter_init(&unlimited, 0);
    TSW_CHECK(tsw_rate_limiter_charge(&unlimited, 1u << 30, 0) == 0);
    tsw_rate_limiter_destroy(&unlimited);
}

static int unchoked_count(const tsw_choker *choker) {
    int count = 0;
    for (int i = 0; i < TSW_CHOKER_MAX_PEERS; i++) count += choker->peers[i].unchoked;
    return count;
}

static void test_choker_slots_and_rates(void) {
    tsw_choker choker;
    tsw_choker_init(&choker, 2, 0);
    int peers[5];
    for (int i = 0; i < 5; i++) {
        peers[i] = tsw_choker_add(&choker, i);
        TSW_CHECK(peers[i] >= 0);
    }
    tsw_choker_tick(&choker, 10);
    TSW_CHECK(unchoked_count(&choker) == 0);          /* nobody interested yet */
    for (int i = 0; i < 5; i++) tsw_choker_set_interested(&choker, peers[i], 1, 100 + i);
    tsw_choker_tick(&choker, 200);
    TSW_CHECK(unchoked_count(&choker) == 3);          /* 2 regular + 1 optimistic */
    TSW_CHECK(tsw_choker_is_unchoked(&choker, peers[0]) && tsw_choker_is_unchoked(&choker, peers[1]));
    TSW_CHECK(tsw_choker_is_unchoked(&choker, peers[2]));   /* optimistic: longest waiting of the rest */
    /* the peers we upload to fastest keep the regular slots at the next period */
    tsw_choker_uploaded(&choker, peers[0], 1000);
    tsw_choker_uploaded(&choker, peers[2], 5000);
    tsw_choker_tick(&choker, 200 + TSW_CHOKER_RECHOKE_MS);
    TSW_CHECK(tsw_choker_is_unchoked(&choker, peers[2]) && tsw_choker_is_unchoked(&choker, peers[0]));
    TSW_CHECK(!choker.peers[peers[2]].optimistic);
    TSW_CHECK(unchoked_count(&choker) == 3);
    /* the optimistic slot rotates every 30 s, so every waiting peer gets a turn */
    int served[5] = { 0 };
    for (int64_t t = 300 + TSW_CHOKER_RECHOKE_MS; t < 300 + 6 * TSW_CHOKER_OPTIMISTIC_MS; t += TSW_CHOKER_RECHOKE_MS) {
        tsw_choker_uploaded(&choker, peers[0], 1000);
        tsw_choker_uploaded(&choker, peers[2], 5000);
        tsw_choker_tick(&choker, t);
        for (int i = 0; i < 5; i++) served[i] |= tsw_choker_is_unchoked(&choker, peers[i]);
        TSW_CHECK(unchoked_count(&choker) == 3);
    }
    TSW_CHECK(served[1] && served[3] && served[4]);
    /* a peer that leaves hands its slot on at once */
    tsw_choker_remove(&choker, peers[2]);
    tsw_choker_tick(&choker, 300 + 6 * TSW_CHOKER_OPTIMISTIC_MS + 1);
    TSW_CHECK(unchoked_count(&choker) == 3);
    /* pause chokes everyone; resume restores */
    tsw_choker_set_paused(&choker, 1);
    tsw_choker_tick(&choker, 300 + 6 * TSW_CHOKER_OPTIMISTIC_MS + 2);
    TSW_CHECK(unchoked_count(&choker) == 0);
    tsw_choker_set_paused(&choker, 0);
    tsw_choker_tick(&choker, 300 + 6 * TSW_CHOKER_OPTIMISTIC_MS + 3);
    TSW_CHECK(unchoked_count(&choker) == 3);
    /* not interested: slot freed */
    for (int i = 0; i < 5; i++) tsw_choker_set_interested(&choker, peers[i], 0, 400000);
    tsw_choker_tick(&choker, 400001);
    TSW_CHECK(unchoked_count(&choker) == 0);
}

static void test_choker_table_full(void) {
    tsw_choker *choker = malloc(sizeof *choker);
    tsw_choker_init(choker, 4, 0);
    int added = 0;
    while (tsw_choker_add(choker, 0) >= 0) added++;
    TSW_CHECK(added == TSW_CHOKER_MAX_PEERS);
    tsw_choker_remove(choker, -1);
    tsw_choker_remove(choker, TSW_CHOKER_MAX_PEERS);
    TSW_CHECK(!tsw_choker_is_unchoked(choker, -1));
    free(choker);
}

static void test_parsing_and_hours(void) {
    uint64_t bytes;
    TSW_CHECK(tsw_seed_parse_size("123", &bytes) == 0 && bytes == 123);
    TSW_CHECK(tsw_seed_parse_size("64K", &bytes) == 0 && bytes == 65536);
    TSW_CHECK(tsw_seed_parse_size("2m", &bytes) == 0 && bytes == 2097152);
    TSW_CHECK(tsw_seed_parse_size("1G", &bytes) == 0 && bytes == 1073741824ull);
    TSW_CHECK(tsw_seed_parse_size("", &bytes) == -1);
    TSW_CHECK(tsw_seed_parse_size("-1", &bytes) == -1);
    TSW_CHECK(tsw_seed_parse_size("5X", &bytes) == -1);
    TSW_CHECK(tsw_seed_parse_size("99999999999T", &bytes) == -1);
    int start, end;
    TSW_CHECK(tsw_seed_parse_hours("8-23", &start, &end) == 0 && start == 8 && end == 23);
    TSW_CHECK(tsw_seed_parse_hours("22-6", &start, &end) == 0 && start == 22 && end == 6);
    TSW_CHECK(tsw_seed_parse_hours("0-24", &start, &end) == 0 && start == 0 && end == 0);
    TSW_CHECK(tsw_seed_parse_hours("8-25", &start, &end) == -1);
    TSW_CHECK(tsw_seed_parse_hours("8-9x", &start, &end) == -1);
    tsw_seed_caps caps;
    tsw_seed_caps_default(&caps);
    TSW_CHECK(caps.max_connections == 40 && caps.ratio == 0 && caps.upload_rate == 0);
    for (int h = 0; h < 24; h++) TSW_CHECK(tsw_seed_hours_active(&caps, h));
    caps.hours_start = 8, caps.hours_end = 23;
    TSW_CHECK(!tsw_seed_hours_active(&caps, 7) && tsw_seed_hours_active(&caps, 8) && !tsw_seed_hours_active(&caps, 23));
    caps.hours_start = 22, caps.hours_end = 6;
    TSW_CHECK(tsw_seed_hours_active(&caps, 23) && tsw_seed_hours_active(&caps, 0) && !tsw_seed_hours_active(&caps, 6));
}

static void test_monthly_counter(const char *dir) {
    char path[4096];
    snprintf(path, sizeof path, "%s/upload_month", dir);
    unlink(path);
    time_t june = 1781000000;   /* 2026-06 */
    tsw_monthly_upload counter;
    tsw_monthly_upload_load(&counter, path, june);
    TSW_CHECK(counter.bytes == 0);
    tsw_monthly_upload_add(&counter, 1000, june);
    TSW_CHECK(access(path, F_OK) != 0);                         /* small amounts are not written each time */
    tsw_monthly_upload_add(&counter, TSW_SEED_MONTHLY_SAVE_STEP, june);
    TSW_CHECK(access(path, F_OK) == 0);                         /* a step written */
    tsw_monthly_upload_add(&counter, 5, june);
    TSW_CHECK(tsw_monthly_upload_save(&counter) == 0);
    tsw_monthly_upload reloaded;
    tsw_monthly_upload_load(&reloaded, path, june);
    TSW_CHECK(reloaded.bytes == 1005 + TSW_SEED_MONTHLY_SAVE_STEP);
    tsw_monthly_upload next_month;
    tsw_monthly_upload_load(&next_month, path, june + 40 * 86400);
    TSW_CHECK(next_month.bytes == 0);                           /* a new month starts at zero */
    TSW_CHECK(tsw_monthly_upload_add(&reloaded, 7, june + 40 * 86400) == 7);
}

int main(int argc, char **argv) {
    test_rate_limiter();
    test_choker_slots_and_rates();
    test_choker_table_full();
    test_parsing_and_hours();
    test_monthly_counter(argc > 1 ? argv[1] : "build");
    return TSW_TEST_REPORT("test_seed_policy");
}
