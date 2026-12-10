/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_seed_caps.h
 * @brief Seeding and bandwidth caps (spec §9): rates, monthly upload volume, ratio per file, active hours,
 *        connection limits, upload slots, files seeded. Defaults, parsing of user values, the schedule check and the
 *        monthly upload counter (a small text file in the state directory).
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_SEED_CAPS_H
#define TSW_SEED_CAPS_H

#include <stdint.h>
#include <time.h>

#define TSW_SEED_DEFAULT_MAX_CONNECTIONS      40
#define TSW_SEED_DEFAULT_CONNECTIONS_PER_IP   4
#define TSW_SEED_DEFAULT_MAX_HANDSHAKING      8
#define TSW_SEED_DEFAULT_MAX_FILES            256
#define TSW_SEED_DEFAULT_GET_RATIO            1.0    /* `get` seeds each file until it has uploaded its size once */
#define TSW_SEED_MONTHLY_SAVE_STEP            (64ull << 20)

typedef struct {
    uint64_t upload_rate;            /* bytes/s, 0: unlimited */
    uint64_t download_rate;          /* bytes/s, 0: unlimited */
    uint64_t monthly_upload;         /* bytes per calendar month, 0: unlimited */
    double   ratio;                  /* stop serving a file after ratio × size uploaded this session, 0: unlimited */
    int      hours_start;            /* active hours [start, end) local time, 0-24; start == end: always */
    int      hours_end;
    int      max_connections;
    int      max_connections_per_ip;
    int      max_handshaking;        /* connections still in the BEP 3 handshake */
    int      upload_slots;           /* regular unchoke slots (+ 1 optimistic) */
    int      max_files;
    int      no_pex;                 /* do not tell peers about each other (BEP 11) */
} tsw_seed_caps;

void tsw_seed_caps_default(tsw_seed_caps *caps);

/** "123", "64K", "10M", "2G" (K = 1024). @return 0, or -1. */
int tsw_seed_parse_size(const char *text, uint64_t *bytes);

/** "8-23" (start-end, hours 0-24). @return 0, or -1. */
int tsw_seed_parse_hours(const char *text, int *start, int *end);

/** @return 1 when local_hour (0-23) is inside the active hours. */
int tsw_seed_hours_active(const tsw_seed_caps *caps, int local_hour);

/** Bytes uploaded this calendar month, kept across runs. */
typedef struct {
    char     path[4096];             /* "" : not kept */
    int      year_month;             /* year * 100 + month */
    uint64_t bytes;
    uint64_t saved_bytes;
} tsw_monthly_upload;

/** Loads path (missing or another month: starts at 0). path NULL: in memory only. */
void tsw_monthly_upload_load(tsw_monthly_upload *counter, const char *path, time_t now);

/** Adds bytes (a new month restarts at 0); saves after each TSW_SEED_MONTHLY_SAVE_STEP. @return bytes this month. */
uint64_t tsw_monthly_upload_add(tsw_monthly_upload *counter, uint64_t bytes, time_t now);

/** Writes the counter (atomic rename). @return 0, or -1. */
int tsw_monthly_upload_save(tsw_monthly_upload *counter);

#endif
