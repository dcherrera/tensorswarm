/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_seed_caps.c
 * @brief Implementation of seeding caps: defaults, parsing, schedule and the monthly upload counter.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_seed_caps.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void tsw_seed_caps_default(tsw_seed_caps *caps) {
    memset(caps, 0, sizeof *caps);
    caps->max_connections = TSW_SEED_DEFAULT_MAX_CONNECTIONS;
    caps->max_connections_per_ip = TSW_SEED_DEFAULT_CONNECTIONS_PER_IP;
    caps->max_handshaking = TSW_SEED_DEFAULT_MAX_HANDSHAKING;
    caps->upload_slots = 4;
    caps->max_files = TSW_SEED_DEFAULT_MAX_FILES;
}

int tsw_seed_parse_size(const char *text, uint64_t *bytes) {
    char *end = NULL;
    if (!text || text[0] < '0' || text[0] > '9') return -1;
    unsigned long long value = strtoull(text, &end, 10);
    unsigned shift = 0;
    if (*end == 'K' || *end == 'k') shift = 10;
    else if (*end == 'M' || *end == 'm') shift = 20;
    else if (*end == 'G' || *end == 'g') shift = 30;
    else if (*end == 'T' || *end == 't') shift = 40;
    if (shift) end++;
    if (*end || value > (UINT64_MAX >> shift)) return -1;
    *bytes = (uint64_t)value << shift;
    return 0;
}

int tsw_seed_parse_hours(const char *text, int *start, int *end) {
    int first, last, used = 0;
    if (!text || sscanf(text, "%d-%d%n", &first, &last, &used) != 2 || text[used] != '\0') return -1;
    if (first < 0 || first > 24 || last < 0 || last > 24) return -1;
    *start = first % 24;
    *end = last % 24;
    return 0;
}

int tsw_seed_hours_active(const tsw_seed_caps *caps, int local_hour) {
    int start = caps->hours_start, end = caps->hours_end;
    if (start == end) return 1;
    if (start < end) return local_hour >= start && local_hour < end;
    return local_hour >= start || local_hour < end;   /* wraps past midnight, e.g. 22-6 */
}

static int year_month_of(time_t now) {
    struct tm local;
    localtime_r(&now, &local);
    return (local.tm_year + 1900) * 100 + local.tm_mon + 1;
}

void tsw_monthly_upload_load(tsw_monthly_upload *counter, const char *path, time_t now) {
    memset(counter, 0, sizeof *counter);
    counter->year_month = year_month_of(now);
    if (!path) return;
    snprintf(counter->path, sizeof counter->path, "%s", path);
    FILE *file = fopen(path, "r");
    if (!file) return;
    int year_month;
    unsigned long long bytes;
    if (fscanf(file, "%d %llu", &year_month, &bytes) == 2 && year_month == counter->year_month)
        counter->bytes = counter->saved_bytes = bytes;
    fclose(file);
}

uint64_t tsw_monthly_upload_add(tsw_monthly_upload *counter, uint64_t bytes, time_t now) {
    int year_month = year_month_of(now);
    if (year_month != counter->year_month) {
        counter->year_month = year_month;
        counter->bytes = counter->saved_bytes = 0;
    }
    counter->bytes += bytes;
    if (counter->bytes - counter->saved_bytes >= TSW_SEED_MONTHLY_SAVE_STEP && tsw_monthly_upload_save(counter) != 0)
        fprintf(stderr, "tswarm: cannot save %s\n", counter->path);
    return counter->bytes;
}

int tsw_monthly_upload_save(tsw_monthly_upload *counter) {
    if (!counter->path[0]) return 0;
    char temporary[4200];
    snprintf(temporary, sizeof temporary, "%s.tmp", counter->path);
    FILE *file = fopen(temporary, "w");
    if (!file) return -1;
    int written = fprintf(file, "%d %llu\n", counter->year_month, (unsigned long long)counter->bytes) > 0;
    if (fclose(file) != 0 || !written || rename(temporary, counter->path) != 0) return -1;
    counter->saved_bytes = counter->bytes;
    return 0;
}
