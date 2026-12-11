/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_seed_options.h
 * @brief Seeding and bandwidth options shared by `tswarm seed` and `tswarm get` (spec §9), and the serve step both
 *        end in: listen, announce through the DHT, run the seeder under the caps.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSWARM_SEED_OPTIONS_H
#define TSWARM_SEED_OPTIONS_H

#include "tswarm_dht_commands.h"
#include "tswarm_privacy.h"
#include "../transfer/tsw_seeder.h"

#define TSWARM_SEED_OPTIONS_USAGE \
    "Seeding options: --listen PORT  --no-seed (get: exit after the download)  --no-record-cache  --seed-ratio X (get default 1.0,\n" \
    "  seed default 0 = no limit)  --max-upload-rate R  --max-download-rate R  --monthly-upload SIZE  --seed-hours A-B\n" \
    "  --max-connections N  --max-connections-per-ip N  --upload-slots N  --max-seeded-files N   (R, SIZE: 500K, 2M, 1G)\n" \
    TSWARM_PRIVACY_USAGE

typedef struct {
    tsw_seed_caps caps;
    long          port;
    int           no_seed;
    int           ratio_given;
    tswarm_mode   mode;          /* --mode (spec §12) */
    int           no_record_cache;   /* --no-record-cache: hash every file on each start */
} tswarm_seed_options;

void tswarm_seed_options_init(tswarm_seed_options *options);

/** Consumes a seeding option at argv[*index]. @return 1 consumed, 0 not a seeding option, -1 bad value. */
int tswarm_seed_parse_option(int argc, char **argv, int *index, tswarm_seed_options *options);

/** Seeding under --mode leech or web: says so. @return 1 refused, 0 the mode serves. */
int tswarm_seed_mode_refused(const tswarm_seed_options *options);
/** The record cache directory (<state dir>/records, created 0700), or NULL with --no-record-cache or when it cannot
 *  be created (files are then hashed on each start). */
const char *tswarm_seed_record_cache(const tswarm_seed_options *options, tswarm_dht_options *dht, char *path, size_t capacity);

/**
 * Listens on options->port, announces every file and manifest of set through the DHT (when enabled) and seeds under
 * the caps. With stop_when_ratio_met it returns once every file met its ratio target. @return 0, or 1 on an error.
 */
int tswarm_seed_serve(tswarm_seed_options *options, tswarm_dht_options *dht, const tsw_seed_set *set, int stop_when_ratio_met);

#endif
