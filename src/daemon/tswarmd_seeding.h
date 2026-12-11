/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarmd_seeding.h
 * @brief tswarmd's seeder: one `tswarm seed` child serving every finished download (models by their saved manifests,
 *        single files by their records) on the listen port, under the settings' caps; restarted when that set or the
 *        settings change.
 *
 * @status None
 * @issues Upload totals are not reported while the seeder runs (it prints them at exit).
 * @todo None
 */

#ifndef TSWARMD_SEEDING_H
#define TSWARMD_SEEDING_H

#include <stdint.h>

#include "tswarmd.h"

/** Stops, starts or restarts the seeder as the served set and settings require. */
void tswarmd_seeding_update(tswarmd *daemon, int64_t now_ms);

/** A line from the seeder ("seeding N files on port P", "tswarm: <reason>"). */
void tswarmd_seeding_line(tswarmd *daemon, const char *line);

void tswarmd_seeding_exited(tswarmd *daemon, int status);

#endif
