/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarmd_magnets.h
 * @brief Magnet links of a finished download (spec §20.1), for the UI's "Copy magnet link": one v2 magnet per file
 *        whose root is known, from the manifest or the link, else from the seeder's record cache (checked against the
 *        expected sha256 and size). Nothing is hashed here: the daemon never blocks on a large file.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSWARMD_MAGNETS_H
#define TSWARMD_MAGNETS_H

#include "tswarmd.h"
#include "../json/tsw_json_writer.h"

/**
 * Writes {"magnets": [...], "missing": N} (N: files with no known root yet) for a done job.
 * @return 200, or 409 with reason set (not finished, manifest unreadable).
 */
int tswarmd_magnets_write(const tswarmd *daemon, const tswarmd_job *job, tsw_json_writer *writer, const char **reason);

#endif
