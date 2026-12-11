/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarmd_store.h
 * @brief tswarmd's files in the state dir: `daemon_jobs.json` (downloads, written after each change) and
 *        `daemon_settings.json`, both mode 0600, replaced atomically; and the settings as JSON for the API.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSWARMD_STORE_H
#define TSWARMD_STORE_H

#include <stddef.h>

#include "tswarmd.h"
#include "../json/tsw_json.h"
#include "../json/tsw_json_writer.h"

#define TSWARMD_STORE_MAX_BYTES (1024 * 1024)

void tswarmd_settings_default(tswarmd_settings *settings);

/** "seed", "leech" or "web" (TSWARMD_MODE_*). */
const char *tswarmd_mode_name(int mode);

/** Writes the settings object. */
void tswarmd_settings_write(const tswarmd_settings *settings, tsw_json_writer *writer);

/**
 * Applies the fields present in the object at node (unknown keys refused, values range-checked) to a copy, and
 * replaces *settings only when every field is valid. @return 0, or -1 with a reason in error.
 */
int tswarmd_settings_apply(tswarmd_settings *settings, const tsw_json_document *document, size_t node, char *error, size_t capacity);

/** No-ops unless daemon->persist. Failures print a message and keep the daemon running. */
void tswarmd_store_save_jobs(const tswarmd *daemon);
void tswarmd_store_save_settings(const tswarmd *daemon);

/** Loads both files when present. Jobs that were running come back queued (or resolving). @return 0, or -1. */
int tswarmd_store_load(tswarmd *daemon);

#endif
