/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_record_cache.h
 * @brief Remembers a file's record and piece layer so a seeder restart does not re-read every file: one entry per
 *        (device, inode), valid only while size, mtime and ctime are unchanged. An entry is checked on load (its own
 *        SHA-256, the layer against the root); anything wrong is a miss. Peers verify every piece anyway, so a stale
 *        entry can cost only our own uploads, never a downloader's bytes.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_RECORD_CACHE_H
#define TSW_RECORD_CACHE_H

#include <sys/stat.h>

#include "tsw_file_record.h"
#include "../buffer/tsw_byte_buffer.h"

/** @return 0 hit (record and layer filled; layer empty for a file of one piece), -1 miss. */
int tsw_record_cache_load(const char *cache_dir, const struct stat *status, tsw_file_record *record, tsw_byte_buffer *layer);

/** @return 1 when both stats name the same file in the same state (device, inode, size, mtime, ctime). */
int tsw_record_cache_same_state(const struct stat *a, const struct stat *b);

/** Writes the entry (0600, atomically by rename). @return 0, or -1. */
int tsw_record_cache_store(const char *cache_dir, const struct stat *status, const tsw_file_record *record,
                           const uint8_t *layer, size_t layer_length);

#endif
