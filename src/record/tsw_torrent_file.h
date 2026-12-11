/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_torrent_file.h
 * @brief A file's canonical torrent as a .torrent for stock BitTorrent v2 clients (spec §14, `export-torrent`):
 *        the canonical info dict (so the v2 infohash is the one every TensorSwarm holder announces as K_v2), the
 *        piece layer (BEP 52 `piece layers`, files over one piece), optional web seeds (BEP 19 `url-list`).
 *        No trackers, no creation date: the same file and web seeds always give the same bytes.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_TORRENT_FILE_H
#define TSW_TORRENT_FILE_H

#include <stddef.h>
#include <stdint.h>

#include "tsw_file_record.h"
#include "../buffer/tsw_byte_buffer.h"

#define TSW_TORRENT_MAX_WEB_SEEDS 16

/**
 * Appends the .torrent bytes. piece_layer: 32 bytes per 4 MiB piece (tsw_file_record_compute), ignored for a file of
 * one piece. @return 0, or -1 (layer length does not match the size, too many web seeds, encode failure).
 */
int tsw_torrent_file_encode(const tsw_file_record *record, const uint8_t *piece_layer, size_t piece_layer_length,
                            const char *const *web_urls, int web_count, tsw_byte_buffer *output);

#endif
