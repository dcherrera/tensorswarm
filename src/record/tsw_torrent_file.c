/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_torrent_file.c
 * @brief Implementation of the canonical .torrent export (BEP 52 v2-only, BEP 19 web seeds).
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_torrent_file.h"
#include "../bencode/tsw_bencode.h"

#include <string.h>

int tsw_torrent_file_encode(const tsw_file_record *record, const uint8_t *piece_layer, size_t piece_layer_length,
                            const char *const *web_urls, int web_count, tsw_byte_buffer *output) {
    uint64_t pieces = tsw_file_record_piece_count(record);
    if (web_count < 0 || web_count > TSW_TORRENT_MAX_WEB_SEEDS) return -1;
    if (pieces > 1 && (!piece_layer || piece_layer_length != pieces * 32)) return -1;
    tsw_bencode_writer writer;
    tsw_bencode_writer_init(&writer, output);
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "info");
    if (tsw_file_record_encode_info_dict(record, output) != 0) return -1;   /* the value: the canonical info dict */
    if (pieces > 1) {   /* BEP 52: only files larger than one piece have a layer */
        tsw_bencode_write_key(&writer, "piece layers");
        tsw_bencode_begin_dict(&writer);
        tsw_bencode_write_string(&writer, record->pieces_root, 32);   /* the key: the raw 32-byte root */
        tsw_bencode_write_string(&writer, piece_layer, piece_layer_length);
        tsw_bencode_end(&writer);
    }
    if (web_count > 0) {
        tsw_bencode_write_key(&writer, "url-list");
        tsw_bencode_begin_list(&writer);
        for (int i = 0; i < web_count; i++) tsw_bencode_write_text(&writer, web_urls[i]);
        tsw_bencode_end(&writer);
    }
    tsw_bencode_end(&writer);
    return tsw_bencode_writer_status(&writer);
}
