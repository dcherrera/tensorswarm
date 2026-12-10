/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_file_record.h
 * @brief A file's record {sha256, size, pieces root} (spec §4.1), computed in one read pass, and its canonical
 *        per-file BitTorrent v2 torrent (spec §4.2): info dict, v2 infohash and its 20-byte truncation.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_FILE_RECORD_H
#define TSW_FILE_RECORD_H

#include <stddef.h>
#include <stdint.h>

#include "../buffer/tsw_byte_buffer.h"

#define TSW_CANONICAL_PIECE_LENGTH 4194304u   /* 4 MiB, fixed: makes the infohash a function of the record */

typedef struct {
    uint8_t  sha256[32];        /* the publisher's hash: the file's identity */
    uint64_t size;              /* > 0 */
    uint8_t  pieces_root[32];   /* BEP 52 Merkle root over 16 KiB blocks */
} tsw_file_record;

/**
 * Reads the file once, computing sha256 and the Merkle tree together.
 * @param piece_layer_out optional: receives the 4 MiB piece layer (empty for files <= 4 MiB); caller frees bytes.
 * @return 0, -1 cannot read, -2 empty file, -3 out of memory.
 */
int tsw_file_record_compute(const char *path, tsw_file_record *record, tsw_byte_buffer *piece_layer_out);

/** Record of bytes in memory. @return 0, -2 empty, -3 out of memory. */
int tsw_file_record_compute_bytes(const uint8_t *data, size_t length, tsw_file_record *record);

/** Appends the canonical info dict (bencoded) for the record. @return 0, or -1 on encode failure. */
int tsw_file_record_encode_info_dict(const tsw_file_record *record, tsw_byte_buffer *output);

/** SHA-256 of the canonical info dict. @return 0, or -1. */
int tsw_file_record_infohash_v2(const tsw_file_record *record, uint8_t infohash[32]);

/** Lookup key for a file known only by its sha256 (spec §5): SHA-256("tensorswarm-file-v1" ‖ sha256)[0:20]. */
void tsw_file_record_lookup_key(const uint8_t sha256[32], uint8_t key[20]);

/** Number of 4 MiB pieces in the file. */
uint64_t tsw_file_record_piece_count(const tsw_file_record *record);

#endif
