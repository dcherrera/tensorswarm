/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_file_record.c
 * @brief Implementation of file records and the canonical per-file v2 torrent.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_file_record.h"
#include "../bencode/tsw_bencode.h"
#include "../hash/tsw_hex.h"
#include "../hash/tsw_merkle.h"
#include "../hash/tsw_sha256.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RECORD_READ_CHUNK (1u << 20)

int tsw_file_record_compute(const char *path, tsw_file_record *record, tsw_byte_buffer *piece_layer_out) {
    FILE *file = fopen(path, "rb");
    if (!file) return -1;
    uint8_t *chunk = malloc(RECORD_READ_CHUNK);
    tsw_merkle_builder *builder = malloc(sizeof *builder);
    if (!chunk || !builder) {
        free(chunk);
        free(builder);
        fclose(file);
        return -3;
    }

    tsw_sha256_context sha;
    tsw_sha256_init(&sha);
    tsw_merkle_builder_init(builder, TSW_CANONICAL_PIECE_LENGTH);
    uint64_t total = 0;
    size_t got;
    while ((got = fread(chunk, 1, RECORD_READ_CHUNK, file)) > 0) {
        tsw_sha256_update(&sha, chunk, got);
        tsw_merkle_builder_update(builder, chunk, got);
        total += got;
    }
    int read_failed = ferror(file);
    fclose(file);
    free(chunk);

    int result = 0;
    if (read_failed) result = -1;
    else if (total == 0) result = -2;
    else {
        int finish = tsw_merkle_builder_finish(builder, record->pieces_root);
        if (finish != 0) result = -3;
        tsw_sha256_final(&sha, record->sha256);
        record->size = total;
        if (result == 0 && piece_layer_out) {
            tsw_byte_buffer_append(piece_layer_out, builder->piece_layer, builder->piece_layer_count * TSW_MERKLE_HASH_SIZE);
            if (piece_layer_out->out_of_memory) result = -3;
        }
    }
    tsw_merkle_builder_free(builder);
    free(builder);
    return result;
}

int tsw_file_record_encode_info_dict(const tsw_file_record *record, tsw_byte_buffer *output) {
    char name[65];
    tsw_hex_encode(record->sha256, 32, name);
    tsw_bencode_writer writer;
    tsw_bencode_writer_init(&writer, output);

    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "file tree");
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, name);
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "");
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "length");
    tsw_bencode_write_integer(&writer, (int64_t)record->size);
    tsw_bencode_write_key(&writer, "pieces root");
    tsw_bencode_write_string(&writer, record->pieces_root, 32);
    tsw_bencode_end(&writer);
    tsw_bencode_end(&writer);
    tsw_bencode_end(&writer);
    tsw_bencode_write_key(&writer, "meta version");
    tsw_bencode_write_integer(&writer, 2);
    tsw_bencode_write_key(&writer, "name");
    tsw_bencode_write_text(&writer, name);
    tsw_bencode_write_key(&writer, "piece length");
    tsw_bencode_write_integer(&writer, TSW_CANONICAL_PIECE_LENGTH);
    tsw_bencode_end(&writer);
    return tsw_bencode_writer_status(&writer);
}

int tsw_file_record_infohash_v2(const tsw_file_record *record, uint8_t infohash[32]) {
    tsw_byte_buffer info;
    tsw_byte_buffer_init(&info);
    int result = tsw_file_record_encode_info_dict(record, &info);
    if (result == 0) tsw_sha256_digest(info.bytes, info.length, infohash);
    tsw_byte_buffer_free(&info);
    return result;
}

void tsw_file_record_lookup_key(const uint8_t sha256[32], uint8_t key[20]) {
    static const char tag[] = "tensorswarm-file-v1";
    uint8_t digest[32];
    tsw_sha256_context context;
    tsw_sha256_init(&context);
    tsw_sha256_update(&context, tag, sizeof tag - 1);
    tsw_sha256_update(&context, sha256, 32);
    tsw_sha256_final(&context, digest);
    memcpy(key, digest, 20);
}

uint64_t tsw_file_record_piece_count(const tsw_file_record *record) {
    return (record->size + TSW_CANONICAL_PIECE_LENGTH - 1) / TSW_CANONICAL_PIECE_LENGTH;
}

int tsw_file_record_compute_bytes(const uint8_t *data, size_t length, tsw_file_record *record) {
    if (length == 0) return -2;
    tsw_merkle_builder *builder = malloc(sizeof *builder);
    if (!builder) return -3;
    tsw_merkle_builder_init(builder, TSW_CANONICAL_PIECE_LENGTH);
    tsw_merkle_builder_update(builder, data, length);
    int finish = tsw_merkle_builder_finish(builder, record->pieces_root);
    tsw_merkle_builder_free(builder);
    free(builder);
    tsw_sha256_digest(data, length, record->sha256);
    record->size = length;
    return finish == 0 ? 0 : -3;
}
