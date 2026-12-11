/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file test_libtorrent_roots.c
 * @brief Checks our BEP 52 roots, piece layers and canonical info dict against v2 torrents made by libtorrent for
 *        the same bytes (test/reference/libtorrent/, made once by test/reference/make_libtorrent_torrents.sh), and
 *        that `export-torrent` bytes carry libtorrent's info dict and piece layers.
 *        Usage: test_libtorrent_roots <reference-dir>
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_test_check.h"
#include "tsw_test_pattern.h"
#include "../../src/bencode/tsw_bencode.h"
#include "../../src/hash/tsw_hex.h"
#include "../../src/hash/tsw_merkle.h"
#include "../../src/hash/tsw_sha256.h"
#include "../../src/record/tsw_file_record.h"
#include "../../src/record/tsw_torrent_file.h"

#include <stdlib.h>
#include <string.h>

#define REFERENCE_MAX_BYTES (1u << 20)

static size_t read_file(const char *path, uint8_t *bytes, size_t capacity) {
    FILE *file = fopen(path, "rb");
    if (!file) return 0;
    size_t length = fread(bytes, 1, capacity, file);
    fclose(file);
    return length;
}

/* Our record and piece layer for the pattern file of `size` bytes. @return 0, or -1. */
static int compute_record(uint64_t size, tsw_file_record *record, tsw_merkle_builder *builder) {
    uint8_t *data = malloc((size_t)size);
    if (!data) return -1;
    tsw_test_pattern_fill(data, 0, (size_t)size);
    tsw_sha256_digest(data, (size_t)size, record->sha256);
    record->size = size;
    tsw_merkle_builder_init(builder, TSW_CANONICAL_PIECE_LENGTH);
    tsw_merkle_builder_update(builder, data, (size_t)size);
    free(data);
    return tsw_merkle_builder_finish(builder, record->pieces_root);
}

static const uint8_t *find_bytes(const uint8_t *haystack, size_t length, const char *needle) {
    size_t needle_length = strlen(needle);
    for (size_t i = 0; i + needle_length <= length; i++)
        if (memcmp(haystack + i, needle, needle_length) == 0) return haystack + i;
    return NULL;
}

/* Our .torrent export: libtorrent's info dict and piece layer, web seeds as url-list, nothing else. */
static void check_export(const tsw_file_record *record, const tsw_merkle_builder *builder, const uint8_t *reference,
                         size_t reference_length, const tsw_bencode_node *reference_layer) {
    tsw_byte_buffer exported;
    tsw_byte_buffer_init(&exported);
    const char *webs[] = { "https://example.com/a", "https://example.com/b" };
    TSW_CHECK(tsw_torrent_file_encode(record, builder->piece_layer, builder->piece_layer_count * 32, webs, 2, &exported) == 0);
    tsw_bencode_node nodes[64];
    tsw_bencode_document document = { nodes, 64, 0 };
    TSW_CHECK(tsw_bencode_decode(exported.bytes, exported.length, &document) == 0);
    /* the export opens with the info dict ("d4:info" + dict), byte-equal to libtorrent's */
    tsw_byte_buffer info;
    tsw_byte_buffer_init(&info);
    TSW_CHECK(tsw_file_record_encode_info_dict(record, &info) == 0);
    const uint8_t *theirs = find_bytes(reference, reference_length, "4:info");
    TSW_CHECK(exported.length > 7 + info.length && memcmp(exported.bytes, "d4:info", 7) == 0 && theirs &&
              info.length <= reference_length - (size_t)(theirs + 6 - reference) &&
              memcmp(exported.bytes + 7, theirs + 6, info.length) == 0);
    tsw_byte_buffer_free(&info);
    long layers = tsw_bencode_dict_find(&document, 0, "piece layers");
    if (!reference_layer) {
        TSW_CHECK(layers < 0);
    } else {
        long key = layers >= 0 ? tsw_bencode_child(&document, (size_t)layers, 0) : -1;
        long layer = layers >= 0 ? tsw_bencode_child(&document, (size_t)layers, 1) : -1;
        TSW_CHECK(key >= 0 && nodes[key].string_length == 32 && memcmp(nodes[key].string, record->pieces_root, 32) == 0);
        TSW_CHECK(layer >= 0 && nodes[layer].string_length == reference_layer->string_length &&
                  memcmp(nodes[layer].string, reference_layer->string, reference_layer->string_length) == 0);
    }
    long urls = tsw_bencode_dict_find(&document, 0, "url-list");
    long second = urls >= 0 ? tsw_bencode_child(&document, (size_t)urls, 1) : -1;
    TSW_CHECK(second >= 0 && nodes[second].string_length == 21 && memcmp(nodes[second].string, webs[1], 21) == 0);
    TSW_CHECK(nodes[0].child_count == (size_t)(reference_layer ? 6 : 4));   /* info, [piece layers,] url-list */
    if (builder->piece_layer_count > 1)                                       /* a layer of the wrong length is refused */
        TSW_CHECK(tsw_torrent_file_encode(record, builder->piece_layer, 32, NULL, 0, &exported) != 0);
    tsw_byte_buffer_free(&exported);
}

static void check_one(const char *directory, uint64_t size, uint8_t *torrent) {
    char path[4096], sha_text[65];
    snprintf(path, sizeof path, "%s/%llu.torrent", directory, (unsigned long long)size);
    size_t length = read_file(path, torrent, REFERENCE_MAX_BYTES);
    TSW_CHECK(length > 0);
    tsw_file_record record;
    tsw_merkle_builder builder;
    TSW_CHECK(compute_record(size, &record, &builder) == 0);
    tsw_hex_encode(record.sha256, 32, sha_text);

    tsw_bencode_node nodes[128];
    tsw_bencode_document document = { nodes, 128, 0 };
    TSW_CHECK(tsw_bencode_decode(torrent, length, &document) == 0);
    long info = tsw_bencode_dict_find(&document, 0, "info");
    long tree = info >= 0 ? tsw_bencode_dict_find(&document, (size_t)info, "file tree") : -1;
    long file = tree >= 0 ? tsw_bencode_dict_find(&document, (size_t)tree, sha_text) : -1;
    long leaf = file >= 0 ? tsw_bencode_dict_find(&document, (size_t)file, "") : -1;
    long root = leaf >= 0 ? tsw_bencode_dict_find(&document, (size_t)leaf, "pieces root") : -1;
    TSW_CHECK(root >= 0 && nodes[root].string_length == 32 && memcmp(nodes[root].string, record.pieces_root, 32) == 0);

    /* Our canonical info dict must be byte-identical to libtorrent's, so the v2 infohashes agree. */
    tsw_byte_buffer ours;
    tsw_byte_buffer_init(&ours);
    TSW_CHECK(tsw_file_record_encode_info_dict(&record, &ours) == 0);
    const uint8_t *theirs = find_bytes(torrent, length, "4:info");
    TSW_CHECK(theirs && (size_t)(theirs + 6 - torrent) + ours.length <= length &&
              memcmp(theirs + 6, ours.bytes, ours.length) == 0);
    tsw_byte_buffer_free(&ours);

    long layers = tsw_bencode_dict_find(&document, 0, "piece layers");
    long layer = -1;
    if (layers >= 0 && nodes[layers].child_count == 2) layer = tsw_bencode_child(&document, (size_t)layers, 1);
    if (builder.piece_layer_count == 0) {
        TSW_CHECK(layers < 0 || nodes[layers].child_count == 0);
    } else {
        TSW_CHECK(layer >= 0 && nodes[layer].string_length == builder.piece_layer_count * 32 &&
                  memcmp(nodes[layer].string, builder.piece_layer, builder.piece_layer_count * 32) == 0);
    }
    check_export(&record, &builder, torrent, length, layer >= 0 ? &nodes[layer] : NULL);
    tsw_merkle_builder_free(&builder);
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: test_libtorrent_roots <reference-dir>\n");
        return 2;
    }
    uint8_t *torrent = malloc(REFERENCE_MAX_BYTES);
    if (!torrent) return 1;
    for (size_t i = 0; i < sizeof tsw_test_pattern_sizes / sizeof tsw_test_pattern_sizes[0]; i++)
        check_one(argv[1], tsw_test_pattern_sizes[i], torrent);
    free(torrent);
    return TSW_TEST_REPORT("test_libtorrent_roots");
}
