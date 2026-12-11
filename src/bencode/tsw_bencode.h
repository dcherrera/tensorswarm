/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_bencode.h
 * @brief Strict bencode (BEP 3): a bounded decoder into a flat node array, and a writer that enforces
 *        canonical form (dict keys strictly ascending). Rejects leading zeros, "-0", int64 overflow,
 *        unsorted or duplicate keys, trailing bytes and excessive depth.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_BENCODE_H
#define TSW_BENCODE_H

#include <stddef.h>
#include <stdint.h>

#include "../buffer/tsw_byte_buffer.h"

#define TSW_BENCODE_MAX_DEPTH 32

typedef enum {
    TSW_BENCODE_INTEGER,
    TSW_BENCODE_STRING,
    TSW_BENCODE_LIST,
    TSW_BENCODE_DICT,
} tsw_bencode_type;

typedef struct {
    tsw_bencode_type type;
    int64_t          integer;
    const uint8_t   *string;           /* points into the decoded input */
    size_t           string_length;
    size_t           child_count;      /* list items, or dict keys + values (keys at even positions) */
    size_t           subtree_size;     /* this node plus all descendants: next sibling = index + subtree_size */
} tsw_bencode_node;

typedef struct {
    tsw_bencode_node *nodes;           /* caller-provided array */
    size_t            node_capacity;
    size_t            node_count;
} tsw_bencode_document;

/** Decodes exactly one value spanning all of input. @return 0, or -1 malformed / non-canonical / too many nodes. */
int tsw_bencode_decode(const uint8_t *input, size_t length, tsw_bencode_document *document);

/** As tsw_bencode_decode, but dict keys may come in any order (other clients' DHT packets); duplicate keys are still
 *  refused. Never use it for anything that is hashed (records, info dicts, manifests). */
int tsw_bencode_decode_unsorted(const uint8_t *input, size_t length, tsw_bencode_document *document);

/** As tsw_bencode_decode_unsorted, but the value may be followed by other bytes (BEP 9 `ut_metadata` data follows
 *  its dict); *consumed gets the value's length. @return 0, or -1. */
int tsw_bencode_decode_prefix_unsorted(const uint8_t *input, size_t length, tsw_bencode_document *document,
                                       size_t *consumed);

/** Value node for `key` in the dict at node_index, or -1 when absent or not a dict. */
long tsw_bencode_dict_find(const tsw_bencode_document *document, size_t node_index, const char *key);

/** Index of the child at position (list item or dict key/value slot), or -1. */
long tsw_bencode_child(const tsw_bencode_document *document, size_t node_index, size_t position);

/* Writer: canonical encoding. Dict keys must be written in strictly ascending byte order (checked). */
typedef struct {
    tsw_byte_buffer *output;
    int              depth;
    int              error;                                  /* sticky: unsorted key, bad nesting */
    uint8_t          last_key[TSW_BENCODE_MAX_DEPTH][64];    /* last key per open dict (keys <= 64 bytes) */
    size_t           last_key_length[TSW_BENCODE_MAX_DEPTH];
    int              in_dict[TSW_BENCODE_MAX_DEPTH];
    int              have_key[TSW_BENCODE_MAX_DEPTH];
} tsw_bencode_writer;

void tsw_bencode_writer_init(tsw_bencode_writer *writer, tsw_byte_buffer *output);
void tsw_bencode_write_integer(tsw_bencode_writer *writer, int64_t value);
void tsw_bencode_write_string(tsw_bencode_writer *writer, const void *bytes, size_t length);
void tsw_bencode_write_text(tsw_bencode_writer *writer, const char *text);
/** Writes a dict key (a string) and checks ordering against the previous key of the same dict. */
void tsw_bencode_write_key(tsw_bencode_writer *writer, const char *key);
void tsw_bencode_begin_list(tsw_bencode_writer *writer);
void tsw_bencode_begin_dict(tsw_bencode_writer *writer);
void tsw_bencode_end(tsw_bencode_writer *writer);
/** @return 0 when everything written was well-formed and canonical and no allocation failed. */
int  tsw_bencode_writer_status(const tsw_bencode_writer *writer);

#endif
