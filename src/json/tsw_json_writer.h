/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_json_writer.h
 * @brief Writes JSON into a byte buffer: objects, arrays, keys, escaped strings, unsigned integers and booleans, with
 *        commas placed by the writer. Nesting is capped at TSW_JSON_WRITER_MAX_DEPTH; deeper calls set the error flag.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_JSON_WRITER_H
#define TSW_JSON_WRITER_H

#include <stdint.h>

#include "../buffer/tsw_byte_buffer.h"

#define TSW_JSON_WRITER_MAX_DEPTH 16

typedef struct {
    tsw_byte_buffer *out;
    int              depth;
    int              has_items[TSW_JSON_WRITER_MAX_DEPTH];   /* per level: something was written, the next needs a comma */
    char             closers[TSW_JSON_WRITER_MAX_DEPTH];     /* per level: '}' or ']' */
    int              after_key;
    int              error;
} tsw_json_writer;

void tsw_json_writer_init(tsw_json_writer *writer, tsw_byte_buffer *out);
void tsw_json_begin_object(tsw_json_writer *writer);
void tsw_json_begin_array(tsw_json_writer *writer);
void tsw_json_end(tsw_json_writer *writer);
void tsw_json_key(tsw_json_writer *writer, const char *key);
void tsw_json_string(tsw_json_writer *writer, const char *text);
void tsw_json_uint(tsw_json_writer *writer, uint64_t value);
void tsw_json_bool(tsw_json_writer *writer, int value);
void tsw_json_null(tsw_json_writer *writer);

/** @return 0 when the document is complete and every call was valid, -1 otherwise (bad nesting, out of memory). */
int tsw_json_writer_status(const tsw_json_writer *writer);

#endif
