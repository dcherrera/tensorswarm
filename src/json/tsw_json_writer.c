/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_json_writer.c
 * @brief Implementation of the JSON writer.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_json_writer.h"

#include <stdio.h>
#include <string.h>

void tsw_json_writer_init(tsw_json_writer *writer, tsw_byte_buffer *out) {
    memset(writer, 0, sizeof *writer);
    writer->out = out;
}

/* Comma before an item that is not the first in its container; a value right after its key needs none. */
static void before_item(tsw_json_writer *writer) {
    if (writer->after_key) {
        writer->after_key = 0;
        return;
    }
    if (writer->depth > 0 && writer->has_items[writer->depth - 1]) tsw_byte_buffer_append(writer->out, ",", 1);
    if (writer->depth > 0) writer->has_items[writer->depth - 1] = 1;
}

/* A value inside an object must follow its key. */
static int value_allowed(tsw_json_writer *writer) {
    if (writer->depth > 0 && writer->closers[writer->depth - 1] == '}' && !writer->after_key) {
        writer->error = 1;
        return 0;
    }
    before_item(writer);
    return 1;
}

static void begin(tsw_json_writer *writer, char open, char close) {
    if (!value_allowed(writer)) return;
    if (writer->depth >= TSW_JSON_WRITER_MAX_DEPTH) {
        writer->error = 1;
        return;
    }
    writer->has_items[writer->depth] = 0;
    writer->closers[writer->depth++] = close;
    tsw_byte_buffer_append(writer->out, &open, 1);
}

void tsw_json_begin_object(tsw_json_writer *writer) { begin(writer, '{', '}'); }
void tsw_json_begin_array(tsw_json_writer *writer) { begin(writer, '[', ']'); }

void tsw_json_end(tsw_json_writer *writer) {
    if (writer->depth == 0 || writer->after_key) {
        writer->error = 1;
        return;
    }
    writer->depth--;
    tsw_byte_buffer_append(writer->out, &writer->closers[writer->depth], 1);
}

static void append_escaped(tsw_byte_buffer *out, const char *text) {
    tsw_byte_buffer_append(out, "\"", 1);
    for (const unsigned char *c = (const unsigned char *)text; *c; c++) {
        char escaped[8];
        if (*c == '"' || *c == '\\') {
            escaped[0] = '\\';
            escaped[1] = (char)*c;
            tsw_byte_buffer_append(out, escaped, 2);
        } else if (*c < 0x20 || *c == 0x7f) {
            snprintf(escaped, sizeof escaped, "\\u%04x", *c);
            tsw_byte_buffer_append(out, escaped, 6);
        } else {
            tsw_byte_buffer_append(out, c, 1);
        }
    }
    tsw_byte_buffer_append(out, "\"", 1);
}

void tsw_json_key(tsw_json_writer *writer, const char *key) {
    if (writer->depth == 0 || writer->closers[writer->depth - 1] != '}' || writer->after_key) {
        writer->error = 1;
        return;
    }
    before_item(writer);
    append_escaped(writer->out, key);
    tsw_byte_buffer_append(writer->out, ":", 1);
    writer->after_key = 1;
}

void tsw_json_string(tsw_json_writer *writer, const char *text) {
    if (value_allowed(writer)) append_escaped(writer->out, text);
}

void tsw_json_uint(tsw_json_writer *writer, uint64_t value) {
    char digits[24];
    int length = snprintf(digits, sizeof digits, "%llu", (unsigned long long)value);
    if (value_allowed(writer)) tsw_byte_buffer_append(writer->out, digits, (size_t)length);
}

void tsw_json_bool(tsw_json_writer *writer, int value) {
    if (value_allowed(writer)) tsw_byte_buffer_append_text(writer->out, value ? "true" : "false");
}

void tsw_json_null(tsw_json_writer *writer) {
    if (value_allowed(writer)) tsw_byte_buffer_append_text(writer->out, "null");
}

int tsw_json_writer_status(const tsw_json_writer *writer) {
    return writer->error || writer->depth != 0 || writer->after_key || writer->out->out_of_memory ? -1 : 0;
}
