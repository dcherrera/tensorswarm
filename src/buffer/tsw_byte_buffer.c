/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_byte_buffer.c
 * @brief Implementation of the growable byte buffer.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_byte_buffer.h"

#include <stdlib.h>
#include <string.h>

void tsw_byte_buffer_init(tsw_byte_buffer *buffer) {
    memset(buffer, 0, sizeof *buffer);
}

void tsw_byte_buffer_free(tsw_byte_buffer *buffer) {
    free(buffer->bytes);
    memset(buffer, 0, sizeof *buffer);
}

void tsw_byte_buffer_append(tsw_byte_buffer *buffer, const void *data, size_t length) {
    if (buffer->out_of_memory || length == 0) return;
    if (buffer->length + length > buffer->capacity) {
        size_t grown = buffer->capacity ? buffer->capacity : 256;
        while (grown < buffer->length + length) grown *= 2;
        uint8_t *bigger = realloc(buffer->bytes, grown);
        if (!bigger) {
            buffer->out_of_memory = 1;
            return;
        }
        buffer->bytes = bigger;
        buffer->capacity = grown;
    }
    memcpy(buffer->bytes + buffer->length, data, length);
    buffer->length += length;
}

void tsw_byte_buffer_append_text(tsw_byte_buffer *buffer, const char *text) {
    tsw_byte_buffer_append(buffer, text, strlen(text));
}
