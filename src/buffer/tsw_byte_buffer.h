/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_byte_buffer.h
 * @brief Growable byte buffer with a sticky out-of-memory flag (callers check once at the end).
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_BYTE_BUFFER_H
#define TSW_BYTE_BUFFER_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t *bytes;
    size_t   length;
    size_t   capacity;
    int      out_of_memory;
} tsw_byte_buffer;

void tsw_byte_buffer_init(tsw_byte_buffer *buffer);
void tsw_byte_buffer_free(tsw_byte_buffer *buffer);
void tsw_byte_buffer_append(tsw_byte_buffer *buffer, const void *data, size_t length);
void tsw_byte_buffer_append_text(tsw_byte_buffer *buffer, const char *text);

#endif
