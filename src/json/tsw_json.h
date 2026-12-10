/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_json.h
 * @brief Strict JSON (RFC 8259) parser into a caller-provided node array, for Hugging Face API replies.
 *        No allocation; strings and numbers point into the input; depth and node count are capped.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_JSON_H
#define TSW_JSON_H

#include <stddef.h>
#include <stdint.h>

#define TSW_JSON_MAX_DEPTH 64

typedef enum {
    TSW_JSON_NULL,
    TSW_JSON_FALSE,
    TSW_JSON_TRUE,
    TSW_JSON_NUMBER,
    TSW_JSON_STRING,
    TSW_JSON_ARRAY,
    TSW_JSON_OBJECT,
} tsw_json_type;

typedef struct {
    tsw_json_type  type;
    const uint8_t *text;            /* string: between the quotes, escapes not decoded; number: its digits */
    size_t         text_length;
    size_t         child_count;     /* array items, or object keys + values (keys at even positions) */
    size_t         subtree_size;    /* this node plus all descendants: next sibling = index + subtree_size */
} tsw_json_node;

typedef struct {
    tsw_json_node *nodes;           /* caller-provided array */
    size_t         node_capacity;
    size_t         node_count;
} tsw_json_document;

/** Parses one JSON value (surrounding whitespace allowed). @return 0, or -1 on bad syntax or too many nodes. */
int tsw_json_parse(const uint8_t *input, size_t length, tsw_json_document *document);

/** Value of `key` in the object at node_index. @return node index, or -1 (absent, or not an object). */
long tsw_json_object_find(const tsw_json_document *document, size_t node_index, const char *key);

/** Child at `position` of the array or object at node_index. @return node index, or -1. */
long tsw_json_child(const tsw_json_document *document, size_t node_index, size_t position);

/**
 * Decodes the string node into out (UTF-8, NUL-terminated). Refuses control characters and NUL.
 * @return decoded length, or -1 (not a string, bad escape, or does not fit in capacity - 1 bytes).
 */
long tsw_json_string_copy(const tsw_json_document *document, long node_index, char *out, size_t capacity);

/** A non-negative integer number node. @return 0, or -1 (not a number, fraction, exponent, sign, or too big). */
int tsw_json_unsigned(const tsw_json_document *document, long node_index, uint64_t *value);

#endif
