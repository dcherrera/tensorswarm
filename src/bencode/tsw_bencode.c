/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_bencode.c
 * @brief Implementation of strict bencode decode (flat nodes) and canonical encode.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_bencode.h"

#include <stdio.h>
#include <string.h>

typedef struct {
    const uint8_t        *input;
    size_t                length;
    size_t                position;
    tsw_bencode_document *document;
    int                   allow_unsorted_keys;   /* any key order; duplicates still refused */
} bencode_parser;

static int parse_value(bencode_parser *parser, int depth);

static long allocate_node(bencode_parser *parser, tsw_bencode_type type) {
    tsw_bencode_document *document = parser->document;
    if (document->node_count == document->node_capacity) return -1;
    tsw_bencode_node *node = &document->nodes[document->node_count];
    memset(node, 0, sizeof *node);
    node->type = type;
    node->subtree_size = 1;
    return (long)document->node_count++;
}

/* Reads digits up to `terminator`; canonical: no leading zeros, no "-0", fits int64. */
static int parse_decimal(bencode_parser *parser, char terminator, int allow_negative, int64_t *value) {
    int negative = 0;
    if (allow_negative && parser->position < parser->length && parser->input[parser->position] == '-') {
        negative = 1;
        parser->position++;
    }
    size_t digits_start = parser->position;
    uint64_t magnitude = 0;
    while (parser->position < parser->length && parser->input[parser->position] >= '0' && parser->input[parser->position] <= '9') {
        uint64_t digit = (uint64_t)(parser->input[parser->position] - '0');
        if (magnitude > (UINT64_C(9223372036854775808) - digit) / 10) return -1;
        magnitude = magnitude * 10 + digit;
        parser->position++;
    }
    size_t digit_count = parser->position - digits_start;
    if (digit_count == 0 || parser->position >= parser->length || parser->input[parser->position] != terminator) return -1;
    if (parser->input[digits_start] == '0' && (digit_count > 1 || negative)) return -1;
    if (!negative && magnitude > INT64_MAX) return -1;
    parser->position++;
    *value = negative ? (int64_t)(0 - magnitude) : (int64_t)magnitude;
    return 0;
}

static int parse_string(bencode_parser *parser) {
    int64_t length;
    if (parse_decimal(parser, ':', 0, &length) != 0) return -1;
    if ((uint64_t)length > parser->length - parser->position) return -1;
    long index = allocate_node(parser, TSW_BENCODE_STRING);
    if (index < 0) return -1;
    parser->document->nodes[index].string = parser->input + parser->position;
    parser->document->nodes[index].string_length = (size_t)length;
    parser->position += (size_t)length;
    return 0;
}

static int compare_keys(const tsw_bencode_node *left, const tsw_bencode_node *right) {
    size_t shorter = left->string_length < right->string_length ? left->string_length : right->string_length;
    int order = memcmp(left->string, right->string, shorter);
    if (order != 0) return order;
    return (left->string_length > right->string_length) - (left->string_length < right->string_length);
}

/* Unsorted mode: is the key at key_index equal to an earlier key of the dict at dict_index? */
static int key_seen_before(const tsw_bencode_document *document, size_t dict_index, size_t key_index) {
    size_t child = dict_index + 1;
    while (child < key_index) {
        if (compare_keys(&document->nodes[child], &document->nodes[key_index]) == 0) return 1;
        size_t value = child + document->nodes[child].subtree_size;
        child = value + document->nodes[value].subtree_size;
    }
    return 0;
}

static int parse_container(bencode_parser *parser, int depth, tsw_bencode_type type) {
    if (depth >= TSW_BENCODE_MAX_DEPTH) return -1;
    long index = allocate_node(parser, type);
    if (index < 0) return -1;
    parser->position++;
    long previous_key = -1;
    size_t children = 0;
    while (parser->position < parser->length && parser->input[parser->position] != 'e') {
        size_t child_index = parser->document->node_count;
        if (parse_value(parser, depth + 1) != 0) return -1;
        if (type == TSW_BENCODE_DICT && children % 2 == 0) {
            const tsw_bencode_node *key = &parser->document->nodes[child_index];
            if (key->type != TSW_BENCODE_STRING) return -1;
            if (parser->allow_unsorted_keys) {
                if (key_seen_before(parser->document, (size_t)index, child_index)) return -1;
            } else if (previous_key >= 0 && compare_keys(&parser->document->nodes[previous_key], key) >= 0) return -1;
            previous_key = (long)child_index;
        }
        children++;
    }
    if (parser->position >= parser->length) return -1;
    if (type == TSW_BENCODE_DICT && children % 2 != 0) return -1;
    parser->position++;
    tsw_bencode_node *node = &parser->document->nodes[index];
    node->child_count = children;
    node->subtree_size = parser->document->node_count - (size_t)index;
    return 0;
}

static int parse_value(bencode_parser *parser, int depth) {
    if (parser->position >= parser->length) return -1;
    uint8_t lead = parser->input[parser->position];
    if (lead == 'i') {
        parser->position++;
        int64_t value;
        if (parse_decimal(parser, 'e', 1, &value) != 0) return -1;
        long index = allocate_node(parser, TSW_BENCODE_INTEGER);
        if (index < 0) return -1;
        parser->document->nodes[index].integer = value;
        return 0;
    }
    if (lead == 'l') return parse_container(parser, depth, TSW_BENCODE_LIST);
    if (lead == 'd') return parse_container(parser, depth, TSW_BENCODE_DICT);
    if (lead >= '0' && lead <= '9') return parse_string(parser);
    return -1;
}

static int decode(const uint8_t *input, size_t length, tsw_bencode_document *document, int allow_unsorted_keys) {
    bencode_parser parser = { input, length, 0, document, allow_unsorted_keys };
    document->node_count = 0;
    if (parse_value(&parser, 0) != 0) return -1;
    return parser.position == length ? 0 : -1;
}

int tsw_bencode_decode(const uint8_t *input, size_t length, tsw_bencode_document *document) {
    return decode(input, length, document, 0);
}

int tsw_bencode_decode_unsorted(const uint8_t *input, size_t length, tsw_bencode_document *document) {
    return decode(input, length, document, 1);
}

int tsw_bencode_decode_prefix_unsorted(const uint8_t *input, size_t length, tsw_bencode_document *document,
                                       size_t *consumed) {
    bencode_parser parser = { input, length, 0, document, 1 };
    document->node_count = 0;
    if (parse_value(&parser, 0) != 0) return -1;
    *consumed = parser.position;
    return 0;
}

long tsw_bencode_child(const tsw_bencode_document *document, size_t node_index, size_t position) {
    if (node_index >= document->node_count) return -1;
    const tsw_bencode_node *node = &document->nodes[node_index];
    if ((node->type != TSW_BENCODE_LIST && node->type != TSW_BENCODE_DICT) || position >= node->child_count) return -1;
    size_t child = node_index + 1;
    for (size_t i = 0; i < position; i++) child += document->nodes[child].subtree_size;
    return (long)child;
}

long tsw_bencode_dict_find(const tsw_bencode_document *document, size_t node_index, const char *key) {
    if (node_index >= document->node_count || document->nodes[node_index].type != TSW_BENCODE_DICT) return -1;
    size_t key_length = strlen(key);
    size_t child = node_index + 1;
    for (size_t i = 0; i < document->nodes[node_index].child_count; i += 2) {
        const tsw_bencode_node *key_node = &document->nodes[child];
        size_t value = child + key_node->subtree_size;
        if (key_node->string_length == key_length && memcmp(key_node->string, key, key_length) == 0) return (long)value;
        child = value + document->nodes[value].subtree_size;
    }
    return -1;
}

void tsw_bencode_writer_init(tsw_bencode_writer *writer, tsw_byte_buffer *output) {
    memset(writer, 0, sizeof *writer);
    writer->output = output;
}

void tsw_bencode_write_integer(tsw_bencode_writer *writer, int64_t value) {
    char text[32];
    snprintf(text, sizeof text, "i%llde", (long long)value);
    tsw_byte_buffer_append_text(writer->output, text);
}

void tsw_bencode_write_string(tsw_bencode_writer *writer, const void *bytes, size_t length) {
    char prefix[32];
    snprintf(prefix, sizeof prefix, "%zu:", length);
    tsw_byte_buffer_append_text(writer->output, prefix);
    tsw_byte_buffer_append(writer->output, bytes, length);
}

void tsw_bencode_write_text(tsw_bencode_writer *writer, const char *text) {
    tsw_bencode_write_string(writer, text, strlen(text));
}

void tsw_bencode_write_key(tsw_bencode_writer *writer, const char *key) {
    int depth = writer->depth;
    size_t length = strlen(key);
    if (depth == 0 || !writer->in_dict[depth] || length > sizeof writer->last_key[depth]) {
        writer->error = 1;
        return;
    }
    if (writer->have_key[depth]) {
        size_t previous = writer->last_key_length[depth];
        size_t shorter = previous < length ? previous : length;
        int order = memcmp(writer->last_key[depth], key, shorter);
        if (order > 0 || (order == 0 && previous >= length)) writer->error = 1;
    }
    memcpy(writer->last_key[depth], key, length);
    writer->last_key_length[depth] = length;
    writer->have_key[depth] = 1;
    tsw_bencode_write_string(writer, key, length);
}

static void begin_container(tsw_bencode_writer *writer, char lead, int is_dict) {
    if (writer->depth + 1 >= TSW_BENCODE_MAX_DEPTH) {
        writer->error = 1;
        return;
    }
    writer->depth++;
    writer->in_dict[writer->depth] = is_dict;
    writer->have_key[writer->depth] = 0;
    tsw_byte_buffer_append(writer->output, &lead, 1);
}

void tsw_bencode_begin_list(tsw_bencode_writer *writer) { begin_container(writer, 'l', 0); }
void tsw_bencode_begin_dict(tsw_bencode_writer *writer) { begin_container(writer, 'd', 1); }

void tsw_bencode_end(tsw_bencode_writer *writer) {
    if (writer->depth == 0) {
        writer->error = 1;
        return;
    }
    writer->depth--;
    tsw_byte_buffer_append(writer->output, "e", 1);
}

int tsw_bencode_writer_status(const tsw_bencode_writer *writer) {
    return (writer->error || writer->depth != 0 || writer->output->out_of_memory) ? -1 : 0;
}
