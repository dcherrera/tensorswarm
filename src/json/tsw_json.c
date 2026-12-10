/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_json.c
 * @brief Implementation of the strict JSON parser and its string / number readers.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_json.h"

#include <string.h>

typedef struct {
    const uint8_t     *input;
    size_t             length;
    size_t             position;
    tsw_json_document *document;
} json_parser;

static int parse_value(json_parser *parser, int depth);

static long allocate_node(json_parser *parser, tsw_json_type type) {
    tsw_json_document *document = parser->document;
    if (document->node_count == document->node_capacity) return -1;
    tsw_json_node *node = &document->nodes[document->node_count];
    memset(node, 0, sizeof *node);
    node->type = type;
    node->subtree_size = 1;
    return (long)document->node_count++;
}

static void skip_whitespace(json_parser *parser) {
    while (parser->position < parser->length) {
        uint8_t c = parser->input[parser->position];
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r') break;
        parser->position++;
    }
}

static int is_hex_digit(uint8_t c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

/* Checks a string's syntax (escapes, no raw control bytes) and records its span. */
static int parse_string(json_parser *parser) {
    parser->position++;   /* opening quote */
    size_t start = parser->position;
    while (parser->position < parser->length) {
        uint8_t c = parser->input[parser->position];
        if (c == '"') break;
        if (c < 0x20) return -1;
        if (c == '\\') {
            if (parser->position + 1 >= parser->length) return -1;
            uint8_t escaped = parser->input[parser->position + 1];
            if (escaped == 'u') {
                if (parser->length - parser->position < 6) return -1;
                for (int i = 2; i < 6; i++)
                    if (!is_hex_digit(parser->input[parser->position + (size_t)i])) return -1;
                parser->position += 6;
                continue;
            }
            if (!strchr("\"\\/bfnrt", escaped) || escaped == 0) return -1;
            parser->position += 2;
            continue;
        }
        parser->position++;
    }
    if (parser->position >= parser->length) return -1;
    long index = allocate_node(parser, TSW_JSON_STRING);
    if (index < 0) return -1;
    parser->document->nodes[index].text = parser->input + start;
    parser->document->nodes[index].text_length = parser->position - start;
    parser->position++;   /* closing quote */
    return 0;
}

static size_t count_digits(const json_parser *parser, size_t position) {
    size_t count = 0;
    while (position + count < parser->length && parser->input[position + count] >= '0' && parser->input[position + count] <= '9') count++;
    return count;
}

/* RFC 8259 number grammar: -? (0 | [1-9][0-9]*) (. [0-9]+)? ([eE] [+-]? [0-9]+)? */
static int parse_number(json_parser *parser) {
    size_t start = parser->position, position = parser->position;
    if (parser->input[position] == '-') position++;
    size_t digits = count_digits(parser, position);
    if (digits == 0 || (parser->input[position] == '0' && digits > 1)) return -1;
    position += digits;
    if (position < parser->length && parser->input[position] == '.') {
        digits = count_digits(parser, position + 1);
        if (digits == 0) return -1;
        position += 1 + digits;
    }
    if (position < parser->length && (parser->input[position] == 'e' || parser->input[position] == 'E')) {
        position++;
        if (position < parser->length && (parser->input[position] == '+' || parser->input[position] == '-')) position++;
        digits = count_digits(parser, position);
        if (digits == 0) return -1;
        position += digits;
    }
    long index = allocate_node(parser, TSW_JSON_NUMBER);
    if (index < 0) return -1;
    parser->document->nodes[index].text = parser->input + start;
    parser->document->nodes[index].text_length = position - start;
    parser->position = position;
    return 0;
}

static int parse_literal(json_parser *parser, const char *word, tsw_json_type type) {
    size_t length = strlen(word);
    if (parser->length - parser->position < length || memcmp(parser->input + parser->position, word, length) != 0) return -1;
    parser->position += length;
    return allocate_node(parser, type) < 0 ? -1 : 0;
}

/* Array or object: values separated by commas; objects alternate string keys and values. */
static int parse_container(json_parser *parser, int depth, tsw_json_type type) {
    if (depth >= TSW_JSON_MAX_DEPTH) return -1;
    long index = allocate_node(parser, type);
    if (index < 0) return -1;
    uint8_t closing = type == TSW_JSON_OBJECT ? '}' : ']';
    parser->position++;
    skip_whitespace(parser);
    size_t children = 0;
    if (parser->position < parser->length && parser->input[parser->position] == closing) {
        parser->position++;
        return 0;
    }
    for (;;) {
        skip_whitespace(parser);
        if (type == TSW_JSON_OBJECT) {
            if (parser->position >= parser->length || parser->input[parser->position] != '"' || parse_string(parser) != 0) return -1;
            skip_whitespace(parser);
            if (parser->position >= parser->length || parser->input[parser->position] != ':') return -1;
            parser->position++;
            children++;
        }
        if (parse_value(parser, depth + 1) != 0) return -1;
        children++;
        skip_whitespace(parser);
        if (parser->position >= parser->length) return -1;
        uint8_t c = parser->input[parser->position++];
        if (c == closing) break;
        if (c != ',') return -1;
    }
    tsw_json_node *node = &parser->document->nodes[index];
    node->child_count = children;
    node->subtree_size = parser->document->node_count - (size_t)index;
    return 0;
}

static int parse_value(json_parser *parser, int depth) {
    skip_whitespace(parser);
    if (parser->position >= parser->length) return -1;
    uint8_t c = parser->input[parser->position];
    if (c == '{') return parse_container(parser, depth, TSW_JSON_OBJECT);
    if (c == '[') return parse_container(parser, depth, TSW_JSON_ARRAY);
    if (c == '"') return parse_string(parser);
    if (c == 'n') return parse_literal(parser, "null", TSW_JSON_NULL);
    if (c == 't') return parse_literal(parser, "true", TSW_JSON_TRUE);
    if (c == 'f') return parse_literal(parser, "false", TSW_JSON_FALSE);
    if (c == '-' || (c >= '0' && c <= '9')) return parse_number(parser);
    return -1;
}

int tsw_json_parse(const uint8_t *input, size_t length, tsw_json_document *document) {
    json_parser parser = { input, length, 0, document };
    document->node_count = 0;
    if (parse_value(&parser, 0) != 0) return -1;
    skip_whitespace(&parser);
    return parser.position == length ? 0 : -1;
}

long tsw_json_child(const tsw_json_document *document, size_t node_index, size_t position) {
    if (node_index >= document->node_count) return -1;
    const tsw_json_node *node = &document->nodes[node_index];
    if ((node->type != TSW_JSON_ARRAY && node->type != TSW_JSON_OBJECT) || position >= node->child_count) return -1;
    size_t child = node_index + 1;
    for (size_t i = 0; i < position; i++) child += document->nodes[child].subtree_size;
    return (long)child;
}

static unsigned hex_value(uint8_t c) {
    if (c >= '0' && c <= '9') return (unsigned)(c - '0');
    if (c >= 'a' && c <= 'f') return (unsigned)(c - 'a' + 10);
    return (unsigned)(c - 'A' + 10);
}

static unsigned read_hex4(const uint8_t *text) {
    return hex_value(text[0]) << 12 | hex_value(text[1]) << 8 | hex_value(text[2]) << 4 | hex_value(text[3]);
}

/* Appends code point as UTF-8. @return bytes written, or 0 when it does not fit. */
static size_t put_utf8(uint32_t code, char *out, size_t room) {
    size_t need = code < 0x80 ? 1 : code < 0x800 ? 2 : code < 0x10000 ? 3 : 4;
    if (need > room) return 0;
    if (need == 1) out[0] = (char)code;
    else if (need == 2) { out[0] = (char)(0xc0 | code >> 6); out[1] = (char)(0x80 | (code & 0x3f)); }
    else if (need == 3) {
        out[0] = (char)(0xe0 | code >> 12); out[1] = (char)(0x80 | ((code >> 6) & 0x3f)); out[2] = (char)(0x80 | (code & 0x3f));
    } else {
        out[0] = (char)(0xf0 | code >> 18); out[1] = (char)(0x80 | ((code >> 12) & 0x3f));
        out[2] = (char)(0x80 | ((code >> 6) & 0x3f)); out[3] = (char)(0x80 | (code & 0x3f));
    }
    return need;
}

/* Decodes the \u escape at text[i] (and a following low surrogate). @return code point, or -1; *used = bytes read. */
static long decode_unicode_escape(const uint8_t *text, size_t length, size_t i, size_t *used) {
    uint32_t code = read_hex4(text + i + 2);
    *used = 6;
    if (code >= 0xdc00 && code <= 0xdfff) return -1;
    if (code >= 0xd800 && code <= 0xdbff) {
        if (length - i < 12 || text[i + 6] != '\\' || text[i + 7] != 'u') return -1;
        uint32_t low = read_hex4(text + i + 8);
        if (low < 0xdc00 || low > 0xdfff) return -1;
        code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
        *used = 12;
    }
    return (long)code;
}

long tsw_json_string_copy(const tsw_json_document *document, long node_index, char *out, size_t capacity) {
    if (node_index < 0 || (size_t)node_index >= document->node_count || capacity == 0) return -1;
    const tsw_json_node *node = &document->nodes[node_index];
    if (node->type != TSW_JSON_STRING) return -1;
    size_t written = 0, room = capacity - 1;
    for (size_t i = 0; i < node->text_length;) {
        uint8_t c = node->text[i];
        uint32_t code = c;
        size_t used = 1;
        if (c == '\\') {
            uint8_t escaped = node->text[i + 1];   /* the parser guarantees a complete escape */
            static const char from[] = "\"\\/bfnrt", to[] = "\"\\/\b\f\n\r\t";
            const char *found = strchr(from, escaped);
            if (escaped == 'u') {
                long decoded = decode_unicode_escape(node->text, node->text_length, i, &used);
                if (decoded < 0) return -1;
                code = (uint32_t)decoded;
            } else {
                code = (uint8_t)to[found - from];
                used = 2;
            }
            if (code < 0x20 || code == 0x7f) return -1;
            size_t put = put_utf8(code, out + written, room - written);
            if (put == 0) return -1;
            written += put;
        } else {
            if (written >= room) return -1;
            out[written++] = (char)c;
        }
        i += used;
    }
    out[written] = '\0';
    return (long)written;
}

long tsw_json_object_find(const tsw_json_document *document, size_t node_index, const char *key) {
    if (node_index >= document->node_count || document->nodes[node_index].type != TSW_JSON_OBJECT) return -1;
    size_t key_length = strlen(key);
    size_t child = node_index + 1;
    for (size_t i = 0; i < document->nodes[node_index].child_count; i += 2) {
        size_t value = child + 1;
        char decoded[256];
        long length = tsw_json_string_copy(document, (long)child, decoded, sizeof decoded);
        if (length == (long)key_length && memcmp(decoded, key, key_length) == 0) return (long)value;
        child = value + document->nodes[value].subtree_size;
    }
    return -1;
}

int tsw_json_unsigned(const tsw_json_document *document, long node_index, uint64_t *value) {
    if (node_index < 0 || (size_t)node_index >= document->node_count) return -1;
    const tsw_json_node *node = &document->nodes[node_index];
    if (node->type != TSW_JSON_NUMBER || node->text_length == 0 || node->text_length > 19) return -1;
    uint64_t total = 0;
    for (size_t i = 0; i < node->text_length; i++) {
        uint8_t c = node->text[i];
        if (c < '0' || c > '9') return -1;
        total = total * 10 + (uint64_t)(c - '0');
    }
    *value = total;
    return 0;
}
