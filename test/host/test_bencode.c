/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file test_bencode.c
 * @brief Strict bencode: accepted and rejected inputs, dict lookup, canonical writer, canonical info dict shape.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/bencode/tsw_bencode.h"
#include "../../src/record/tsw_file_record.h"
#include "tsw_test_check.h"

#include <string.h>

static tsw_bencode_node nodes[256];

static int decodes(const char *text) {
    tsw_bencode_document document = { nodes, 256, 0 };
    return tsw_bencode_decode((const uint8_t *)text, strlen(text), &document) == 0;
}

static void check_accept_and_reject(void) {
    TSW_CHECK(decodes("i0e"));
    TSW_CHECK(decodes("i-42e"));
    TSW_CHECK(decodes("i9223372036854775807e"));
    TSW_CHECK(decodes("i-9223372036854775808e"));
    TSW_CHECK(decodes("0:"));
    TSW_CHECK(decodes("4:spam"));
    TSW_CHECK(decodes("le"));
    TSW_CHECK(decodes("d3:bar4:spam3:fooi42ee"));
    TSW_CHECK(decodes("d0:i1e1:ai2ee"));

    TSW_CHECK(!decodes("i03e"));
    TSW_CHECK(!decodes("i-0e"));
    TSW_CHECK(!decodes("ie"));
    TSW_CHECK(!decodes("i9223372036854775808e"));
    TSW_CHECK(!decodes("i-9223372036854775809e"));
    TSW_CHECK(!decodes("05:hello"));
    TSW_CHECK(!decodes("5:hell"));
    TSW_CHECK(!decodes("d3:fooi1e3:bari2ee"));     /* unsorted */
    TSW_CHECK(!decodes("d3:fooi1e3:fooi2ee"));     /* duplicate */
    TSW_CHECK(!decodes("di1ei2ee"));               /* non-string key */
    TSW_CHECK(!decodes("d3:fooe"));                /* key without value */
    TSW_CHECK(!decodes("l"));
    TSW_CHECK(!decodes("i1ei2e"));                 /* trailing data */
    TSW_CHECK(!decodes("x"));

    TSW_CHECK(!decodes("li-0ee"));
    TSW_CHECK(!decodes("li01ee"));
    TSW_CHECK(!decodes("ld1:bi0e1:ai1eee"));
    TSW_CHECK(!decodes("ld1:ai0e1:ai1eee"));
    TSW_CHECK(!decodes("lee"));

    tsw_bencode_document tiny = { nodes, 2, 0 };
    TSW_CHECK(tsw_bencode_decode((const uint8_t *)"li1ei2ee", 8, &tiny) == -1);
}

static int decodes_nested(size_t depth, const char *prefix, const char *inner) {
    /* Each outer level is "l" or "d1:a" followed by the nested value and "e". */
    char text[5 * TSW_BENCODE_MAX_DEPTH + sizeof "d1:ai0ee"];
    size_t length = 0;
    for (size_t i = 1; i < depth; i++) {
        memcpy(text + length, prefix, strlen(prefix));
        length += strlen(prefix);
    }
    memcpy(text + length, inner, strlen(inner));
    length += strlen(inner);
    memset(text + length, 'e', depth - 1);
    text[length + depth - 1] = '\0';
    return decodes(text);
}

static void check_depth_limit(void) {
    for (size_t depth = TSW_BENCODE_MAX_DEPTH; depth <= TSW_BENCODE_MAX_DEPTH + 1; depth++) {
        int allowed = depth == TSW_BENCODE_MAX_DEPTH;
        TSW_CHECK(decodes_nested(depth, "l", "le") == allowed);
        TSW_CHECK(decodes_nested(depth, "l", "li0ee") == allowed);
        TSW_CHECK(decodes_nested(depth, "d1:a", "de") == allowed);
        TSW_CHECK(decodes_nested(depth, "d1:a", "d1:ai0ee") == allowed);
    }
}

static void check_lookup(void) {
    const char *text = "d1:ali1ei2ee1:bd1:ci3eee";
    tsw_bencode_document document = { nodes, 256, 0 };
    TSW_CHECK(tsw_bencode_decode((const uint8_t *)text, strlen(text), &document) == 0);
    long b = tsw_bencode_dict_find(&document, 0, "b");
    TSW_CHECK(b > 0 && nodes[b].type == TSW_BENCODE_DICT);
    long c = tsw_bencode_dict_find(&document, (size_t)b, "c");
    TSW_CHECK(c > 0 && nodes[c].integer == 3);
    long a = tsw_bencode_dict_find(&document, 0, "a");
    long second = tsw_bencode_child(&document, (size_t)a, 1);
    TSW_CHECK(second > 0 && nodes[second].integer == 2);
    TSW_CHECK(tsw_bencode_dict_find(&document, 0, "z") == -1);
}

static void check_writer(void) {
    tsw_byte_buffer output;
    tsw_byte_buffer_init(&output);
    tsw_bencode_writer writer;
    tsw_bencode_writer_init(&writer, &output);
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "a");
    tsw_bencode_write_integer(&writer, -5);
    tsw_bencode_write_key(&writer, "ab");
    tsw_bencode_begin_list(&writer);
    tsw_bencode_write_text(&writer, "x");
    tsw_bencode_end(&writer);
    tsw_bencode_end(&writer);
    TSW_CHECK(tsw_bencode_writer_status(&writer) == 0);
    TSW_CHECK(output.length == strlen("d1:ai-5e2:abl1:xee") && memcmp(output.bytes, "d1:ai-5e2:abl1:xee", output.length) == 0);
    tsw_byte_buffer_free(&output);

    tsw_bencode_writer_init(&writer, &output);
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "b");
    tsw_bencode_write_integer(&writer, 1);
    tsw_bencode_write_key(&writer, "a");
    tsw_bencode_write_integer(&writer, 2);
    tsw_bencode_end(&writer);
    TSW_CHECK(tsw_bencode_writer_status(&writer) == -1);
    tsw_byte_buffer_free(&output);
}

static void check_canonical_info_dict(void) {
    tsw_file_record record;
    memset(&record, 0, sizeof record);
    record.sha256[0] = 0xab;
    record.size = 5;
    memset(record.pieces_root, 0x11, 32);
    tsw_byte_buffer info;
    tsw_byte_buffer_init(&info);
    TSW_CHECK(tsw_file_record_encode_info_dict(&record, &info) == 0);
    tsw_bencode_document document = { nodes, 256, 0 };
    TSW_CHECK(tsw_bencode_decode(info.bytes, info.length, &document) == 0);
    long version = tsw_bencode_dict_find(&document, 0, "meta version");
    TSW_CHECK(version > 0 && nodes[version].integer == 2);
    long piece_length = tsw_bencode_dict_find(&document, 0, "piece length");
    TSW_CHECK(piece_length > 0 && nodes[piece_length].integer == TSW_CANONICAL_PIECE_LENGTH);
    long name = tsw_bencode_dict_find(&document, 0, "name");
    TSW_CHECK(name > 0 && nodes[name].string_length == 64 && memcmp(nodes[name].string, "ab00", 4) == 0);
    tsw_byte_buffer_free(&info);
}

int main(void) {
    check_accept_and_reject();
    check_depth_limit();
    check_lookup();
    check_writer();
    check_canonical_info_dict();
    return TSW_TEST_REPORT("test_bencode");
}
