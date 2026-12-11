/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file test_link_json.c
 * @brief Host tests for links (tswarm:f/m/k, magnet btmh; magnet formatting), the strict JSON parser and the Hugging Face readers.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/json/tsw_json.h"
#include "../../src/manifest/tsw_hf_listing.h"
#include "../../src/manifest/tsw_link.h"
#include "tsw_test_check.h"

#include <stdlib.h>
#include <string.h>

#define HEX64 "f47f71177f32bcd101b7573ec9171e6a57f4f4d31148d38e382306f42996874b"
#define HEX64B "0000000000000000000000000000000000000000000000000000000000000001"

static tsw_link link_value;

static void test_links(void) {
    TSW_CHECK(tsw_link_parse("tswarm:f/" HEX64 "?s=1503300328&r=" HEX64B "&w=https%3A%2F%2Fhf.co%2Fx&p=1.2.3.4:6881", &link_value) == 0);
    TSW_CHECK(link_value.kind == TSW_LINK_FILE && link_value.size == 1503300328ull && link_value.has_root);
    TSW_CHECK(link_value.hash[0] == 0xf4 && link_value.root[31] == 0x01);
    TSW_CHECK(link_value.web_count == 1 && strcmp(link_value.web[0], "https://hf.co/x") == 0);
    TSW_CHECK(link_value.peer_count == 1 && strcmp(link_value.peers[0], "1.2.3.4:6881") == 0);
    TSW_CHECK(tsw_link_parse("tswarm:f/" HEX64, &link_value) == 0 && !link_value.has_size);
    TSW_CHECK(tsw_link_parse("tswarm:m/" HEX64 "?s=1376&p=[::1]:7000", &link_value) == 0 && link_value.kind == TSW_LINK_MANIFEST);
    TSW_CHECK(tsw_link_parse("tswarm:k/" HEX64 "/qwen%2Dlatest", &link_value) == 0 && link_value.kind == TSW_LINK_PUBLISHER &&
              strcmp(link_value.name, "qwen-latest") == 0);
    TSW_CHECK(tsw_link_parse("magnet:?xt=urn:btmh:1220" HEX64 "&dn=Qwen3+0.6B%20model&xl=99&tr=udp%3A%2F%2Fx&x.pe=h:1", &link_value) == 0);
    TSW_CHECK(link_value.kind == TSW_LINK_MAGNET && link_value.size == 99 && link_value.peer_count == 1);

    static const char *const bad[] = {
        "", "tswarm:", "tswarm:x/" HEX64, "tswarm:f/" HEX64 "0", "tswarm:f/" HEX64 "?s=1&s=2", "tswarm:f/" HEX64 "?s=0",
        "tswarm:f/" HEX64 "?s=01", "tswarm:f/" HEX64 "?s=18446744073709551616", "tswarm:f/" HEX64 "?w=http://x",
        "tswarm:f/" HEX64 "?w=file:///etc/passwd", "tswarm:f/" HEX64 "?s=1&", "tswarm:f/" HEX64 "?=1", "tswarm:f/" HEX64 "?s",
        "tswarm:f/" HEX64 "?w=https://a%0Ab", "tswarm:f/" HEX64 "?w=https://a%2", "tswarm:m/" HEX64 "?r=" HEX64B,
        "tswarm:k/" HEX64 "/", "tswarm:k/" HEX64, "magnet:?xt=urn:btih:" HEX64, "magnet:?dn=x", "magnet:?xt=urn:btmh:1220" HEX64
        "&xt=urn:btmh:1220" HEX64, "http://example.com", "tswarm:f/zz" HEX64,
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        int parsed = tsw_link_parse(bad[i], &link_value) == 0;
        TSW_CHECK(!parsed);
        if (parsed) fprintf(stderr, "  accepted: %s\n", bad[i]);
    }
    char many[4096] = "tswarm:f/" HEX64 "?";
    for (int i = 0; i < 17; i++) strcat(many, i ? "&p=h:1" : "p=h:1");
    TSW_CHECK(tsw_link_parse(many, &link_value) != 0);        /* over 16 peers */

    uint8_t hash[32];
    memset(hash, 0x11, sizeof hash);
    char text[256];
    TSW_CHECK(tsw_link_format_manifest(hash, 42, text, sizeof text) == 0 && tsw_link_parse(text, &link_value) == 0 &&
              link_value.size == 42 && memcmp(link_value.hash, hash, 32) == 0);
    TSW_CHECK(tsw_link_format_file(hash, 7, hash, text, sizeof text) == 0 && tsw_link_parse(text, &link_value) == 0 &&
              link_value.has_root);
    TSW_CHECK(tsw_link_format_file(hash, 7, NULL, text, 20) != 0);
}

static int json_ok(const char *text) {
    tsw_json_node nodes[64];
    tsw_json_document document = { nodes, 64, 0 };
    return tsw_json_parse((const uint8_t *)text, strlen(text), &document) == 0;
}

/* tsw_link_format_magnet: our own parser reads back the infohash, size, web seeds and peers; the buffer is bounded. */
static void test_magnet_format(void) {
    uint8_t infohash[32];
    memset(infohash, 0xab, sizeof infohash);
    const char *webs[] = { "https://example.com/a?x=1&y=2" };
    const char *peers[] = { "10.0.0.7:6881", "[2001:db8::1]:6881" };
    char text[1024];
    TSW_CHECK(tsw_link_format_magnet(infohash, 4194305, "dir/a&b c", webs, 1, peers, 2, text, sizeof text) == 0);
    TSW_CHECK(strstr(text, "&dn=dir%2Fa%26b%20c&xl=4194305&ws=https%3A%2F%2Fexample.com%2Fa%3Fx%3D1%26y%3D2") != NULL);
    TSW_CHECK(strstr(text, "&x.pe=10.0.0.7:6881&x.pe=[2001:db8::1]:6881") != NULL);
    tsw_link link;
    TSW_CHECK(tsw_link_parse(text, &link) == 0 && link.kind == TSW_LINK_MAGNET && link.has_size && link.size == 4194305);
    TSW_CHECK(memcmp(link.hash, infohash, 32) == 0 && link.web_count == 1 && link.peer_count == 2);
    TSW_CHECK(strcmp(link.web[0], webs[0]) == 0 && strcmp(link.peers[1], peers[1]) == 0);
    TSW_CHECK(tsw_link_format_magnet(infohash, 1, NULL, NULL, 0, NULL, 0, text, sizeof text) == 0 && !strstr(text, "dn="));
    TSW_CHECK(tsw_link_format_magnet(infohash, 1, "name", webs, 1, NULL, 0, text, 120) == -1);   /* does not fit */
}

static void test_json(void) {
    static const char *const good[] = { "{}", "[]", " {\"a\": [1, -2.5e+3, true, false, null, \"x\"]} ", "0", "\"\\u00e9\\ud83d\\ude00\"",
                                        "{\"a\":{\"b\":{}}}", "-0", "1E5" };
    static const char *const bad[] = { "", "{", "[1,]", "{\"a\"}", "{\"a\":1,}", "01", "1.", ".5", "+1", "\"\x01\"", "\"\\x\"",
                                       "\"\\u12\"", "tru", "nul", "[1] 2", "{1:2}", "\"abc", "[\"a\" \"b\"]", "-", "1e" };
    for (size_t i = 0; i < sizeof good / sizeof good[0]; i++) TSW_CHECK(json_ok(good[i]));
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) TSW_CHECK(!json_ok(bad[i]));
    char deep[200];
    memset(deep, '[', 70);
    memset(deep + 70, ']', 70);
    deep[140] = '\0';
    tsw_json_node *nodes = malloc(200 * sizeof *nodes);
    tsw_json_document document = { nodes, 200, 0 };
    TSW_CHECK(tsw_json_parse((const uint8_t *)deep, 140, &document) != 0);   /* over the depth cap */
    document.node_capacity = 2;
    TSW_CHECK(tsw_json_parse((const uint8_t *)"[1,2,3]", 7, &document) != 0);   /* over the node cap */
    document.node_capacity = 200;
    const char *text = "{\"k\\u0065y\": \"v\\u00e9\", \"n\": 18446744073709551615, \"ctl\": \"a\\u0007\", \"lone\": \"\\udc00\"}";
    TSW_CHECK(tsw_json_parse((const uint8_t *)text, strlen(text), &document) == 0);
    char out[16];
    long value = tsw_json_object_find(&document, 0, "key");
    TSW_CHECK(tsw_json_string_copy(&document, value, out, sizeof out) == 3 && strcmp(out, "v\xc3\xa9") == 0);
    TSW_CHECK(tsw_json_string_copy(&document, value, out, 3) == -1);           /* does not fit */
    uint64_t number = 0;
    TSW_CHECK(tsw_json_unsigned(&document, tsw_json_object_find(&document, 0, "n"), &number) != 0);   /* 20 digits */
    TSW_CHECK(tsw_json_string_copy(&document, tsw_json_object_find(&document, 0, "ctl"), out, sizeof out) == -1);
    TSW_CHECK(tsw_json_string_copy(&document, tsw_json_object_find(&document, 0, "lone"), out, sizeof out) == -1);
    TSW_CHECK(tsw_json_object_find(&document, 0, "missing") == -1);
    free(nodes);
}

static int info(const char *json, tsw_hf_listing *listing) {
    char error[256];
    tsw_hf_listing_init(listing);
    return tsw_hf_parse_model_info((const uint8_t *)json, strlen(json), listing, error, sizeof error);
}

static void test_hf(void) {
    tsw_hf_listing listing;
    const char *open_repo = "{\"sha\":\"c1899de289a04d12100db370d81485cdf75e47ca\",\"gated\":false,\"private\":false,"
                            "\"tags\":[\"x\",\"license:apache-2.0\"]}";
    TSW_CHECK(info(open_repo, &listing) == 0 && !listing.gated && strcmp(listing.licence_spdx, "Apache-2.0") == 0);
    TSW_CHECK(info("{\"sha\":\"c1899de289a04d12100db370d81485cdf75e47ca\",\"gated\":\"manual\",\"cardData\":{\"license\":\"other\"}}",
                   &listing) == 0 && listing.gated && strcmp(listing.licence_spdx, "LicenseRef-hf-other") == 0);
    TSW_CHECK(info("{\"sha\":\"c1899de289a04d12100db370d81485cdf75e47ca\",\"gated\":\"auto\",\"cardData\":{\"license\":[\"MIT\"]}}",
                   &listing) == 0 && listing.gated && strcmp(listing.licence_spdx, "MIT") == 0);
    TSW_CHECK(info("{\"sha\":\"c1899de289a04d12100db370d81485cdf75e47ca\",\"private\":true}", &listing) == 0 &&
              listing.is_private && listing.licence_spdx[0] == '\0');
    TSW_CHECK(info("{\"sha\":\"C1899DE289A04D12100DB370D81485CDF75E47CA\"}", &listing) != 0);
    TSW_CHECK(info("{\"sha\":\"c1899de\"}", &listing) != 0);
    TSW_CHECK(info("{\"sha\":\"c1899de289a04d12100db370d81485cdf75e47ca\",\"tags\":[\"license:a b\"]}", &listing) == 0 &&
              listing.licence_spdx[0] == '\0');

    const char *tree = "[{\"type\":\"directory\",\"path\":\"sub\"},{\"type\":\"file\",\"oid\":\"aa\",\"size\":726,\"path\":\"config.json\"},"
                       "{\"type\":\"file\",\"size\":1503300328,\"lfs\":{\"oid\":\"" HEX64 "\",\"size\":1503300328},\"path\":\"sub/m.safetensors\"}]";
    char error[256];
    tsw_hf_listing_init(&listing);
    TSW_CHECK(tsw_hf_parse_tree((const uint8_t *)tree, strlen(tree), &listing, error, sizeof error) == 0);
    TSW_CHECK(listing.file_count == 2 && !listing.files[0].is_lfs && listing.files[1].is_lfs && listing.files[1].sha256[0] == 0xf4);
    const char *mismatch = "[{\"type\":\"file\",\"size\":5,\"lfs\":{\"oid\":\"" HEX64 "\",\"size\":6},\"path\":\"m.gguf\"}]";
    TSW_CHECK(tsw_hf_parse_tree((const uint8_t *)mismatch, strlen(mismatch), &listing, error, sizeof error) != 0);
    tsw_hf_listing_free(&listing);

    char url[512];
    const char *headers = "HTTP/2 200\r\nLink: <https://h/p1>; rel=\"prev\", <https://h/p3>; rel=\"next\"\r\n\r\n";
    TSW_CHECK(tsw_hf_next_page(headers, strlen(headers), url, sizeof url) == 1 && strcmp(url, "https://h/p3") == 0);
    const char *last = "HTTP/2 200\r\nlink: <https://h/p1>; rel=\"prev\"\r\n\r\n";
    TSW_CHECK(tsw_hf_next_page(last, strlen(last), url, sizeof url) == 0);
    const char *plain = "HTTP/2 200\r\nLink: <http://h/p2>; rel=\"next\"\r\n";
    TSW_CHECK(tsw_hf_next_page(plain, strlen(plain), url, sizeof url) == -1);
}

int main(void) {
    test_links();
    test_json();
    test_magnet_format();
    test_hf();
    return TSW_TEST_REPORT("test_link_json");
}
