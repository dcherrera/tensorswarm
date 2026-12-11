/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file test_control.c
 * @brief Unit tests of the control API's request parser (caps, smuggling shapes, line endings), the browser and token
 *        checks (spec §18.4: CSRF, DNS rebinding, missing token), the token file, and the JSON writer.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_test_check.h"
#include "../../src/control/tsw_control_auth.h"
#include "../../src/control/tsw_control_request.h"
#include "../../src/json/tsw_json.h"
#include "../../src/json/tsw_json_writer.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define TOKEN "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

static int parse_text(const char *text, tsw_control_request *request) {
    return tsw_control_request_parse((const uint8_t *)text, strlen(text), request);
}

static void test_parser_accepts(void) {
    tsw_control_request request;
    TSW_CHECK(parse_text("GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:6880\r\nX-Other: a\r\n\r\n", &request) == 1);
    TSW_CHECK(request.method == TSW_CONTROL_GET && strcmp(request.target, "/api/status") == 0);
    TSW_CHECK(request.has_host && strcmp(request.host, "127.0.0.1:6880") == 0);
    TSW_CHECK(parse_text("GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:6880\r\n", &request) == 0);   /* more to come */
    const char *post = "POST /api/downloads HTTP/1.1\r\nhost:  127.0.0.1:6880 \r\nContent-Length: 4\r\n\r\n{}";
    TSW_CHECK(parse_text(post, &request) == 0);                                                       /* body short */
    const char *whole = "POST /api/downloads HTTP/1.1\r\nhost:  127.0.0.1:6880 \r\nContent-Length: 4\r\n\r\n{}{}";
    TSW_CHECK(parse_text(whole, &request) == 1);
    TSW_CHECK(strcmp(request.host, "127.0.0.1:6880") == 0 && request.content_length == 4);
    TSW_CHECK(request.body && memcmp(request.body, "{}{}", 4) == 0);
}

static void test_parser_refuses(void) {
    tsw_control_request request;
    TSW_CHECK(parse_text("GET / HTTP/1.1\r\n\r\n", &request) == 400);                                  /* no Host */
    TSW_CHECK(parse_text("GET / HTTP/1.1\r\nHost: a:1\r\nHost: b:1\r\n\r\n", &request) == 400);
    TSW_CHECK(parse_text("GET / HTTP/1.1\r\nHost: a:1\r\nAuthorization: x\r\nAuthorization: y\r\n\r\n", &request) == 400);
    TSW_CHECK(parse_text("POST / HTTP/1.1\r\nHost: a:1\r\nTransfer-Encoding: chunked\r\n\r\n", &request) == 501);
    TSW_CHECK(parse_text("POST / HTTP/1.1\r\nHost: a:1\r\nContent-Length: 70000\r\n\r\n", &request) == 413);
    TSW_CHECK(parse_text("POST / HTTP/1.1\r\nHost: a:1\r\nContent-Length: -1\r\n\r\n", &request) == 400);
    TSW_CHECK(parse_text("POST / HTTP/1.1\r\nHost: a:1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx", &request) == 400);
    TSW_CHECK(parse_text("GET / HTTP/1.1\nHost: a:1\n\n", &request) == 400);                           /* bare LF */
    TSW_CHECK(parse_text("GET / HTTP/1.1\r\nHost: a:1\rX: y\r\n\r\n", &request) == 400);                /* bare CR */
    TSW_CHECK(parse_text("GET / HTTP/1.1\r\nHost: a:1\r\n folded\r\n\r\n", &request) == 400);
    TSW_CHECK(parse_text("GET / HTTP/1.1\r\nHo st: a:1\r\n\r\n", &request) == 400);
    TSW_CHECK(parse_text("GET / HTTP/1.1\r\nHost: a\x01:1\r\n\r\n", &request) == 400);
    TSW_CHECK(parse_text("GET http://evil/ HTTP/1.1\r\nHost: a:1\r\n\r\n", &request) == 400);          /* absolute form */
    TSW_CHECK(parse_text("DELETE / HTTP/1.1\r\nHost: a:1\r\n\r\n", &request) == 405);
    TSW_CHECK(parse_text("GET / HTTP/1.0\r\nHost: a:1\r\n\r\n", &request) == 505);
    TSW_CHECK(parse_text("GET / HTTP/2.0\r\nHost: a:1\r\n\r\n", &request) == 400);
    TSW_CHECK(parse_text("GET  / HTTP/1.1\r\nHost: a:1\r\n\r\n", &request) == 400);

    char *big = malloc(TSW_CONTROL_REQUEST_MAX_HEAD + 64);
    int length = snprintf(big, 64, "GET / HTTP/1.1\r\nHost: a:1\r\nX: ");
    memset(big + length, 'a', TSW_CONTROL_REQUEST_MAX_HEAD);
    TSW_CHECK(tsw_control_request_parse((uint8_t *)big, (size_t)length + TSW_CONTROL_REQUEST_MAX_HEAD, &request) == 431);
    length = snprintf(big, 64, "GET /");
    memset(big + length, 'a', TSW_CONTROL_REQUEST_MAX_TARGET);
    length += TSW_CONTROL_REQUEST_MAX_TARGET;
    length += snprintf(big + length, 64, " HTTP/1.1\r\nHost: a:1\r\n\r\n");
    TSW_CHECK(tsw_control_request_parse((uint8_t *)big, (size_t)length, &request) == 414);
    length = snprintf(big, 64, "GET / HTTP/1.1\r\nHost: ");
    memset(big + length, 'h', TSW_CONTROL_REQUEST_MAX_VALUE + 1);
    length += TSW_CONTROL_REQUEST_MAX_VALUE + 1;
    length += snprintf(big + length, 64, "\r\n\r\n");
    TSW_CHECK(tsw_control_request_parse((uint8_t *)big, (size_t)length, &request) == 400);           /* kept value too long */
    length = snprintf(big, 64, "GET / HTTP/1.1\r\nHost: a:1\r\n");
    for (int i = 0; i < TSW_CONTROL_REQUEST_MAX_HEADERS; i++) length += snprintf(big + length, 16, "X%d: y\r\n", i % 10);
    length += snprintf(big + length, 8, "\r\n");
    TSW_CHECK(tsw_control_request_parse((uint8_t *)big, (size_t)length, &request) == 431);           /* 65 headers */
    free(big);
}

static tsw_control_request request_with(const char *headers, const char *method) {
    char text[2048];
    snprintf(text, sizeof text, "%s /api/status HTTP/1.1\r\n%s\r\n", method, headers);
    tsw_control_request request;
    int parsed = parse_text(text, &request);
    TSW_CHECK(parsed == 1);
    return request;
}

#define HOST  "Host: 127.0.0.1:6880\r\n"
#define BEARER "Authorization: Bearer " TOKEN "\r\n"

static tsw_control_verdict verdict(const char *headers, const char *method, int loopback) {
    tsw_control_policy policy = { 6880, NULL, TOKEN };
    tsw_control_request request = request_with(headers, method);
    return tsw_control_check_api(&policy, &request, loopback);
}

static void test_checks(void) {
    TSW_CHECK(verdict(HOST BEARER, "GET", 1) == TSW_CONTROL_ALLOWED);
    TSW_CHECK(verdict("Host: LOCALHOST:6880\r\n" BEARER, "GET", 1) == TSW_CONTROL_ALLOWED);
    TSW_CHECK(verdict("Host: [::1]:6880\r\n" BEARER, "GET", 1) == TSW_CONTROL_ALLOWED);
    TSW_CHECK(verdict(HOST BEARER, "GET", 0) == TSW_CONTROL_BAD_PEER);
    TSW_CHECK(verdict("Host: evil.example:6880\r\n" BEARER, "GET", 1) == TSW_CONTROL_BAD_HOST);
    TSW_CHECK(verdict("Host: 127.0.0.1\r\n" BEARER, "GET", 1) == TSW_CONTROL_BAD_HOST);
    TSW_CHECK(verdict("Host: 127.0.0.1:68800\r\n" BEARER, "GET", 1) == TSW_CONTROL_BAD_HOST);
    TSW_CHECK(verdict(HOST BEARER "Origin: http://127.0.0.1:6880\r\n", "GET", 1) == TSW_CONTROL_ALLOWED);
    TSW_CHECK(verdict(HOST BEARER "Origin: http://evil.example\r\n", "GET", 1) == TSW_CONTROL_CROSS_SITE);
    TSW_CHECK(verdict(HOST BEARER "Origin: http://127.0.0.1:6880.evil.example\r\n", "GET", 1) == TSW_CONTROL_CROSS_SITE);
    TSW_CHECK(verdict(HOST BEARER "Origin: https://127.0.0.1:6880\r\n", "GET", 1) == TSW_CONTROL_CROSS_SITE);
    TSW_CHECK(verdict(HOST BEARER "Origin: null\r\n", "GET", 1) == TSW_CONTROL_CROSS_SITE);
    TSW_CHECK(verdict(HOST BEARER "Sec-Fetch-Site: cross-site\r\n", "GET", 1) == TSW_CONTROL_CROSS_SITE);
    TSW_CHECK(verdict(HOST BEARER "Sec-Fetch-Site: same-site\r\n", "GET", 1) == TSW_CONTROL_CROSS_SITE);
    TSW_CHECK(verdict(HOST BEARER "Sec-Fetch-Site: same-origin\r\n", "GET", 1) == TSW_CONTROL_ALLOWED);
    TSW_CHECK(verdict(HOST, "GET", 1) == TSW_CONTROL_NO_TOKEN);
    TSW_CHECK(verdict(HOST "Authorization: bearer " TOKEN "\r\n", "GET", 1) == TSW_CONTROL_NO_TOKEN);
    TSW_CHECK(verdict(HOST "Authorization: Bearer " TOKEN "0\r\n", "GET", 1) == TSW_CONTROL_NO_TOKEN);
    TSW_CHECK(verdict(HOST "Authorization: Bearer 00112233445566778899aabbccddeeff00112233445566778899aabbccddeefe\r\n", "GET", 1) ==
              TSW_CONTROL_NO_TOKEN);
    TSW_CHECK(verdict(HOST "Authorization: Bearer " TOKEN "\r\n", "POST", 1) == TSW_CONTROL_NOT_JSON);
    TSW_CHECK(verdict(HOST BEARER "Content-Type: text/plain\r\n", "POST", 1) == TSW_CONTROL_NOT_JSON);
    TSW_CHECK(verdict(HOST BEARER "Content-Type: application/jsonx\r\n", "POST", 1) == TSW_CONTROL_NOT_JSON);
    TSW_CHECK(verdict(HOST BEARER "Content-Type: application/json; charset=utf-8\r\n", "POST", 1) == TSW_CONTROL_ALLOWED);
    TSW_CHECK(tsw_control_verdict_status(TSW_CONTROL_NO_TOKEN) == 401 && tsw_control_verdict_status(TSW_CONTROL_BAD_HOST) == 403);

    tsw_control_policy lan = { 6880, "10.0.0.5", TOKEN };
    tsw_control_request request = request_with("Host: 10.0.0.5:6880\r\n" BEARER, "GET");
    TSW_CHECK(tsw_control_check_api(&lan, &request, 0) == TSW_CONTROL_ALLOWED);
    request = request_with("Host: 10.0.0.6:6880\r\n" BEARER, "GET");
    TSW_CHECK(tsw_control_check_api(&lan, &request, 0) == TSW_CONTROL_BAD_HOST);
    request = request_with("Host: evil.example:6880\r\n", "GET");
    TSW_CHECK(tsw_control_check_static(&lan, &request, 1) == TSW_CONTROL_BAD_HOST);
}

static void test_loopback(void) {
    struct sockaddr_in v4 = { .sin_family = AF_INET };
    struct sockaddr_in6 v6 = { .sin6_family = AF_INET6 };
    const char *yes4[] = { "127.0.0.1", "127.5.5.5" }, *no4[] = { "10.0.0.1", "128.0.0.1" };
    const char *yes6[] = { "::1", "::ffff:127.0.0.1" }, *no6[] = { "fe80::1", "::ffff:10.0.0.1", "::2" };
    for (int i = 0; i < 2; i++) {
        inet_pton(AF_INET, yes4[i], &v4.sin_addr);
        TSW_CHECK(tsw_control_peer_is_loopback((struct sockaddr *)&v4));
        inet_pton(AF_INET, no4[i], &v4.sin_addr);
        TSW_CHECK(!tsw_control_peer_is_loopback((struct sockaddr *)&v4));
        inet_pton(AF_INET6, yes6[i], &v6.sin6_addr);
        TSW_CHECK(tsw_control_peer_is_loopback((struct sockaddr *)&v6));
    }
    for (int i = 0; i < 3; i++) {
        inet_pton(AF_INET6, no6[i], &v6.sin6_addr);
        TSW_CHECK(!tsw_control_peer_is_loopback((struct sockaddr *)&v6));
    }
}

static void test_token_file(const char *work) {
    char dir[1024], path[1100], link[1100], token[TSW_CONTROL_TOKEN_HEX + 1], again[TSW_CONTROL_TOKEN_HEX + 1];
    snprintf(dir, sizeof dir, "%s/test_control_work", work);
    mkdir(dir, 0700);
    snprintf(path, sizeof path, "%s/token", dir);
    unlink(path);
    TSW_CHECK(tsw_control_token_load_or_create(path, token) == 0 && strlen(token) == TSW_CONTROL_TOKEN_HEX);
    struct stat status;
    TSW_CHECK(stat(path, &status) == 0 && (status.st_mode & 0777) == 0600);
    TSW_CHECK(tsw_control_token_load_or_create(path, again) == 0 && strcmp(token, again) == 0);
    chmod(path, 0640);
    TSW_CHECK(tsw_control_token_load_or_create(path, again) != 0);                      /* group-readable */
    chmod(path, 0600);
    snprintf(link, sizeof link, "%s/token_link", dir);
    unlink(link);
    TSW_CHECK(symlink(path, link) == 0 && tsw_control_token_load_or_create(link, again) != 0);
    FILE *file = fopen(path, "w");
    fputs("not a token\n", file);
    fclose(file);
    TSW_CHECK(tsw_control_token_load_or_create(path, again) != 0);
    unlink(path);
    unlink(link);
}

static void test_json_writer(void) {
    tsw_byte_buffer out;
    tsw_byte_buffer_init(&out);
    tsw_json_writer writer;
    tsw_json_writer_init(&writer, &out);
    tsw_json_begin_object(&writer);
    tsw_json_key(&writer, "name");
    tsw_json_string(&writer, "a \"quoted\" \\ name");
    tsw_json_key(&writer, "list");
    tsw_json_begin_array(&writer);
    tsw_json_uint(&writer, 4503599627370497ull);
    tsw_json_bool(&writer, 1);
    tsw_json_null(&writer);
    tsw_json_string(&writer, "line\nbreak\x01");
    tsw_json_end(&writer);
    tsw_json_end(&writer);
    TSW_CHECK(tsw_json_writer_status(&writer) == 0);
    tsw_json_node nodes[32];
    tsw_json_document document = { nodes, 32, 0 };
    TSW_CHECK(tsw_json_parse(out.bytes, out.length, &document) == 0);
    char text[64];
    long name = tsw_json_object_find(&document, 0, "name");
    TSW_CHECK(tsw_json_string_copy(&document, name, text, sizeof text) > 0 && strcmp(text, "a \"quoted\" \\ name") == 0);
    uint64_t number = 0;
    long list = tsw_json_object_find(&document, 0, "list");
    TSW_CHECK(tsw_json_unsigned(&document, tsw_json_child(&document, (size_t)list, 0), &number) == 0 && number == 4503599627370497ull);
    tsw_byte_buffer_append(&out, "", 1);
    TSW_CHECK(strstr((const char *)out.bytes, "line\\u000abreak\\u0001") != NULL);
    tsw_byte_buffer_free(&out);

    tsw_byte_buffer_init(&out);                       /* misuse is caught, not written as broken JSON */
    tsw_json_writer_init(&writer, &out);
    tsw_json_begin_object(&writer);
    tsw_json_uint(&writer, 1);                        /* a value with no key */
    tsw_json_end(&writer);
    TSW_CHECK(tsw_json_writer_status(&writer) != 0);
    tsw_json_writer_init(&writer, &out);
    tsw_json_begin_array(&writer);
    TSW_CHECK(tsw_json_writer_status(&writer) != 0);  /* unclosed */
    tsw_json_writer_init(&writer, &out);
    tsw_json_end(&writer);
    TSW_CHECK(tsw_json_writer_status(&writer) != 0);  /* nothing to close */
    tsw_byte_buffer_free(&out);
}

int main(int argc, char **argv) {
    test_parser_accepts();
    test_parser_refuses();
    test_checks();
    test_loopback();
    test_token_file(argc > 1 ? argv[1] : "build");
    test_json_writer();
    return TSW_TEST_REPORT("test_control");
}
