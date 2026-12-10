/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_http_client.c
 * @brief Implementation of the LAN HTTP client and its response parser.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_http_client.h"
#include "tsw_clock.h"
#include "tsw_tcp_socket.h"

#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int lower(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }

/* Case-insensitive prefix match of name (with its colon) at a header line start. */
static int header_is(const uint8_t *line, size_t length, const char *name) {
    size_t name_length = strlen(name);
    if (length < name_length) return 0;
    for (size_t i = 0; i < name_length; i++) if (lower(line[i]) != lower((unsigned char)name[i])) return 0;
    return 1;
}

/* Decimal or hex number of at most 9 digits. @return value, or -1. */
static long parse_number(const uint8_t *at, size_t length, int base) {
    long value = 0;
    size_t digits = 0;
    while (length > 0 && (*at == ' ' || *at == '\t')) at++, length--;
    for (; length > 0 && digits < 10; at++, length--, digits++) {
        int c = lower(*at), digit = c >= '0' && c <= '9' ? c - '0' : base == 16 && c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
        if (digit < 0) break;
        value = value * base + digit;
    }
    if (digits == 0 || digits > 9) return -1;
    while (length > 0 && (*at == ' ' || *at == '\t')) at++, length--;
    return length == 0 || (base == 16 && *at == ';') ? value : -1;   /* chunk extensions after ';' are ignored */
}

static const uint8_t *find_crlf(const uint8_t *from, const uint8_t *end) {
    for (const uint8_t *at = from; at + 1 < end; at++) if (at[0] == '\r' && at[1] == '\n') return at;
    return NULL;
}

/* Decodes a chunked body. @return 1 complete, 0 need more, -1 malformed. */
static int decode_chunked(const uint8_t *at, const uint8_t *end, tsw_byte_buffer *body) {
    for (;;) {
        const uint8_t *line_end = find_crlf(at, end);
        if (!line_end) return (size_t)(end - at) > 64 ? -1 : 0;
        long size = parse_number(at, (size_t)(line_end - at), 16);
        if (size < 0 || body->length + (size_t)size > TSW_HTTP_MAX_RESPONSE) return -1;
        at = line_end + 2;
        if (size == 0) return find_crlf(at, end) ? 1 : 0;   /* trailers are ignored; the final CRLF ends the body */
        if ((size_t)(end - at) < (size_t)size + 2) return 0;
        if (at[size] != '\r' || at[size + 1] != '\n') return -1;
        tsw_byte_buffer_append(body, at, (size_t)size);
        if (body->out_of_memory) return -1;
        at += size + 2;
    }
}

int tsw_http_parse_response(const uint8_t *bytes, size_t length, int closed, int *status, tsw_byte_buffer *body) {
    body->length = 0;
    if (length > TSW_HTTP_MAX_RESPONSE + TSW_HTTP_MAX_HEADERS) return -1;
    const uint8_t *end = bytes + length, *line_end = find_crlf(bytes, end);
    if (!line_end) return length > TSW_HTTP_MAX_HEADERS ? -1 : (closed ? -1 : 0);
    if (line_end - bytes < 12 || memcmp(bytes, "HTTP/1.", 7) != 0 || bytes[8] != ' ') return -1;
    long code = parse_number(bytes + 9, 3, 10);
    if (code < 100 || code > 599 || (line_end - bytes > 12 && bytes[12] != ' ')) return -1;
    long content_length = -1;
    int chunked = 0;
    const uint8_t *at = line_end + 2;
    for (;;) {
        line_end = find_crlf(at, end);
        if (!line_end) return (size_t)(end - bytes) > TSW_HTTP_MAX_HEADERS ? -1 : (closed ? -1 : 0);
        if ((size_t)(line_end - bytes) > TSW_HTTP_MAX_HEADERS) return -1;
        size_t line_length = (size_t)(line_end - at);
        if (line_length == 0) break;
        if (header_is(at, line_length, "content-length:")) {
            content_length = parse_number(at + 15, line_length - 15, 10);
            if (content_length < 0 || content_length > TSW_HTTP_MAX_RESPONSE) return -1;
        } else if (header_is(at, line_length, "transfer-encoding:")) {
            chunked = line_length >= 25 && header_is(at + line_length - 7, 7, "chunked");
            if (!chunked) return -1;   /* no other coding is accepted */
        }
        at = line_end + 2;
    }
    at = line_end + 2;
    *status = (int)code;
    if (chunked) return decode_chunked(at, end, body);
    size_t available = (size_t)(end - at);
    if (content_length >= 0) {
        if (available < (size_t)content_length) return closed ? -1 : 0;
        available = (size_t)content_length;
    } else if (!closed) {
        return available > TSW_HTTP_MAX_RESPONSE ? -1 : 0;
    }
    if (available > TSW_HTTP_MAX_RESPONSE) return -1;
    tsw_byte_buffer_append(body, at, available);
    return body->out_of_memory ? -1 : 1;
}

int tsw_http_request(const char *host, uint16_t port, const char *method, const char *path, const char *extra_headers,
                     const char *body, int timeout_ms, int *status, tsw_byte_buffer *response_body) {
    tsw_byte_buffer request, response;
    tsw_byte_buffer_init(&request);
    tsw_byte_buffer_init(&response);
    char head[1024];
    int head_length = snprintf(head, sizeof head, "%s %s HTTP/1.1\r\nHost: %s:%u\r\nConnection: close\r\nContent-Length: %zu\r\n",
                               method, path, host, port, body ? strlen(body) : 0);
    int64_t deadline = tsw_clock_ms() + timeout_ms;
    int fd = head_length > 0 && (size_t)head_length < sizeof head ? tsw_tcp_connect(host, port, timeout_ms) : -1;
    int result = fd < 0 ? -1 : 0;
    if (result == 0) {
        tsw_byte_buffer_append(&request, head, (size_t)head_length);
        if (extra_headers) tsw_byte_buffer_append(&request, extra_headers, strlen(extra_headers));
        tsw_byte_buffer_append(&request, "\r\n", 2);
        if (body) tsw_byte_buffer_append(&request, body, strlen(body));
        result = request.out_of_memory ? -1 : tsw_tcp_send_all(fd, request.bytes, request.length, timeout_ms);
    }
    for (int parsed = 0; result == 0 && parsed == 0; ) {
        uint8_t chunk[4096];
        struct pollfd watch = { fd, POLLIN, 0 };
        int64_t left = deadline - tsw_clock_ms();
        ssize_t got = left > 0 && poll(&watch, 1, (int)left) > 0 ? recv(fd, chunk, sizeof chunk, 0) : -1;
        if (got < 0) result = -1;
        else if (got > 0) tsw_byte_buffer_append(&response, chunk, (size_t)got);
        if (result == 0) parsed = response.out_of_memory ? -1 : tsw_http_parse_response(response.bytes, response.length, got == 0, status, response_body);
        if (parsed < 0 || (parsed == 0 && got == 0)) result = -1;   /* closed before the response was whole */
    }
    if (fd >= 0) close(fd);
    tsw_byte_buffer_free(&request);
    tsw_byte_buffer_free(&response);
    return result;
}
