/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_control_request.c
 * @brief Implementation of the strict HTTP/1.1 request parser.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_control_request.h"

#include <string.h>
#include <strings.h>

/* RFC 9110 token characters. */
static int is_token_char(uint8_t c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || (c && strchr("!#$%&'*+-.^_`|~", c));
}

/* @return the offset of "\r\n\r\n" + 4, 0 when not yet present, or -1 when a bare LF or CR appears first. */
static long find_head_end(const uint8_t *bytes, size_t length) {
    for (size_t i = 0; i < length; i++) {
        if (bytes[i] == '\n' && (i == 0 || bytes[i - 1] != '\r')) return -1;
        if (bytes[i] == '\r' && i + 1 < length && bytes[i + 1] != '\n') return -1;
        if (i >= 3 && memcmp(bytes + i - 3, "\r\n\r\n", 4) == 0) return (long)(i + 1);
    }
    return 0;
}

static int parse_request_line(const uint8_t *line, size_t length, tsw_control_request *request) {
    const uint8_t *space = memchr(line, ' ', length);
    if (!space) return 400;
    size_t method_length = (size_t)(space - line);
    if (method_length == 3 && memcmp(line, "GET", 3) == 0) request->method = TSW_CONTROL_GET;
    else if (method_length == 4 && memcmp(line, "POST", 4) == 0) request->method = TSW_CONTROL_POST;
    else if (method_length == 7 && memcmp(line, "OPTIONS", 7) == 0) request->method = TSW_CONTROL_OPTIONS;
    else return method_length > 0 && method_length <= 16 ? 405 : 400;
    const uint8_t *target = space + 1;
    const uint8_t *end = line + length;
    const uint8_t *second = memchr(target, ' ', (size_t)(end - target));
    if (!second || second == target || target[0] != '/') return 400;
    size_t target_length = (size_t)(second - target);
    if (target_length > TSW_CONTROL_REQUEST_MAX_TARGET) return 414;
    for (size_t i = 0; i < target_length; i++)
        if (target[i] <= 0x20 || target[i] >= 0x7f) return 400;
    memcpy(request->target, target, target_length);
    request->target[target_length] = '\0';
    size_t version_length = (size_t)(end - second - 1);
    if (version_length != 8 || memcmp(second + 1, "HTTP/1.", 7) != 0) return 400;
    return second[8] == '1' ? 0 : 505;
}

/* Copies a kept header's value; a second copy of the same header is refused. */
static int keep_value(char *out, int *present, const uint8_t *value, size_t length) {
    if (*present || length > TSW_CONTROL_REQUEST_MAX_VALUE) return 400;
    memcpy(out, value, length);
    out[length] = '\0';
    *present = 1;
    return 0;
}

static int parse_content_length(const uint8_t *value, size_t length, tsw_control_request *request, int *seen) {
    if (*seen || length == 0 || length > 7) return 400;
    uint64_t number = 0;
    for (size_t i = 0; i < length; i++) {
        if (value[i] < '0' || value[i] > '9') return 400;
        number = number * 10 + (uint64_t)(value[i] - '0');
    }
    *seen = 1;
    request->content_length = number;
    return number > TSW_CONTROL_REQUEST_MAX_BODY ? 413 : 0;
}

static int parse_header(const uint8_t *line, size_t length, tsw_control_request *request, int *seen_length) {
    const uint8_t *colon = memchr(line, ':', length);
    if (!colon || colon == line) return 400;
    size_t name_length = (size_t)(colon - line);
    for (size_t i = 0; i < name_length; i++)
        if (!is_token_char(line[i])) return 400;
    const uint8_t *value = colon + 1, *end = line + length;
    for (const uint8_t *c = value; c < end; c++)
        if ((*c < 0x20 && *c != '\t') || *c == 0x7f) return 400;
    while (value < end && (*value == ' ' || *value == '\t')) value++;
    while (end > value && (end[-1] == ' ' || end[-1] == '\t')) end--;
    size_t value_length = (size_t)(end - value);
#define NAME_IS(text) (name_length == sizeof(text) - 1 && strncasecmp((const char *)line, text, name_length) == 0)
    if (NAME_IS("Transfer-Encoding")) return 501;
    if (NAME_IS("Content-Length")) return parse_content_length(value, value_length, request, seen_length);
    if (NAME_IS("Host")) return keep_value(request->host, &request->has_host, value, value_length);
    if (NAME_IS("Authorization")) return keep_value(request->authorization, &request->has_authorization, value, value_length);
    if (NAME_IS("Origin")) return keep_value(request->origin, &request->has_origin, value, value_length);
    if (NAME_IS("Content-Type")) return keep_value(request->content_type, &request->has_content_type, value, value_length);
    if (NAME_IS("Sec-Fetch-Site")) return keep_value(request->sec_fetch_site, &request->has_sec_fetch_site, value, value_length);
#undef NAME_IS
    return 0;
}

int tsw_control_request_parse(const uint8_t *bytes, size_t length, tsw_control_request *request) {
    memset(request, 0, sizeof *request);
    long head_end = find_head_end(bytes, length < TSW_CONTROL_REQUEST_MAX_HEAD ? length : TSW_CONTROL_REQUEST_MAX_HEAD);
    if (head_end < 0) return 400;
    if (head_end == 0) return length >= TSW_CONTROL_REQUEST_MAX_HEAD ? 431 : 0;
    const uint8_t *line = bytes, *head_stop = bytes + head_end - 2;   /* the blank line's CRLF */
    int headers = 0, seen_length = 0, status = 0;
    for (int first = 1; line < head_stop; first = 0) {
        const uint8_t *eol = line;
        while (eol + 1 < head_stop + 2 && !(eol[0] == '\r' && eol[1] == '\n')) eol++;
        size_t line_length = (size_t)(eol - line);
        if (first) status = parse_request_line(line, line_length, request);
        else if (++headers > TSW_CONTROL_REQUEST_MAX_HEADERS) status = 431;
        else if (line_length > 0 && (line[0] == ' ' || line[0] == '\t')) status = 400;   /* obsolete line folding */
        else status = parse_header(line, line_length, request, &seen_length);
        if (status != 0) return status;
        line = eol + 2;
    }
    if (!request->has_host) return 400;
    request->head_length = (size_t)head_end;
    if (length - request->head_length < request->content_length) return 0;
    request->body = bytes + request->head_length;
    return 1;
}
