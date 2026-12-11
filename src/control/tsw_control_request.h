/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_control_request.h
 * @brief Strict HTTP/1.1 request parser for the control API (spec §14.1): request line, headers with CRLF endings,
 *        Content-Length bodies only (Transfer-Encoding refused), fixed caps on the head, header count, target and body.
 *        Keeps the headers the API checks (Host, Authorization, Origin, Content-Type, Sec-Fetch-Site); a repeated one
 *        of those is refused, since two Host headers are a classic request-smuggling and rebinding trick.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_CONTROL_REQUEST_H
#define TSW_CONTROL_REQUEST_H

#include <stddef.h>
#include <stdint.h>

#define TSW_CONTROL_REQUEST_MAX_HEAD    8192
#define TSW_CONTROL_REQUEST_MAX_HEADERS 64
#define TSW_CONTROL_REQUEST_MAX_BODY    (64 * 1024)
#define TSW_CONTROL_REQUEST_MAX_TARGET  1024
#define TSW_CONTROL_REQUEST_MAX_VALUE   512

typedef enum { TSW_CONTROL_GET, TSW_CONTROL_POST, TSW_CONTROL_OPTIONS } tsw_control_method;

typedef struct {
    tsw_control_method method;
    char            target[TSW_CONTROL_REQUEST_MAX_TARGET + 1];
    char            host[TSW_CONTROL_REQUEST_MAX_VALUE + 1];
    char            authorization[TSW_CONTROL_REQUEST_MAX_VALUE + 1];
    char            origin[TSW_CONTROL_REQUEST_MAX_VALUE + 1];
    char            content_type[TSW_CONTROL_REQUEST_MAX_VALUE + 1];
    char            sec_fetch_site[TSW_CONTROL_REQUEST_MAX_VALUE + 1];
    int             has_host, has_authorization, has_origin, has_content_type, has_sec_fetch_site;
    uint64_t        content_length;
    size_t          head_length;     /* bytes up to and including the blank line */
    const uint8_t  *body;            /* points into the parsed bytes */
} tsw_control_request;

/**
 * Parses a request held whole in bytes (the start of a connection's input).
 * @return 1 complete (head and body), 0 need more bytes, or an HTTP status to refuse with: 400 malformed, 405 method,
 *         413 body too large, 414 target too long, 431 head too large, 501 Transfer-Encoding, 505 not HTTP/1.1.
 */
int tsw_control_request_parse(const uint8_t *bytes, size_t length, tsw_control_request *request);

#endif
