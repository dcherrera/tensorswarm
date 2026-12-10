/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_http_client.h
 * @brief Plain HTTP/1.1 to a host on the LAN (a router's UPnP description and control URLs): one request per
 *        connection (`Connection: close`), whole-exchange timeout, responses capped at TSW_HTTP_MAX_RESPONSE.
 *        Strict response parser: status line, header size, Content-Length, chunked transfer coding.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_HTTP_CLIENT_H
#define TSW_HTTP_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#include "../buffer/tsw_byte_buffer.h"

#define TSW_HTTP_MAX_RESPONSE (64 * 1024)
#define TSW_HTTP_MAX_HEADERS  (8 * 1024)

/**
 * Parses a response held whole in bytes. closed: the server has closed (a body with no length ends there).
 * @return 1 complete (status and body set; body replaced), 0 need more bytes, -1 malformed or over the caps.
 */
int tsw_http_parse_response(const uint8_t *bytes, size_t length, int closed, int *status, tsw_byte_buffer *body);

/**
 * Sends `method path` to host:port with extra_headers (each line ending in "\r\n", may be NULL) and body (may be
 * NULL), and reads the response. @return 0 with status and body set, -1 on a connection, timeout or parse failure.
 */
int tsw_http_request(const char *host, uint16_t port, const char *method, const char *path, const char *extra_headers,
                     const char *body, int timeout_ms, int *status, tsw_byte_buffer *response_body);

#endif
