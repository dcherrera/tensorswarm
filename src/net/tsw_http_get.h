/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_http_get.h
 * @brief One HTTP(S) GET into memory through a `curl` child process (no TLS library linked, as the web seeds),
 *        with a hard byte cap and protocol restrictions on the URL and every redirect.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_HTTP_GET_H
#define TSW_HTTP_GET_H

#include <stddef.h>

#include "../buffer/tsw_byte_buffer.h"

/**
 * GETs url into body (appended). protocols is curl's --proto list (NULL: "=https"). With headers non-NULL, the
 * response headers of the final hop are appended to it. Redirects are followed.
 * @return 0; -1 on a curl failure or HTTP error; -2 when the body is over max_bytes (nothing kept).
 */
int tsw_http_get(const char *url, const char *protocols, size_t max_bytes, tsw_byte_buffer *body, tsw_byte_buffer *headers);

#endif
