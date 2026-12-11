/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_control_auth.h
 * @brief Who may use the control API (spec §14.1, §18.4 "browser attacks"): a random token in a user-only file, sent
 *        as `Authorization: Bearer <token>`, compared in constant time; the `Host` header must name the daemon itself
 *        (DNS rebinding); a cross-site `Origin` or `Sec-Fetch-Site` is refused (CSRF); POST bodies must be JSON (a
 *        plain HTML form cannot send that without a CORS preflight, which the daemon never grants); and peers must be
 *        on loopback unless the user bound the API to the LAN.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_CONTROL_AUTH_H
#define TSW_CONTROL_AUTH_H

#include <stdint.h>
#include <sys/socket.h>

#include "tsw_control_request.h"

#define TSW_CONTROL_TOKEN_BYTES 32
#define TSW_CONTROL_TOKEN_HEX   (2 * TSW_CONTROL_TOKEN_BYTES)

/**
 * Reads the token from path, or creates it (mode 0600, O_EXCL, never through a symlink) with OS random bytes.
 * Refuses a file that is not a regular file owned by this user, readable or writable by group or others, or not
 * exactly 64 hex digits. @return 0 with token_hex set (NUL-terminated), or -1 with a message on stderr.
 */
int tsw_control_token_load_or_create(const char *path, char token_hex[TSW_CONTROL_TOKEN_HEX + 1]);

typedef struct {
    uint16_t    port;            /* the daemon's port, required in Host */
    const char *lan_host;        /* the address the user bound beyond loopback ("10.0.0.5"), or NULL */
    const char *token_hex;
} tsw_control_policy;

typedef enum {
    TSW_CONTROL_ALLOWED = 0,
    TSW_CONTROL_BAD_PEER,        /* 403: not loopback, and the API is not bound to the LAN */
    TSW_CONTROL_BAD_HOST,        /* 403: Host is not the daemon (DNS rebinding) */
    TSW_CONTROL_CROSS_SITE,      /* 403: Origin / Sec-Fetch-Site from another site (CSRF) */
    TSW_CONTROL_NO_TOKEN,        /* 401: missing or wrong token */
    TSW_CONTROL_NOT_JSON,        /* 415: POST body not application/json */
} tsw_control_verdict;

/** @return 1 when the address is loopback (127.0.0.0/8, ::1, ::ffff:127.0.0.0/104). */
int tsw_control_peer_is_loopback(const struct sockaddr *address);

/** Checks a request for a static UI file: peer and Host only. */
tsw_control_verdict tsw_control_check_static(const tsw_control_policy *policy, const tsw_control_request *request, int peer_is_loopback);

/** Checks an API request: peer, Host, cross-site headers, token, and JSON for POST. */
tsw_control_verdict tsw_control_check_api(const tsw_control_policy *policy, const tsw_control_request *request, int peer_is_loopback);

/** The HTTP status for a refusal (401, 403, 415). */
int tsw_control_verdict_status(tsw_control_verdict verdict);

#endif
