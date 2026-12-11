/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_control_client.h
 * @brief Finds the running tswarmd for a state dir (`tswarmd.port`, `token`) and calls its API over loopback with the
 *        token. Used by `tswarm daemon ...` and the native UI.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_CONTROL_CLIENT_H
#define TSW_CONTROL_CLIENT_H

#include <stdint.h>

#include "tsw_control_auth.h"
#include "../buffer/tsw_byte_buffer.h"

typedef struct {
    uint16_t port;
    char     token[TSW_CONTROL_TOKEN_HEX + 1];
    char     state_dir[4096];
} tsw_control_client;

/** state_dir NULL: ~/.tensorswarm. @return 0, or -1 when no daemon has run with this state dir (or no token). */
int tsw_control_client_find(const char *state_dir, tsw_control_client *client);

/** One API call (body JSON or NULL). @return the HTTP status, or 0 when the daemon does not answer; response = body. */
int tsw_control_client_call(const tsw_control_client *client, const char *method, const char *path, const char *body,
                            tsw_byte_buffer *response);

#endif
