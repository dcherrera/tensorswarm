/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_control_client.c
 * @brief Implementation of the tswarmd client.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_control_client.h"
#include "../net/tsw_http_client.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define CLIENT_TIMEOUT_MS 5000

int tsw_control_client_find(const char *state_dir, tsw_control_client *client) {
    const char *home = getenv("HOME");
    if (state_dir) snprintf(client->state_dir, sizeof client->state_dir, "%s", state_dir);
    else snprintf(client->state_dir, sizeof client->state_dir, "%s/.tensorswarm", home ? home : ".");
    char path[4200], text[16] = { 0 };
    snprintf(path, sizeof path, "%s/tswarmd.port", client->state_dir);
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    ssize_t got = fd >= 0 ? read(fd, text, sizeof text - 1) : -1;
    if (fd >= 0) close(fd);
    long port = got > 0 ? strtol(text, NULL, 10) : 0;
    if (port <= 0 || port > 65535) return -1;
    client->port = (uint16_t)port;
    snprintf(path, sizeof path, "%s/token", client->state_dir);
    return tsw_control_token_load_or_create(path, client->token);
}

int tsw_control_client_call(const tsw_control_client *client, const char *method, const char *path, const char *body,
                            tsw_byte_buffer *response) {
    char headers[256];
    snprintf(headers, sizeof headers, "Authorization: Bearer %s\r\n%s", client->token,
             body ? "Content-Type: application/json\r\n" : "");
    int status = 0;
    response->length = 0;
    if (tsw_http_request("127.0.0.1", client->port, method, path, headers, body, CLIENT_TIMEOUT_MS, &status, response) != 0) return 0;
    return status;
}
