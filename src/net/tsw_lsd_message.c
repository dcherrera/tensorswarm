/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_lsd_message.c
 * @brief Implementation of the BEP 14 announce codec.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_lsd_message.h"
#include "../hash/tsw_hex.h"

#include <stdio.h>
#include <string.h>
#include <strings.h>

#define LSD_REQUEST_LINE "BT-SEARCH * HTTP/1.1\r\n"

int tsw_lsd_encode(const char *host, const tsw_lsd_announce *announce, char *out, size_t capacity) {
    if (announce->key_count < 1 || announce->key_count > TSW_LSD_MAX_KEYS || announce->port == 0) return -1;
    if (capacity > TSW_LSD_MAX_PACKET + 1) capacity = TSW_LSD_MAX_PACKET + 1;
    int used = snprintf(out, capacity, LSD_REQUEST_LINE "Host: %s\r\nPort: %u\r\n", host, announce->port);
    for (int i = 0; i < announce->key_count && used > 0 && (size_t)used < capacity; i++) {
        char hex[41];
        tsw_hex_encode(announce->keys[i], 20, hex);
        used += snprintf(out + used, capacity - (size_t)used, "Infohash: %s\r\n", hex);
    }
    if (used > 0 && (size_t)used < capacity && announce->cookie[0])
        used += snprintf(out + used, capacity - (size_t)used, "cookie: %s\r\n", announce->cookie);
    if (used > 0 && (size_t)used < capacity) used += snprintf(out + used, capacity - (size_t)used, "\r\n\r\n");
    return used > 0 && (size_t)used < capacity ? used : -1;
}

/* One header value into announce. @return 0, or -1 when a known header is malformed. */
static int apply_header(const char *name, size_t name_length, const char *value, size_t value_length, tsw_lsd_announce *announce) {
    if (name_length == 4 && strncasecmp(name, "Port", 4) == 0) {
        unsigned port = 0;
        if (value_length == 0 || value_length > 5) return -1;
        for (size_t i = 0; i < value_length; i++) {
            if (value[i] < '0' || value[i] > '9') return -1;
            port = port * 10 + (unsigned)(value[i] - '0');
        }
        if (port == 0 || port > 65535) return -1;
        announce->port = (uint16_t)port;
    } else if (name_length == 8 && strncasecmp(name, "Infohash", 8) == 0) {
        char hex[41];
        if (value_length != 40) return -1;
        memcpy(hex, value, 40);
        hex[40] = '\0';
        if (announce->key_count < TSW_LSD_MAX_KEYS) {
            if (tsw_hex_decode(hex, announce->keys[announce->key_count], 20) != 0) return -1;
            announce->key_count++;
        }
    } else if (name_length == 6 && strncasecmp(name, "cookie", 6) == 0) {
        if (value_length == 0 || value_length > TSW_LSD_COOKIE_LENGTH) return -1;
        for (size_t i = 0; i < value_length; i++)
            if (value[i] <= ' ' || value[i] > '~') return -1;
        memcpy(announce->cookie, value, value_length);
        announce->cookie[value_length] = '\0';
    }
    return 0;
}

int tsw_lsd_parse(const uint8_t *packet, size_t length, tsw_lsd_announce *announce) {
    memset(announce, 0, sizeof *announce);
    size_t prefix = strlen(LSD_REQUEST_LINE);
    if (length > TSW_LSD_MAX_PACKET || length < prefix || memcmp(packet, LSD_REQUEST_LINE, prefix) != 0) return -1;
    const char *text = (const char *)packet;
    size_t position = prefix;
    for (;;) {
        const char *line = text + position;
        const char *end = memchr(line, '\r', length - position);
        if (!end || (size_t)(end - text) + 1 >= length || end[1] != '\n') return -1;
        size_t line_length = (size_t)(end - line);
        position += line_length + 2;
        if (line_length == 0) break;                         /* blank line: end of headers */
        const char *colon = memchr(line, ':', line_length);
        if (!colon || colon == line) return -1;
        size_t name_length = (size_t)(colon - line);
        const char *value = colon + 1;
        while (value < end && *value == ' ') value++;
        if (apply_header(line, name_length, value, (size_t)(end - value), announce) != 0) return -1;
    }
    return announce->port && announce->key_count > 0 ? 0 : -1;
}
