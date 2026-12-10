/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_holepunch_message.c
 * @brief Implementation of `ut_holepunch` encoding and parsing.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_holepunch_message.h"

#include <string.h>

int tsw_holepunch_encode(const tsw_holepunch_message *message, uint8_t *out, size_t capacity) {
    size_t address_length = message->is_v6 ? 16 : 4, total = 2 + address_length + 2 + 4;
    if (capacity < total || message->type > TSW_HOLEPUNCH_ERROR) return -1;
    out[0] = message->type;
    out[1] = message->is_v6 ? 1 : 0;
    memcpy(out + 2, message->ip, address_length);
    uint8_t *at = out + 2 + address_length;
    at[0] = (uint8_t)(message->port >> 8);
    at[1] = (uint8_t)message->port;
    for (int i = 0; i < 4; i++) at[2 + i] = (uint8_t)(message->error_code >> (24 - 8 * i));
    return (int)total;
}

int tsw_holepunch_parse(const uint8_t *payload, size_t length, tsw_holepunch_message *message) {
    memset(message, 0, sizeof *message);
    if (length < 2 || payload[0] > TSW_HOLEPUNCH_ERROR || payload[1] > 1) return -1;
    size_t address_length = payload[1] ? 16 : 4;
    if (length != 2 + address_length + 2 + 4) return -1;
    message->type = payload[0];
    message->is_v6 = payload[1];
    memcpy(message->ip, payload + 2, address_length);
    const uint8_t *at = payload + 2 + address_length;
    message->port = (uint16_t)(at[0] << 8 | at[1]);
    message->error_code = (uint32_t)at[2] << 24 | (uint32_t)at[3] << 16 | (uint32_t)at[4] << 8 | at[5];
    return message->port == 0 ? -1 : 0;
}
