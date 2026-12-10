/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_holepunch_message.h
 * @brief `ut_holepunch` messages (BEP 55), the payload of a BEP 10 extended message: msg_type (rendezvous 0, connect
 *        1, error 2), addr_type (IPv4 0, IPv6 1), the address, a big-endian port and a big-endian 4-byte error code.
 *        Strict parse: exact length for the address type, known types, port > 0.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_HOLEPUNCH_MESSAGE_H
#define TSW_HOLEPUNCH_MESSAGE_H

#include <stddef.h>
#include <stdint.h>

#define TSW_HOLEPUNCH_MAX_SIZE 24   /* 1 + 1 + 16 + 2 + 4 */

enum { TSW_HOLEPUNCH_RENDEZVOUS = 0, TSW_HOLEPUNCH_CONNECT = 1, TSW_HOLEPUNCH_ERROR = 2 };
enum {
    TSW_HOLEPUNCH_NO_ERROR      = 0,
    TSW_HOLEPUNCH_NO_SUCH_PEER  = 1,   /* the target endpoint is not valid */
    TSW_HOLEPUNCH_NOT_CONNECTED = 2,   /* the relay is not connected to the target */
    TSW_HOLEPUNCH_NO_SUPPORT    = 3,   /* the target does not support holepunch */
    TSW_HOLEPUNCH_NO_SELF       = 4    /* the target is the relay */
};

typedef struct {
    uint8_t  type;
    int      is_v6;
    uint8_t  ip[16];        /* IPv4 in the first 4 bytes */
    uint16_t port;
    uint32_t error_code;
} tsw_holepunch_message;

/** @return bytes written (12 for IPv4, 24 for IPv6), or -1. */
int tsw_holepunch_encode(const tsw_holepunch_message *message, uint8_t *out, size_t capacity);

/** @return 0, or -1 (wrong length, unknown type or address type, port 0). */
int tsw_holepunch_parse(const uint8_t *payload, size_t length, tsw_holepunch_message *message);

#endif
