/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_tcp_socket.h
 * @brief Blocking TCP helpers with timeouts (poll), and a peer stream that reads whole wire messages.
 *
 * @status None
 * @issues None
 * @todo uTP (Phase 4).
 */

#ifndef TSW_TCP_SOCKET_H
#define TSW_TCP_SOCKET_H

#include <stddef.h>
#include <stdint.h>

#include "../wire/tsw_wire_message.h"

/** Listening socket on all addresses. @return fd, or -1. */
int tsw_tcp_listen(uint16_t port);

/** Connects with a timeout. @return fd, or -1. */
int tsw_tcp_connect(const char *host, uint16_t port, int timeout_ms);

/** @return 0 when everything was sent, -1 on error or timeout. */
int tsw_tcp_send_all(int fd, const void *data, size_t length, int timeout_ms);

/** Reads exactly length bytes. @return 0, or -1 on error, timeout or close. */
int tsw_tcp_receive_exact(int fd, void *data, size_t length, int timeout_ms);

/** Splits "host:port" (IPv6 as "[addr]:port"). @return 0, or -1. */
int tsw_tcp_parse_endpoint(const char *text, char *host, size_t host_capacity, uint16_t *port);

typedef struct {
    int      fd;
    uint8_t *bytes;
    size_t   length;     /* bytes held */
    size_t   consumed;   /* bytes of the last returned message, dropped on the next read */
    size_t   capacity;
} tsw_peer_stream;

void tsw_peer_stream_init(tsw_peer_stream *stream, int fd);
void tsw_peer_stream_free(tsw_peer_stream *stream);

/**
 * Next complete message (its pointers stay valid until the next call).
 * @return 0, or -1 on timeout, close, read error or a malformed message.
 */
int tsw_peer_stream_next(tsw_peer_stream *stream, size_t max_bitfield_bytes, int timeout_ms, tsw_wire_message *message);

#endif
