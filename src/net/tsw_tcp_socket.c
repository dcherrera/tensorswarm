/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_tcp_socket.c
 * @brief Implementation of blocking TCP helpers and the wire message stream.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_tcp_socket.h"
#include "tsw_clock.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define STREAM_READ_SIZE   (64u * 1024u)
#define STREAM_MAX_BYTES   (2u * 1024u * 1024u)

static int wait_for(int fd, short events, int timeout_ms) {
    if (timeout_ms < 0) timeout_ms = 0;
    struct pollfd watch = { fd, events, 0 };
    int ready;
    do ready = poll(&watch, 1, timeout_ms);
    while (ready < 0 && errno == EINTR);
    return ready > 0 ? 0 : -1;
}

int tsw_tcp_listen(uint16_t port) {
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    int family = AF_INET6;
    if (fd < 0) {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        family = AF_INET;
    }
    if (fd < 0) return -1;
    int yes = 1, no = 0;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    int bound;
    if (family == AF_INET6) {
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &no, sizeof no);
        struct sockaddr_in6 address = { 0 };
        address.sin6_family = AF_INET6;
        address.sin6_port = htons(port);
        address.sin6_addr = in6addr_any;
        bound = bind(fd, (struct sockaddr *)&address, sizeof address);
    } else {
        struct sockaddr_in address = { 0 };
        address.sin_family = AF_INET;
        address.sin_port = htons(port);
        address.sin_addr.s_addr = htonl(INADDR_ANY);
        bound = bind(fd, (struct sockaddr *)&address, sizeof address);
    }
    if (bound != 0 || listen(fd, 16) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int connect_one_address(const struct addrinfo *address, int timeout_ms) {
    int fd = socket(address->ai_family, address->ai_socktype, address->ai_protocol);
    if (fd < 0) return -1;
    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    int result = connect(fd, address->ai_addr, address->ai_addrlen);
    if (result != 0 && errno == EINPROGRESS && wait_for(fd, POLLOUT, timeout_ms) == 0) {
        int error = 0;
        socklen_t error_length = sizeof error;
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &error_length);
        result = error == 0 ? 0 : -1;
    }
    if (result != 0) {
        close(fd);
        return -1;
    }
    fcntl(fd, F_SETFL, flags);
    int yes = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof yes);
    return fd;
}

int tsw_tcp_connect(const char *host, uint16_t port, int timeout_ms) {
    char port_text[8];
    snprintf(port_text, sizeof port_text, "%u", port);
    struct addrinfo hints = { 0 }, *addresses = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port_text, &hints, &addresses) != 0) return -1;
    int fd = -1;
    for (struct addrinfo *address = addresses; address && fd < 0; address = address->ai_next)
        fd = connect_one_address(address, timeout_ms);
    freeaddrinfo(addresses);
    return fd;
}

int tsw_tcp_send_all(int fd, const void *data, size_t length, int timeout_ms) {
    const uint8_t *bytes = data;
    while (length > 0) {
        if (wait_for(fd, POLLOUT, timeout_ms) != 0) return -1;
        ssize_t sent = send(fd, bytes, length, 0);
        if (sent < 0 && errno == EINTR) continue;
        if (sent <= 0) return -1;
        bytes += sent;
        length -= (size_t)sent;
    }
    return 0;
}

int tsw_tcp_receive_exact(int fd, void *data, size_t length, int timeout_ms) {
    uint8_t *bytes = data;
    int64_t deadline = tsw_clock_ms() + timeout_ms;   /* total, so a peer cannot trickle one byte per timeout */
    while (length > 0) {
        if (wait_for(fd, POLLIN, (int)(deadline - tsw_clock_ms())) != 0) return -1;
        ssize_t got = recv(fd, bytes, length, 0);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) return -1;
        bytes += got;
        length -= (size_t)got;
    }
    return 0;
}

int tsw_tcp_parse_endpoint(const char *text, char *host, size_t host_capacity, uint16_t *port) {
    const char *colon;
    const char *host_start = text;
    size_t host_length;
    if (text[0] == '[') {
        const char *close_bracket = strchr(text, ']');
        if (!close_bracket || close_bracket[1] != ':') return -1;
        host_start = text + 1;
        host_length = (size_t)(close_bracket - host_start);
        colon = close_bracket + 1;
    } else {
        colon = strrchr(text, ':');
        if (!colon) return -1;
        host_length = (size_t)(colon - text);
    }
    char *end = NULL;
    long value = strtol(colon + 1, &end, 10);
    if (host_length == 0 || host_length >= host_capacity || !end || *end || value <= 0 || value > 65535) return -1;
    memcpy(host, host_start, host_length);
    host[host_length] = '\0';
    *port = (uint16_t)value;
    return 0;
}

void tsw_peer_stream_init(tsw_peer_stream *stream, int fd) {
    memset(stream, 0, sizeof *stream);
    stream->fd = fd;
}

void tsw_peer_stream_free(tsw_peer_stream *stream) {
    free(stream->bytes);
    memset(stream, 0, sizeof *stream);
    stream->fd = -1;
}

static int read_more(tsw_peer_stream *stream, int64_t deadline) {
    if (stream->capacity - stream->length < STREAM_READ_SIZE) {
        size_t grown = stream->capacity ? stream->capacity * 2 : 4 * STREAM_READ_SIZE;
        if (grown > STREAM_MAX_BYTES) return -1;
        uint8_t *bigger = realloc(stream->bytes, grown);
        if (!bigger) return -1;
        stream->bytes = bigger;
        stream->capacity = grown;
    }
    if (wait_for(stream->fd, POLLIN, (int)(deadline - tsw_clock_ms())) != 0) return -1;
    ssize_t got;
    do got = recv(stream->fd, stream->bytes + stream->length, stream->capacity - stream->length, 0);
    while (got < 0 && errno == EINTR);
    if (got <= 0) return -1;
    stream->length += (size_t)got;
    return 0;
}

static void drop_consumed(tsw_peer_stream *stream) {
    if (stream->consumed > 0) {
        memmove(stream->bytes, stream->bytes + stream->consumed, stream->length - stream->consumed);
        stream->length -= stream->consumed;
        stream->consumed = 0;
    }
}

int tsw_peer_stream_wait(tsw_peer_stream *stream, int timeout_ms) {
    drop_consumed(stream);
    if (stream->length > 0) return 1;
    struct pollfd watch = { stream->fd, POLLIN, 0 };
    int ready;
    do ready = poll(&watch, 1, timeout_ms < 0 ? 0 : timeout_ms);
    while (ready < 0 && errno == EINTR);
    return ready < 0 ? -1 : ready > 0;
}

int tsw_peer_stream_next(tsw_peer_stream *stream, size_t max_bitfield_bytes, int timeout_ms, tsw_wire_message *message) {
    int64_t deadline = tsw_clock_ms() + timeout_ms;   /* for the whole message: no slow trickle */
    drop_consumed(stream);
    for (;;) {
        long used = stream->length ? tsw_wire_parse_message(stream->bytes, stream->length, max_bitfield_bytes, message) : 0;
        if (used < 0) return -1;
        if (used > 0) {
            stream->consumed = (size_t)used;
            return 0;
        }
        if (read_more(stream, deadline) != 0) return -1;
    }
}
