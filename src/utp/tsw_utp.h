/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_utp.h
 * @brief uTP transport (BEP 29) for blocking stream code: each uTP connection is bridged to one end of a Unix
 *        socketpair, and callers get the other end as an ordinary fd (send / recv / poll, EOF on close). One thread
 *        runs the connections. Datagrams travel either through a shared UDP socket (the DHT runner's, so uTP and the
 *        DHT use the listen port together: the owner hands non-DHT datagrams to tsw_utp_receive) or through sockets
 *        the engine opens itself. Limits: connections in total, half-open connections (SYN seen, no data yet), and
 *        a queue of accepted connections; an incoming connection is only accepted after its first data packet
 *        acks our random sequence number (proves the address).
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_UTP_H
#define TSW_UTP_H

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#define TSW_UTP_DEFAULT_MAX_CONNECTIONS 128
#define TSW_UTP_DEFAULT_MAX_HALF_OPEN   32
#define TSW_UTP_ACCEPT_QUEUE            32

/** Sends one datagram through a shared socket. @return 0, or -1. */
typedef int (*tsw_utp_send_datagram)(void *context, const struct sockaddr *to, socklen_t to_length,
                                     const uint8_t *datagram, size_t length);

typedef struct {
    tsw_utp_send_datagram send;        /* shared socket; NULL: the engine opens its own on `port` */
    void                 *send_context;
    uint16_t              port;        /* own sockets only (0: any free port) */
    int                   accept_incoming;
    int                   max_connections;   /* 0: TSW_UTP_DEFAULT_MAX_CONNECTIONS */
    int                   max_half_open;     /* 0: TSW_UTP_DEFAULT_MAX_HALF_OPEN */
    int                   drop_unsolicited;  /* tests: drop SYNs from endpoints we have not connected to (a NAT) */
} tsw_utp_config;

typedef struct tsw_utp tsw_utp;

/** Starts the engine thread (and its sockets when config->send is NULL). @return NULL with a message on stderr. */
tsw_utp *tsw_utp_start(const tsw_utp_config *config);

/** UDP port of the engine's own sockets (0 with a shared socket). */
uint16_t tsw_utp_local_port(const tsw_utp *utp);

/** Hands a datagram from a shared socket to the engine. @return 1 when it was a uTP packet (handled), else 0. */
int tsw_utp_receive(tsw_utp *utp, const uint8_t *datagram, size_t length, const struct sockaddr *from, socklen_t from_length);

/** Connects to host:port; blocks until connected or timeout (no connect may be in flight at tsw_utp_stop).
 *  @return the stream fd (caller closes), or -1. */
int tsw_utp_connect(tsw_utp *utp, const char *host, uint16_t port, int timeout_ms);

/** BEP 55: starts a connection to host:port in the background to open our NAT towards it (the peer connects to us;
 *  a connection that does come up is reset). @return 0 when started, -1. */
int tsw_utp_punch(tsw_utp *utp, const char *host, uint16_t port);

/** Readable when an incoming connection waits in the accept queue. */
int tsw_utp_accept_poll_fd(const tsw_utp *utp);

/** Takes one accepted connection. @return its stream fd (caller closes) with the peer address, or -1 when none. */
int tsw_utp_accept(tsw_utp *utp, struct sockaddr_storage *from);

typedef struct {
    int connections;   /* in the table, any state */
    int half_open;     /* SYN seen, no data yet */
    int queued;        /* accepted, waiting for tsw_utp_accept */
} tsw_utp_stats;

void tsw_utp_get_stats(tsw_utp *utp, tsw_utp_stats *stats);

/** Stops the thread, closes every connection and socket, frees. The shared socket's owner must have stopped calling
 *  tsw_utp_receive. NULL is a no-op. */
void tsw_utp_stop(tsw_utp *utp);

#endif
