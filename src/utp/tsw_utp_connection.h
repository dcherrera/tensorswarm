/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_utp_connection.h
 * @brief One uTP connection (BEP 29) as a state machine with no sockets: the caller feeds parsed packets and the
 *        clock, writes and reads stream bytes, and gets datagrams back through an emit callback. Reliable, in-order
 *        delivery with selective acks, fast resend after three duplicate or selective acks, LEDBAT congestion
 *        control (100 ms target, at most 3,000 bytes of window growth per RTT, slow start until the first loss or
 *        delay), retransmit timeout max(rtt + 4 * rtt_var, 500 ms) with backoff. Memory is bounded: at most
 *        TSW_UTP_SEND_SLOTS packets / TSW_UTP_SEND_BUFFER bytes queued to send and TSW_UTP_RECEIVE_BUFFER bytes held
 *        on receive (the advertised window); packets past that are dropped.
 *
 * @status None
 * @issues Fixed payload size (TSW_UTP_PAYLOAD, fits the IPv6 minimum MTU); no path-MTU discovery.
 * @todo None
 */

#ifndef TSW_UTP_CONNECTION_H
#define TSW_UTP_CONNECTION_H

#include <stddef.h>
#include <stdint.h>

#include "tsw_utp_packet.h"

#define TSW_UTP_PAYLOAD          1200                                   /* bytes of data per packet we send */
#define TSW_UTP_MAX_PAYLOAD      (TSW_UTP_MAX_PACKET - TSW_UTP_HEADER_SIZE)  /* largest payload we accept */
#define TSW_UTP_SEND_SLOTS       256                                    /* power of two */
#define TSW_UTP_SEND_BUFFER      (255 * TSW_UTP_PAYLOAD)
#define TSW_UTP_RECEIVE_SLOTS    256                                    /* power of two */
#define TSW_UTP_RECEIVE_BUFFER   (255 * TSW_UTP_PAYLOAD)

typedef enum {
    TSW_UTP_SYN_SENT,      /* we connected; waiting for the peer's state packet */
    TSW_UTP_SYN_RECEIVED,  /* the peer connected; waiting for its first data packet (proves its address) */
    TSW_UTP_CONNECTED,
    TSW_UTP_CLOSED         /* finished, reset or timed out */
} tsw_utp_state;

typedef enum { TSW_UTP_NO_ERROR, TSW_UTP_RESET, TSW_UTP_TIMED_OUT } tsw_utp_error;

/** Sends one datagram to the connection's peer. */
typedef void (*tsw_utp_emit)(void *context, const uint8_t *datagram, size_t length);

typedef struct tsw_utp_connection tsw_utp_connection;

typedef struct {
    uint64_t packets_sent;
    uint64_t packets_resent;
    uint64_t packets_received;
    uint64_t timeouts;            /* retransmit timer expiries */
    uint64_t fast_resends;        /* after duplicate or selective acks */
    uint32_t congestion_window;   /* bytes */
    uint32_t rtt_us;
} tsw_utp_connection_stats;

/** Starts a connection: emits a SYN (connection id receive_id, sequence initial_seq). @return NULL on OOM. */
tsw_utp_connection *tsw_utp_connection_connect(uint16_t receive_id, uint16_t initial_seq, tsw_utp_emit emit,
                                               void *emit_context, int64_t now_us);

/** Answers a SYN with a state packet (our sequence starts at initial_seq). @return NULL on OOM or a non-SYN. */
tsw_utp_connection *tsw_utp_connection_accept(const tsw_utp_packet *syn, uint16_t initial_seq, tsw_utp_emit emit,
                                              void *emit_context, int64_t now_us);

void tsw_utp_connection_free(tsw_utp_connection *connection);

/** Connection id the peer puts in packets it sends us, and the one we put in ours. */
uint16_t tsw_utp_connection_receive_id(const tsw_utp_connection *connection);
uint16_t tsw_utp_connection_send_id(const tsw_utp_connection *connection);

/** Processes a packet addressed to this connection (routing is the caller's). A duplicate SYN is answered again.
 *  @return 0, or -1 when the packet was ignored (bad ack range, wrong state). */
int tsw_utp_connection_receive(tsw_utp_connection *connection, const tsw_utp_packet *packet, int64_t now_us);

/** Timers: retransmit, keep-alive (29 s), idle (150 s) and half-open (10 s) timeouts. */
void tsw_utp_connection_tick(tsw_utp_connection *connection, int64_t now_us);

/** Bytes tsw_utp_connection_write would take now. */
size_t tsw_utp_connection_send_room(const tsw_utp_connection *connection);

/** Queues stream bytes and sends what the windows allow. @return bytes taken (≤ send room). */
size_t tsw_utp_connection_write(tsw_utp_connection *connection, const uint8_t *bytes, size_t length, int64_t now_us);

/** In-order received bytes ready to read (a contiguous run). @return their count (0: none now). */
size_t tsw_utp_connection_peek(tsw_utp_connection *connection, const uint8_t **bytes);

/** Drops count peeked bytes; sends a window update when the receive window reopens. */
void tsw_utp_connection_consume(tsw_utp_connection *connection, size_t count, int64_t now_us);

/** No more writes: a FIN follows the queued bytes. */
void tsw_utp_connection_close(tsw_utp_connection *connection, int64_t now_us);

/** Sends a RESET and closes at once (unless already closed). */
void tsw_utp_connection_reset(tsw_utp_connection *connection, int64_t now_us);

tsw_utp_state tsw_utp_connection_state(const tsw_utp_connection *connection);
tsw_utp_error tsw_utp_connection_error(const tsw_utp_connection *connection);

/** @return 1 once the peer's FIN arrived and every byte before it was read (end of stream). */
int tsw_utp_connection_peer_finished(const tsw_utp_connection *connection);

/** @return 1 when the connection can be freed: closed, or both FINs done (ours acked or lingered 30 s). */
int tsw_utp_connection_done(const tsw_utp_connection *connection);

void tsw_utp_connection_get_stats(const tsw_utp_connection *connection, tsw_utp_connection_stats *stats);

#endif
