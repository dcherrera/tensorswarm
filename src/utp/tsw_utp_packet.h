/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_utp_packet.h
 * @brief uTP packets (BEP 29): the 20-byte header (version 1, big-endian fields), the extension chain and the
 *        selective-ack extension. Strict parse of untrusted datagrams: version, type, extension lengths and the
 *        selective-ack size are checked; unknown extensions are skipped.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_UTP_PACKET_H
#define TSW_UTP_PACKET_H

#include <stddef.h>
#include <stdint.h>

#define TSW_UTP_HEADER_SIZE   20
#define TSW_UTP_VERSION       1
#define TSW_UTP_MAX_SACK      32     /* selective-ack bytes kept (256 packets past ack_nr + 1) */
#define TSW_UTP_MAX_PACKET    1500   /* datagrams larger than this are not uTP packets we accept */

enum {
    TSW_UTP_ST_DATA  = 0,
    TSW_UTP_ST_FIN   = 1,
    TSW_UTP_ST_STATE = 2,
    TSW_UTP_ST_RESET = 3,
    TSW_UTP_ST_SYN   = 4
};

typedef struct {
    uint8_t        type;
    uint16_t       connection_id;
    uint32_t       timestamp_us;
    uint32_t       timestamp_difference_us;
    uint32_t       window_size;
    uint16_t       seq_nr;
    uint16_t       ack_nr;
    uint8_t        sack_length;                  /* 0: no selective ack; else a multiple of 4, ≤ TSW_UTP_MAX_SACK */
    uint8_t        sack[TSW_UTP_MAX_SACK];       /* bit i (byte i / 8, LSB first) acks seq ack_nr + 2 + i */
    const uint8_t *payload;                      /* points into the parsed datagram */
    size_t         payload_length;
} tsw_utp_packet;

/** @return 1 when the datagram's first byte is a uTP version-1 header of a known type (used to tell uTP from DHT). */
int tsw_utp_looks_like_packet(const uint8_t *datagram, size_t length);

/**
 * Parses a datagram. A selective ack longer than TSW_UTP_MAX_SACK keeps its first TSW_UTP_MAX_SACK bytes.
 * @return 0, or -1 (short, wrong version, unknown type, malformed extension chain, oversized).
 */
int tsw_utp_packet_parse(const uint8_t *datagram, size_t length, tsw_utp_packet *packet);

/**
 * Writes the header, the selective ack (when sack_length > 0) and payload_length bytes of payload.
 * @return bytes written, or -1 when capacity is too small or sack_length is not a multiple of 4.
 */
int tsw_utp_packet_encode(const tsw_utp_packet *packet, uint8_t *out, size_t capacity);

#endif
