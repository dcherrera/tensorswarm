/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_utp_packet.c
 * @brief Implementation of uTP header and extension encoding and parsing.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_utp_packet.h"

#include <string.h>

#define EXTENSION_SELECTIVE_ACK 1

static uint16_t read16(const uint8_t *bytes) { return (uint16_t)(bytes[0] << 8 | bytes[1]); }
static uint32_t read32(const uint8_t *bytes) {
    return (uint32_t)bytes[0] << 24 | (uint32_t)bytes[1] << 16 | (uint32_t)bytes[2] << 8 | bytes[3];
}
static void write16(uint8_t *bytes, uint16_t value) {
    bytes[0] = (uint8_t)(value >> 8);
    bytes[1] = (uint8_t)value;
}
static void write32(uint8_t *bytes, uint32_t value) {
    for (int i = 0; i < 4; i++) bytes[i] = (uint8_t)(value >> (24 - 8 * i));
}

int tsw_utp_looks_like_packet(const uint8_t *datagram, size_t length) {
    return length >= TSW_UTP_HEADER_SIZE && (datagram[0] & 0x0f) == TSW_UTP_VERSION && (datagram[0] >> 4) <= TSW_UTP_ST_SYN;
}

int tsw_utp_packet_parse(const uint8_t *datagram, size_t length, tsw_utp_packet *packet) {
    if (length > TSW_UTP_MAX_PACKET || !tsw_utp_looks_like_packet(datagram, length)) return -1;
    memset(packet, 0, sizeof *packet);
    packet->type = datagram[0] >> 4;
    packet->connection_id = read16(datagram + 2);
    packet->timestamp_us = read32(datagram + 4);
    packet->timestamp_difference_us = read32(datagram + 8);
    packet->window_size = read32(datagram + 12);
    packet->seq_nr = read16(datagram + 16);
    packet->ack_nr = read16(datagram + 18);
    size_t at = TSW_UTP_HEADER_SIZE;
    int seen_sack = 0;
    for (uint8_t extension = datagram[1]; extension != 0; ) {   /* each link consumes ≥ 2 bytes: bounded by length */
        if (length - at < 2) return -1;
        uint8_t next = datagram[at], extension_length = datagram[at + 1];
        at += 2;
        if (length - at < extension_length) return -1;
        if (extension == EXTENSION_SELECTIVE_ACK) {
            if (seen_sack || extension_length < 4 || extension_length % 4 != 0) return -1;
            seen_sack = 1;
            packet->sack_length = extension_length < TSW_UTP_MAX_SACK ? extension_length : TSW_UTP_MAX_SACK;
            memcpy(packet->sack, datagram + at, packet->sack_length);
        }
        at += extension_length;
        extension = next;
    }
    packet->payload = datagram + at;
    packet->payload_length = length - at;
    return 0;
}

int tsw_utp_packet_encode(const tsw_utp_packet *packet, uint8_t *out, size_t capacity) {
    size_t sack_bytes = packet->sack_length ? 2u + packet->sack_length : 0;
    size_t total = TSW_UTP_HEADER_SIZE + sack_bytes + packet->payload_length;
    if (packet->sack_length % 4 != 0 || packet->sack_length > TSW_UTP_MAX_SACK || total > capacity) return -1;
    out[0] = (uint8_t)(packet->type << 4 | TSW_UTP_VERSION);
    out[1] = packet->sack_length ? EXTENSION_SELECTIVE_ACK : 0;
    write16(out + 2, packet->connection_id);
    write32(out + 4, packet->timestamp_us);
    write32(out + 8, packet->timestamp_difference_us);
    write32(out + 12, packet->window_size);
    write16(out + 16, packet->seq_nr);
    write16(out + 18, packet->ack_nr);
    if (packet->sack_length) {
        out[20] = 0;
        out[21] = packet->sack_length;
        memcpy(out + 22, packet->sack, packet->sack_length);
    }
    if (packet->payload_length) memcpy(out + TSW_UTP_HEADER_SIZE + sack_bytes, packet->payload, packet->payload_length);
    return (int)total;
}
