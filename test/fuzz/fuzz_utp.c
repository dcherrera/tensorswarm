/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file fuzz_utp.c
 * @brief Fuzz target: uTP datagrams (BEP 29). The input is a chain of [length byte][datagram] records. Each datagram
 *        is parsed (an accepted packet re-encodes and re-parses to the same fields) and fed to two live connections,
 *        one that accepted a SYN and one that connected, between clock ticks, writes and reads. Checks: the
 *        advertised window never exceeds the receive buffer, reads never exceed what was received, and no
 *        out-of-bounds access (ASan + UBSan).
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/utp/tsw_utp_connection.h"
#include "../../src/utp/tsw_utp_packet.h"

#include <stdlib.h>
#include <string.h>

/* Records: a SYN for connection 100 (seq 1), first data acking seq 0x1fff, a selective ack, a FIN, a state acking the
 * outgoing SYN (seq 2), a reset. */
#define SYN   "\x14" "\x41\x00\x00\x64" "\x00\x00\x00\x01" "\x00\x00\x00\x00" "\x00\x10\x00\x00" "\x00\x01\x00\x00"
#define DATA  "\x18" "\x01\x00\x00\x65" "\x00\x00\x00\x02" "\x00\x00\x00\x00" "\x00\x10\x00\x00" "\x00\x02\x1f\xff" "abcd"
#define SACK  "\x1a" "\x21\x01\x00\x65" "\x00\x00\x00\x03" "\x00\x00\x00\x00" "\x00\x10\x00\x00" "\x00\x02\x20\x00" "\x00\x04\x05\x00\x00\x00"
#define FIN   "\x14" "\x11\x00\x00\x65" "\x00\x00\x00\x04" "\x00\x00\x00\x00" "\x00\x10\x00\x00" "\x00\x03\x1f\xff"
#define STATE "\x14" "\x21\x00\x00\x65" "\x00\x00\x00\x06" "\x00\x00\x00\x00" "\x00\x10\x00\x00" "\x00\x05\x00\x02"
#define RESET "\x14" "\x31\x00\x00\x65" "\x00\x00\x00\x05" "\x00\x00\x00\x00" "\x00\x00\x00\x00" "\x00\x00\x00\x00"
const char *const tsw_fuzz_seeds[] = { SYN DATA SACK FIN, SYN DATA DATA RESET, DATA SACK SACK, STATE DATA STATE FIN };
const size_t tsw_fuzz_seed_lengths[] = { sizeof SYN DATA SACK FIN - 1, sizeof SYN DATA DATA RESET - 1, sizeof DATA SACK SACK - 1,
                                         sizeof STATE DATA STATE FIN - 1 };
const size_t tsw_fuzz_seed_count = 4;

static uint32_t last_window;

static void watch_emit(void *context, const uint8_t *datagram, size_t length) {
    (void)context;
    tsw_utp_packet packet;
    if (tsw_utp_packet_parse(datagram, length, &packet) != 0) abort();   /* we only send packets we can parse */
    if (packet.window_size > TSW_UTP_RECEIVE_BUFFER) abort();
    last_window = packet.window_size;
}

static void check_round_trip(const tsw_utp_packet *packet) {
    uint8_t again_bytes[TSW_UTP_MAX_PACKET + 64];
    tsw_utp_packet again;
    int length = tsw_utp_packet_encode(packet, again_bytes, sizeof again_bytes);
    if (length < 0 || tsw_utp_packet_parse(again_bytes, (size_t)length, &again) != 0) abort();
    if (again.type != packet->type || again.connection_id != packet->connection_id || again.seq_nr != packet->seq_nr ||
        again.ack_nr != packet->ack_nr || again.window_size != packet->window_size || again.sack_length != packet->sack_length ||
        memcmp(again.sack, packet->sack, packet->sack_length) != 0 || again.payload_length != packet->payload_length) abort();
}

static void drain(tsw_utp_connection *connection, int64_t now) {
    const uint8_t *bytes;
    size_t length, total = 0;
    while ((length = tsw_utp_connection_peek(connection, &bytes)) > 0) {
        if (length > TSW_UTP_MAX_PAYLOAD) abort();
        volatile uint8_t touch = bytes[length - 1];
        (void)touch;
        total += length;
        if (total > TSW_UTP_RECEIVE_BUFFER) abort();
        tsw_utp_connection_consume(connection, length, now);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const uint8_t syn_bytes[] = "\x41\x00\x00\x64" "\x00\x00\x00\x01" "\x00\x00\x00\x00" "\x00\x10\x00\x00" "\x00\x01\x00\x00";
    tsw_utp_packet syn;
    if (tsw_utp_packet_parse(syn_bytes, 20, &syn) != 0) abort();
    tsw_utp_connection *accepted = tsw_utp_connection_accept(&syn, 0x2000, watch_emit, NULL, 0);
    tsw_utp_connection *connected = tsw_utp_connection_connect(0x65, 0x0002, watch_emit, NULL, 0);
    if (!accepted || !connected) abort();
    int64_t now = 1000;
    static const uint8_t outgoing[3000] = { 1 };
    for (size_t at = 0; at < size; ) {
        size_t length = data[at++];
        if (length > size - at) length = size - at;
        tsw_utp_packet packet;
        if (tsw_utp_packet_parse(data + at, length, &packet) == 0) {
            check_round_trip(&packet);
            tsw_utp_connection_receive(accepted, &packet, now);
            tsw_utp_connection_receive(connected, &packet, now);
        }
        at += length;
        now += (int64_t)(length & 7) * 400000;   /* sometimes past a retransmit timeout */
        tsw_utp_connection_write(connected, outgoing, sizeof outgoing, now);
        if (length & 1) tsw_utp_connection_write(accepted, outgoing, 100, now);
        if (length % 5 == 0) tsw_utp_connection_close(connected, now);
        drain(accepted, now);
        drain(connected, now);
        tsw_utp_connection_tick(accepted, now);
        tsw_utp_connection_tick(connected, now);
        tsw_utp_connection_done(accepted);
        tsw_utp_connection_peer_finished(connected);
    }
    (void)last_window;
    tsw_utp_connection_free(accepted);
    tsw_utp_connection_free(connected);
    return 0;
}
