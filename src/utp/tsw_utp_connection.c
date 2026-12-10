/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_utp_connection.c
 * @brief Implementation of the uTP connection state machine: sequence and ack handling, selective acks, LEDBAT.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_utp_connection.h"

#include <stdlib.h>
#include <string.h>

#define SEND_MASK               (TSW_UTP_SEND_SLOTS - 1)
#define RECEIVE_MASK            (TSW_UTP_RECEIVE_SLOTS - 1)
#define TARGET_DELAY_US         100000.0
#define MAX_GROWTH_PER_RTT      3000.0
#define MIN_WINDOW              ((double)TSW_UTP_PAYLOAD)
#define INITIAL_WINDOW          (3.0 * TSW_UTP_PAYLOAD)
#define MIN_TIMEOUT_US          500000
#define INITIAL_TIMEOUT_US      1000000
#define MAX_TIMEOUT_US          30000000
#define MAX_TIMEOUTS_CONNECTING 5
#define MAX_TIMEOUTS            7
#define KEEPALIVE_US            29000000
#define IDLE_TIMEOUT_US         150000000
#define HALF_OPEN_TIMEOUT_US    10000000
#define FIN_LINGER_US           30000000
#define DELAY_WINDOW_US         60000000
#define DUPLICATE_ACKS          3
#define MAX_RESENDS_PER_ACK     4

typedef struct {
    uint8_t *data;
    uint16_t length;
    uint8_t  type;            /* DATA, FIN or SYN */
    uint8_t  acked;           /* selectively acked (freed) */
    uint8_t  in_flight;       /* sent and counted in the window */
    uint8_t  fast_resent;
    uint8_t  no_rtt_sample;   /* outstanding at a timeout: an ack cannot be tied to one send (Karn) */
    uint32_t transmissions;
    int64_t  sent_us;
} send_slot;

typedef struct {
    uint8_t *data;
    uint16_t length;
    uint16_t offset;          /* bytes already read */
    uint8_t  present;
    uint8_t  is_fin;
} receive_slot;

struct tsw_utp_connection {
    tsw_utp_state state;
    tsw_utp_error error;
    tsw_utp_emit  emit;
    void         *emit_context;
    uint16_t      receive_id, send_id;
    uint16_t      seq_nr;             /* next sequence number to assign */
    uint16_t      oldest_unacked;
    uint16_t      initial_seq;
    uint16_t      ack_nr;             /* last in-order sequence received */
    uint16_t      deliver_seq;        /* first received packet not fully read */
    send_slot     send[TSW_UTP_SEND_SLOTS];
    size_t        send_bytes, window_bytes;   /* queued, in flight */
    int           packets_in_flight;          /* drives the retransmit timer (SYN and FIN carry 0 bytes) */
    receive_slot  receive[TSW_UTP_RECEIVE_SLOTS];
    size_t        receive_bytes;
    uint32_t      last_advertised;
    int           ack_pending;
    int           close_requested, fin_queued, fin_acked;
    uint16_t      fin_seq;
    int           peer_fin;
    uint16_t      peer_fin_seq;
    double        congestion_window;
    int           slow_start;
    uint32_t      peer_window;
    int64_t       rtt_us, rtt_var_us, timeout_us, timeout_deadline_us;
    int           timeouts;
    uint32_t      reply_micro;
    uint32_t      delay_min[2];       /* minimum delay sample this window and the last */
    int64_t       delay_window_start_us;
    int           duplicate_acks;
    int64_t       last_loss_us, last_received_us, last_sent_us, created_us, fin_acked_us, now_us;
    tsw_utp_connection_stats stats;
};

static int seq_in_range(uint16_t seq, uint16_t first, uint16_t count) { return (uint16_t)(seq - first) < count; }
static uint16_t outstanding(const tsw_utp_connection *c) { return (uint16_t)(c->seq_nr - c->oldest_unacked); }

static uint32_t advertised_window(const tsw_utp_connection *c) {
    return c->receive_bytes >= TSW_UTP_RECEIVE_BUFFER ? 0 : (uint32_t)(TSW_UTP_RECEIVE_BUFFER - c->receive_bytes);
}

/* Selective-ack bits for packets received past ack_nr + 1. @return its length in bytes (0: none). */
static uint8_t build_sack(const tsw_utp_connection *c, uint8_t sack[TSW_UTP_MAX_SACK]) {
    memset(sack, 0, TSW_UTP_MAX_SACK);
    int highest = -1;
    for (int i = 0; i < TSW_UTP_MAX_SACK * 8; i++) {
        uint16_t seq = (uint16_t)(c->ack_nr + 2 + i);
        if (!seq_in_range(seq, c->deliver_seq, TSW_UTP_RECEIVE_SLOTS)) break;
        if (c->receive[seq & RECEIVE_MASK].present) {
            sack[i / 8] |= (uint8_t)(1u << (i % 8));
            highest = i;
        }
    }
    return highest < 0 ? 0 : (uint8_t)((highest / 32 + 1) * 4);
}

static void send_packet(tsw_utp_connection *c, uint8_t type, uint16_t seq, const uint8_t *payload, size_t length, int64_t now_us) {
    tsw_utp_packet packet = { .type = type, .connection_id = type == TSW_UTP_ST_SYN ? c->receive_id : c->send_id,
                              .timestamp_us = (uint32_t)now_us, .timestamp_difference_us = c->reply_micro,
                              .window_size = advertised_window(c), .seq_nr = seq, .ack_nr = c->ack_nr,
                              .payload = payload, .payload_length = length };
    if (type != TSW_UTP_ST_SYN) packet.sack_length = build_sack(c, packet.sack);
    uint8_t datagram[TSW_UTP_MAX_PACKET];
    int bytes = tsw_utp_packet_encode(&packet, datagram, sizeof datagram);
    if (bytes < 0) return;
    c->emit(c->emit_context, datagram, (size_t)bytes);
    c->last_advertised = packet.window_size;
    c->last_sent_us = now_us;
    c->ack_pending = 0;
    c->stats.packets_sent++;
}

static void send_state(tsw_utp_connection *c, int64_t now_us) { send_packet(c, TSW_UTP_ST_STATE, c->seq_nr, NULL, 0, now_us); }

static void transmit(tsw_utp_connection *c, uint16_t seq, int64_t now_us) {
    send_slot *slot = &c->send[seq & SEND_MASK];
    if (slot->transmissions > 0) c->stats.packets_resent++;
    if (c->packets_in_flight == 0) c->timeout_deadline_us = now_us + c->timeout_us;
    send_packet(c, slot->type, seq, slot->data, slot->length, now_us);
    slot->transmissions++;
    slot->sent_us = now_us;
    slot->in_flight = 1;
    c->packets_in_flight++;
    c->window_bytes += slot->length;
}

/* Sends queued packets the congestion and peer windows allow, then a bare ack when one is still owed. */
static void flush(tsw_utp_connection *c, int64_t now_us) {
    if (c->state == TSW_UTP_CONNECTED) {
        double window = c->congestion_window < c->peer_window ? c->congestion_window : c->peer_window;
        for (uint16_t i = 0, count = outstanding(c); i < count; i++) {
            uint16_t seq = (uint16_t)(c->oldest_unacked + i);
            send_slot *slot = &c->send[seq & SEND_MASK];
            if (slot->acked || slot->in_flight) continue;
            if (c->packets_in_flight > 0 && (double)(c->window_bytes + slot->length) > window) break;
            transmit(c, seq, now_us);   /* with nothing in flight one packet always goes: zero-window probe */
        }
    }
    if (c->ack_pending && c->state != TSW_UTP_CLOSED) send_state(c, now_us);
}

static tsw_utp_connection *connection_new(tsw_utp_emit emit, void *emit_context, int64_t now_us) {
    tsw_utp_connection *c = calloc(1, sizeof *c);
    if (!c) return NULL;
    c->emit = emit;
    c->emit_context = emit_context;
    c->congestion_window = INITIAL_WINDOW;
    c->slow_start = 1;
    c->peer_window = TSW_UTP_RECEIVE_BUFFER;
    c->timeout_us = INITIAL_TIMEOUT_US;
    c->delay_min[0] = c->delay_min[1] = UINT32_MAX;
    c->delay_window_start_us = c->created_us = c->last_received_us = now_us;
    return c;
}

tsw_utp_connection *tsw_utp_connection_connect(uint16_t receive_id, uint16_t initial_seq, tsw_utp_emit emit,
                                               void *emit_context, int64_t now_us) {
    tsw_utp_connection *c = connection_new(emit, emit_context, now_us);
    if (!c) return NULL;
    c->state = TSW_UTP_SYN_SENT;
    c->receive_id = receive_id;
    c->send_id = (uint16_t)(receive_id + 1);
    c->initial_seq = c->oldest_unacked = initial_seq;
    c->seq_nr = (uint16_t)(initial_seq + 1);
    c->send[initial_seq & SEND_MASK].type = TSW_UTP_ST_SYN;
    transmit(c, initial_seq, now_us);
    return c;
}

tsw_utp_connection *tsw_utp_connection_accept(const tsw_utp_packet *syn, uint16_t initial_seq, tsw_utp_emit emit,
                                              void *emit_context, int64_t now_us) {
    if (syn->type != TSW_UTP_ST_SYN) return NULL;
    tsw_utp_connection *c = connection_new(emit, emit_context, now_us);
    if (!c) return NULL;
    c->state = TSW_UTP_SYN_RECEIVED;
    c->send_id = syn->connection_id;
    c->receive_id = (uint16_t)(syn->connection_id + 1);
    c->initial_seq = c->seq_nr = c->oldest_unacked = initial_seq;
    c->ack_nr = syn->seq_nr;
    c->deliver_seq = (uint16_t)(syn->seq_nr + 1);
    c->peer_window = syn->window_size;
    c->reply_micro = (uint32_t)now_us - syn->timestamp_us;
    send_state(c, now_us);
    return c;
}

void tsw_utp_connection_free(tsw_utp_connection *c) {
    if (!c) return;
    for (int i = 0; i < TSW_UTP_SEND_SLOTS; i++) free(c->send[i].data);
    for (int i = 0; i < TSW_UTP_RECEIVE_SLOTS; i++) free(c->receive[i].data);
    free(c);
}

uint16_t tsw_utp_connection_receive_id(const tsw_utp_connection *c) { return c->receive_id; }
uint16_t tsw_utp_connection_send_id(const tsw_utp_connection *c) { return c->send_id; }

static void update_rtt(tsw_utp_connection *c, int64_t sample_us) {
    if (c->rtt_us == 0) {
        c->rtt_us = sample_us;
        c->rtt_var_us = sample_us / 2;
    } else {
        int64_t error = c->rtt_us > sample_us ? c->rtt_us - sample_us : sample_us - c->rtt_us;
        c->rtt_var_us += (error - c->rtt_var_us) / 4;
        c->rtt_us += (sample_us - c->rtt_us) / 8;
    }
    int64_t timeout = c->rtt_us + 4 * c->rtt_var_us;
    c->timeout_us = timeout < MIN_TIMEOUT_US ? MIN_TIMEOUT_US : timeout;
}

/* Frees an acked slot; lowers *rtt_sample_us to its round trip when it was sent once. @return the bytes it held. */
static size_t release_slot(tsw_utp_connection *c, uint16_t seq, int64_t now_us, int64_t *rtt_sample_us) {
    send_slot *slot = &c->send[seq & SEND_MASK];
    size_t bytes = slot->length;
    if (slot->transmissions == 1 && !slot->no_rtt_sample && now_us - slot->sent_us < *rtt_sample_us) *rtt_sample_us = now_us - slot->sent_us;
    if (slot->in_flight) {
        c->window_bytes -= slot->length;
        c->packets_in_flight--;
    }
    if (slot->type == TSW_UTP_ST_FIN) {
        c->fin_acked = 1;
        c->fin_acked_us = now_us;
    }
    c->send_bytes -= slot->length;
    free(slot->data);
    memset(slot, 0, sizeof *slot);
    slot->acked = 1;
    return bytes;
}

static void on_loss(tsw_utp_connection *c, int64_t now_us) {
    if (now_us - c->last_loss_us < c->rtt_us) return;   /* at most one cut per round trip */
    c->last_loss_us = now_us;
    c->slow_start = 0;
    c->congestion_window = c->congestion_window / 2 < MIN_WINDOW ? MIN_WINDOW : c->congestion_window / 2;
}

static void resend_now(tsw_utp_connection *c, uint16_t seq, int64_t now_us) {
    send_slot *slot = &c->send[seq & SEND_MASK];
    if (slot->in_flight) {
        c->window_bytes -= slot->length;
        c->packets_in_flight--;
    }
    slot->in_flight = 0;
    slot->fast_resent = 1;
    c->stats.fast_resends++;
    transmit(c, seq, now_us);
}

/* Selective ack: marks acked packets; resends a hole with at least three acked packets after it. */
static size_t apply_sack(tsw_utp_connection *c, const tsw_utp_packet *p, int64_t now_us, int64_t *rtt_sample_us) {
    size_t acked_bytes = 0;
    int acked_after = 0, resends = 0;
    for (int i = p->sack_length * 8 - 1; i >= -1; i--) {   /* i = -1 is ack_nr + 1, never acked by the mask */
        uint16_t seq = (uint16_t)(p->ack_nr + 2 + i);
        if (!seq_in_range(seq, c->oldest_unacked, outstanding(c))) continue;
        send_slot *slot = &c->send[seq & SEND_MASK];
        if (i >= 0 && (p->sack[i / 8] >> (i % 8)) & 1) {
            acked_after++;
            if (!slot->acked) acked_bytes += release_slot(c, seq, now_us, rtt_sample_us);
        } else if (acked_after >= DUPLICATE_ACKS && !slot->acked && slot->transmissions > 0 && !slot->fast_resent &&
                   resends < MAX_RESENDS_PER_ACK) {
            resend_now(c, seq, now_us);
            resends++;
        }
    }
    if (resends) on_loss(c, now_us);
    return acked_bytes;
}

static void update_delay(tsw_utp_connection *c, uint32_t sample_us, int64_t now_us) {
    if (now_us - c->delay_window_start_us >= DELAY_WINDOW_US) {
        c->delay_min[1] = c->delay_min[0];
        c->delay_min[0] = UINT32_MAX;
        c->delay_window_start_us = now_us;
    }
    if (sample_us < c->delay_min[0]) c->delay_min[0] = sample_us;
}

/* LEDBAT: grow or shrink the window by how far the queuing delay is from the target. */
static void grow_window(tsw_utp_connection *c, size_t acked_bytes, uint32_t delay_sample_us) {
    uint32_t base = c->delay_min[0] < c->delay_min[1] ? c->delay_min[0] : c->delay_min[1];
    double queuing = delay_sample_us && base != UINT32_MAX ? (double)(int32_t)(delay_sample_us - base) : 0.0;
    if (queuing > TARGET_DELAY_US / 2) c->slow_start = 0;
    if (c->slow_start) {
        c->congestion_window += (double)acked_bytes;
    } else {
        double off_target = (TARGET_DELAY_US - queuing) / TARGET_DELAY_US;
        if (off_target > 1.0) off_target = 1.0;
        if (off_target < -1.0) off_target = -1.0;
        double acked = (double)acked_bytes, window = c->congestion_window;
        double window_factor = (acked < window ? acked : window) / (acked > window ? acked : window);
        c->congestion_window += MAX_GROWTH_PER_RTT * off_target * window_factor;
    }
    if (c->congestion_window < MIN_WINDOW) c->congestion_window = MIN_WINDOW;
    if (c->congestion_window > TSW_UTP_SEND_BUFFER) c->congestion_window = TSW_UTP_SEND_BUFFER;
}

/* Cumulative and selective acks, duplicate-ack resend, RTT, window. @return -1 when ack_nr is out of range.
 * RTT: the smallest sample of the packets this ack releases (the most recent one); packets held behind a hole
 * would give the hole's age, not the path's round trip. */
static int process_ack(tsw_utp_connection *c, const tsw_utp_packet *p, int64_t now_us) {
    uint16_t newly = (uint16_t)(p->ack_nr - (uint16_t)(c->oldest_unacked - 1));
    if (newly > outstanding(c)) return -1;
    size_t acked_bytes = 0;
    int64_t rtt_sample_us = INT64_MAX;
    for (uint16_t i = 0; i < newly; i++) {
        if (!c->send[c->oldest_unacked & SEND_MASK].acked) acked_bytes += release_slot(c, c->oldest_unacked, now_us, &rtt_sample_us);
        memset(&c->send[c->oldest_unacked & SEND_MASK], 0, sizeof(send_slot));
        c->oldest_unacked++;
    }
    acked_bytes += apply_sack(c, p, now_us, &rtt_sample_us);
    if (rtt_sample_us != INT64_MAX) update_rtt(c, rtt_sample_us);
    while (outstanding(c) > 0 && c->send[c->oldest_unacked & SEND_MASK].acked) {
        memset(&c->send[c->oldest_unacked & SEND_MASK], 0, sizeof(send_slot));
        c->oldest_unacked++;
    }
    if (newly > 0) {   /* the path works again: drop the timeout backoff (as libutp does) */
        c->duplicate_acks = 0;
        c->timeouts = 0;
        int64_t computed = c->rtt_us ? c->rtt_us + 4 * c->rtt_var_us : INITIAL_TIMEOUT_US;
        c->timeout_us = computed < MIN_TIMEOUT_US ? MIN_TIMEOUT_US : computed;
        c->timeout_deadline_us = now_us + c->timeout_us;
    } else if (p->type == TSW_UTP_ST_STATE && p->window_size == c->peer_window && c->packets_in_flight > 0 &&   /* not a window update */
               ++c->duplicate_acks == DUPLICATE_ACKS && !c->send[c->oldest_unacked & SEND_MASK].fast_resent) {
        resend_now(c, c->oldest_unacked, now_us);
        on_loss(c, now_us);
    }
    if (p->timestamp_difference_us) update_delay(c, p->timestamp_difference_us, now_us);
    if (acked_bytes > 0) grow_window(c, acked_bytes, p->timestamp_difference_us);
    return 0;
}

/* Stores a DATA or FIN packet and advances ack_nr over the contiguous run. */
static void take_data(tsw_utp_connection *c, const tsw_utp_packet *p) {
    c->ack_pending = 1;
    uint16_t seq = p->seq_nr;
    if (!seq_in_range(seq, (uint16_t)(c->ack_nr + 1), TSW_UTP_RECEIVE_SLOTS)) return;   /* old duplicate or too far */
    if (!seq_in_range(seq, c->deliver_seq, TSW_UTP_RECEIVE_SLOTS)) return;             /* beyond the buffer */
    if (c->peer_fin && (uint16_t)(seq - c->peer_fin_seq) - 1u < 0x7fffu) return;         /* past the peer's FIN */
    receive_slot *slot = &c->receive[seq & RECEIVE_MASK];
    size_t length = p->type == TSW_UTP_ST_FIN ? 0 : p->payload_length;
    if (slot->present || length > TSW_UTP_MAX_PAYLOAD || c->receive_bytes + length > TSW_UTP_RECEIVE_BUFFER) return;
    if (length > 0) {
        slot->data = malloc(length);
        if (!slot->data) return;
        memcpy(slot->data, p->payload, length);
    }
    slot->length = (uint16_t)length;
    slot->offset = 0;
    slot->present = 1;
    slot->is_fin = p->type == TSW_UTP_ST_FIN;
    if (slot->is_fin) {
        c->peer_fin = 1;
        c->peer_fin_seq = seq;
    }
    c->receive_bytes += length;
    c->stats.packets_received++;
    while (c->receive[(uint16_t)(c->ack_nr + 1) & RECEIVE_MASK].present &&
           seq_in_range((uint16_t)(c->ack_nr + 1), c->deliver_seq, TSW_UTP_RECEIVE_SLOTS)) {
        c->ack_nr++;
        if (c->receive[c->ack_nr & RECEIVE_MASK].is_fin) break;
    }
}

/* State changes driven by the packet type. @return -1 to ignore the packet. */
static int handle_handshake(tsw_utp_connection *c, const tsw_utp_packet *p, int64_t now_us) {
    if (p->type == TSW_UTP_ST_SYN) {
        if (c->state == TSW_UTP_SYN_RECEIVED && p->seq_nr == c->ack_nr) {   /* our state was lost: answer again */
            c->created_us = now_us;                                         /* the peer is still trying */
            send_state(c, now_us);
        }
        return -1;
    }
    if (c->state == TSW_UTP_SYN_SENT) {
        if (p->type != TSW_UTP_ST_STATE || p->ack_nr != c->initial_seq) return -1;
        c->state = TSW_UTP_CONNECTED;
        c->ack_nr = (uint16_t)(p->seq_nr - 1);
        c->deliver_seq = p->seq_nr;
    } else if (c->state == TSW_UTP_SYN_RECEIVED) {
        if (p->type != TSW_UTP_ST_DATA || p->ack_nr != (uint16_t)(c->initial_seq - 1)) return -1;
        c->state = TSW_UTP_CONNECTED;
    }
    return 0;
}

int tsw_utp_connection_receive(tsw_utp_connection *c, const tsw_utp_packet *p, int64_t now_us) {
    if (c->state == TSW_UTP_CLOSED) return -1;
    if (p->type == TSW_UTP_ST_RESET) {
        c->state = TSW_UTP_CLOSED;
        c->error = TSW_UTP_RESET;
        return 0;
    }
    if (handle_handshake(c, p, now_us) != 0 || process_ack(c, p, now_us) != 0) return -1;
    c->last_received_us = now_us;
    c->reply_micro = (uint32_t)now_us - p->timestamp_us;
    c->peer_window = p->window_size;
    if (p->type == TSW_UTP_ST_DATA || p->type == TSW_UTP_ST_FIN) take_data(c, p);
    flush(c, now_us);
    return 0;
}

static void on_timeout(tsw_utp_connection *c, int64_t now_us) {
    int limit = c->state == TSW_UTP_SYN_SENT ? MAX_TIMEOUTS_CONNECTING : MAX_TIMEOUTS;
    c->stats.timeouts++;
    if (++c->timeouts > limit) {
        c->state = TSW_UTP_CLOSED;
        c->error = TSW_UTP_TIMED_OUT;
        return;
    }
    c->timeout_us = c->timeout_us * 2 > MAX_TIMEOUT_US ? MAX_TIMEOUT_US : c->timeout_us * 2;
    c->congestion_window = MIN_WINDOW;
    c->slow_start = 0;
    for (uint16_t i = 0, count = outstanding(c); i < count; i++) {
        send_slot *slot = &c->send[(uint16_t)(c->oldest_unacked + i) & SEND_MASK];
        slot->in_flight = 0;
        slot->no_rtt_sample = 1;
    }
    c->window_bytes = 0;
    c->packets_in_flight = 0;
    if (outstanding(c) > 0 && !c->send[c->oldest_unacked & SEND_MASK].acked) transmit(c, c->oldest_unacked, now_us);
    c->timeout_deadline_us = now_us + c->timeout_us;
}

static void queue_fin(tsw_utp_connection *c, int64_t now_us) {
    if (!c->close_requested || c->fin_queued || outstanding(c) >= TSW_UTP_SEND_SLOTS) return;
    c->fin_queued = 1;
    c->fin_seq = c->seq_nr;
    send_slot *slot = &c->send[c->seq_nr & SEND_MASK];
    memset(slot, 0, sizeof *slot);
    slot->type = TSW_UTP_ST_FIN;
    c->seq_nr++;
    flush(c, now_us);
}

void tsw_utp_connection_tick(tsw_utp_connection *c, int64_t now_us) {
    c->now_us = now_us;
    if (c->state == TSW_UTP_CLOSED) return;
    if ((c->state == TSW_UTP_SYN_RECEIVED && now_us - c->created_us >= HALF_OPEN_TIMEOUT_US) ||
        now_us - c->last_received_us >= IDLE_TIMEOUT_US) {
        c->state = TSW_UTP_CLOSED;
        c->error = TSW_UTP_TIMED_OUT;
        return;
    }
    if (c->packets_in_flight > 0 && now_us >= c->timeout_deadline_us) on_timeout(c, now_us);
    if (c->state != TSW_UTP_CONNECTED) return;
    queue_fin(c, now_us);
    if (now_us - c->last_sent_us >= KEEPALIVE_US) c->ack_pending = 1;
    flush(c, now_us);
}

/* Room in the last packet while it is unsent (more bytes can join it). */
static size_t tail_space(const tsw_utp_connection *c) {
    const send_slot *tail = &c->send[(uint16_t)(c->seq_nr - 1) & SEND_MASK];
    int open = outstanding(c) > 0 && tail->data && !tail->acked && tail->transmissions == 0;
    return open ? (size_t)(TSW_UTP_PAYLOAD - tail->length) : 0;
}

/* Exact: tsw_utp_connection_write takes every byte of it (the last slot stays free for the FIN). */
size_t tsw_utp_connection_send_room(const tsw_utp_connection *c) {
    if (c->state != TSW_UTP_CONNECTED || c->close_requested || c->send_bytes >= TSW_UTP_SEND_BUFFER) return 0;
    size_t free_slots = outstanding(c) < TSW_UTP_SEND_SLOTS - 1 ? (size_t)(TSW_UTP_SEND_SLOTS - 1 - outstanding(c)) : 0;
    size_t room = free_slots * TSW_UTP_PAYLOAD + tail_space(c);
    return room < TSW_UTP_SEND_BUFFER - c->send_bytes ? room : TSW_UTP_SEND_BUFFER - c->send_bytes;
}

/* Appends to the last packet while it is unsent and not full; otherwise starts a new one. @return bytes taken. */
static size_t queue_bytes(tsw_utp_connection *c, const uint8_t *bytes, size_t length) {
    send_slot *slot = &c->send[(uint16_t)(c->seq_nr - 1) & SEND_MASK];
    if (tail_space(c) == 0) {
        if (outstanding(c) >= TSW_UTP_SEND_SLOTS - 1) return 0;   /* the last slot is kept for the FIN */
        slot = &c->send[c->seq_nr & SEND_MASK];
        memset(slot, 0, sizeof *slot);
        slot->type = TSW_UTP_ST_DATA;
        slot->data = malloc(TSW_UTP_PAYLOAD);
        if (!slot->data) return 0;
        c->seq_nr++;
    }
    size_t take = TSW_UTP_PAYLOAD - slot->length;
    if (take > length) take = length;
    if (take > TSW_UTP_SEND_BUFFER - c->send_bytes) take = TSW_UTP_SEND_BUFFER - c->send_bytes;
    memcpy(slot->data + slot->length, bytes, take);
    slot->length = (uint16_t)(slot->length + take);
    c->send_bytes += take;
    return take;
}

size_t tsw_utp_connection_write(tsw_utp_connection *c, const uint8_t *bytes, size_t length, int64_t now_us) {
    size_t taken = 0;
    while (taken < length && tsw_utp_connection_send_room(c) > 0) {
        size_t step = queue_bytes(c, bytes + taken, length - taken);
        if (step == 0) break;
        taken += step;
    }
    flush(c, now_us);
    return taken;
}

/* Frees fully read packets at the front. */
static void drop_read_packets(tsw_utp_connection *c) {
    while ((uint16_t)(c->ack_nr - c->deliver_seq) < 0x8000u) {   /* deliver_seq ≤ ack_nr */
        receive_slot *slot = &c->receive[c->deliver_seq & RECEIVE_MASK];
        if (!slot->present || slot->is_fin || slot->offset < slot->length) return;
        free(slot->data);
        memset(slot, 0, sizeof *slot);
        c->deliver_seq++;
    }
}

size_t tsw_utp_connection_peek(tsw_utp_connection *c, const uint8_t **bytes) {
    drop_read_packets(c);
    if ((uint16_t)(c->ack_nr - c->deliver_seq) >= 0x8000u) return 0;   /* nothing in order yet */
    receive_slot *slot = &c->receive[c->deliver_seq & RECEIVE_MASK];
    if (!slot->present || slot->is_fin) return 0;
    *bytes = slot->data + slot->offset;
    return (size_t)(slot->length - slot->offset);
}

void tsw_utp_connection_consume(tsw_utp_connection *c, size_t count, int64_t now_us) {
    receive_slot *slot = &c->receive[c->deliver_seq & RECEIVE_MASK];
    if (!slot->present || count > (size_t)(slot->length - slot->offset)) return;
    slot->offset = (uint16_t)(slot->offset + count);
    c->receive_bytes -= count;
    drop_read_packets(c);
    if (c->state == TSW_UTP_CONNECTED && c->last_advertised < TSW_UTP_PAYLOAD && advertised_window(c) >= 4 * TSW_UTP_PAYLOAD) {
        c->ack_pending = 1;   /* the window reopened: tell the peer */
        flush(c, now_us);
    }
}

void tsw_utp_connection_close(tsw_utp_connection *c, int64_t now_us) {
    c->close_requested = 1;
    if (c->state == TSW_UTP_CONNECTED) queue_fin(c, now_us);
}

void tsw_utp_connection_reset(tsw_utp_connection *c, int64_t now_us) {
    if (c->state == TSW_UTP_CLOSED) return;
    send_packet(c, TSW_UTP_ST_RESET, c->seq_nr, NULL, 0, now_us);
    c->state = TSW_UTP_CLOSED;
}

tsw_utp_state tsw_utp_connection_state(const tsw_utp_connection *c) { return c->state; }
tsw_utp_error tsw_utp_connection_error(const tsw_utp_connection *c) { return c->error; }

int tsw_utp_connection_peer_finished(const tsw_utp_connection *c) {
    return c->peer_fin && c->ack_nr == c->peer_fin_seq && c->deliver_seq == c->peer_fin_seq;
}

int tsw_utp_connection_done(const tsw_utp_connection *c) {
    if (c->state == TSW_UTP_CLOSED) return 1;
    return c->fin_acked && (tsw_utp_connection_peer_finished(c) || c->now_us - c->fin_acked_us >= FIN_LINGER_US);
}

void tsw_utp_connection_get_stats(const tsw_utp_connection *c, tsw_utp_connection_stats *stats) {
    *stats = c->stats;
    stats->congestion_window = (uint32_t)c->congestion_window;
    stats->rtt_us = (uint32_t)c->rtt_us;
}
