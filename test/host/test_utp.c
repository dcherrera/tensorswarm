/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file test_utp.c
 * @brief Tests for uTP (BEP 29): packet encode / parse and its refusals; two connections over a simulated link with
 *        delay, a bottleneck, loss, duplication and reordering (bytes equal both ways, FINs close both ends); hostile
 *        packets (ack out of range, spoofed first data, data past the window); the engine over loopback UDP (stream
 *        through socketpairs, EOF on close) and its half-open cap.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/utp/tsw_utp.h"
#include "../../src/utp/tsw_utp_connection.h"
#include "../../src/utp/tsw_utp_packet.h"
#include "../../src/net/tsw_clock.h"
#include "tsw_test_check.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* ---- packets ------------------------------------------------------------------------------------------------- */

static void test_packets(void) {
    uint8_t payload[5] = { 1, 2, 3, 4, 5 }, datagram[200];
    tsw_utp_packet packet = { .type = TSW_UTP_ST_DATA, .connection_id = 0xbeef, .timestamp_us = 0x01020304,
                              .timestamp_difference_us = 7, .window_size = 65536, .seq_nr = 0xfffe, .ack_nr = 3,
                              .sack_length = 4, .payload = payload, .payload_length = 5 };
    packet.sack[0] = 0x81;
    int length = tsw_utp_packet_encode(&packet, datagram, sizeof datagram);
    TSW_CHECK(length == 20 + 6 + 5);
    TSW_CHECK(datagram[0] == 0x01 && datagram[1] == 1 && datagram[2] == 0xbe && datagram[3] == 0xef);
    tsw_utp_packet parsed;
    TSW_CHECK(tsw_utp_packet_parse(datagram, (size_t)length, &parsed) == 0);
    TSW_CHECK(parsed.type == TSW_UTP_ST_DATA && parsed.connection_id == 0xbeef && parsed.timestamp_us == 0x01020304);
    TSW_CHECK(parsed.window_size == 65536 && parsed.seq_nr == 0xfffe && parsed.ack_nr == 3 && parsed.sack_length == 4);
    TSW_CHECK(parsed.sack[0] == 0x81 && parsed.payload_length == 5 && memcmp(parsed.payload, payload, 5) == 0);
    TSW_CHECK(tsw_utp_looks_like_packet(datagram, (size_t)length));
    TSW_CHECK(!tsw_utp_looks_like_packet((const uint8_t *)"d1:ad2:id20:", 12));   /* DHT bencode stays DHT */

    uint8_t bad[64];
    memcpy(bad, datagram, 31);
    TSW_CHECK(tsw_utp_packet_parse(bad, 19, &parsed) != 0);                 /* short */
    bad[0] = 0x02;
    TSW_CHECK(tsw_utp_packet_parse(bad, 31, &parsed) != 0);                 /* version 2 */
    bad[0] = 0x51;
    TSW_CHECK(tsw_utp_packet_parse(bad, 31, &parsed) != 0);                 /* type 5 */
    bad[0] = 0x01;
    bad[21] = 3;
    TSW_CHECK(tsw_utp_packet_parse(bad, 31, &parsed) != 0);                 /* sack length not a multiple of 4 */
    bad[21] = 40;
    TSW_CHECK(tsw_utp_packet_parse(bad, 31, &parsed) != 0);                 /* extension runs past the end */
    bad[21] = 4;
    bad[20] = 1;   /* a second selective ack follows */
    TSW_CHECK(tsw_utp_packet_parse(bad, 26, &parsed) != 0);                 /* chain cut short */
    memcpy(bad + 26, (const uint8_t[]){ 0, 4, 0, 0, 0, 0 }, 6);
    TSW_CHECK(tsw_utp_packet_parse(bad, 32, &parsed) != 0);                 /* two selective acks */
    memcpy(bad + 20, (const uint8_t[]){ 0, 2, 9, 9 }, 4);
    bad[1] = 77;                                                            /* an unknown extension is skipped */
    TSW_CHECK(tsw_utp_packet_parse(bad, 24, &parsed) == 0 && parsed.sack_length == 0 && parsed.payload_length == 0);
    uint8_t long_sack[20 + 2 + 40];
    memset(long_sack, 0, sizeof long_sack);
    long_sack[0] = 0x21;
    long_sack[1] = 1;
    long_sack[21] = 40;
    TSW_CHECK(tsw_utp_packet_parse(long_sack, sizeof long_sack, &parsed) == 0 && parsed.sack_length == TSW_UTP_MAX_SACK);
    packet.sack_length = 6;
    TSW_CHECK(tsw_utp_packet_encode(&packet, datagram, sizeof datagram) < 0);
    packet.sack_length = 0;
    TSW_CHECK(tsw_utp_packet_encode(&packet, datagram, 24) < 0);            /* capacity */
}

/* ---- a simulated link ---------------------------------------------------------------------------------------- */

#define LINK_QUEUE 8192

typedef struct {
    uint8_t bytes[TSW_UTP_MAX_PACKET];
    size_t  length;
    int64_t deliver_us;
    int     to;
} link_packet;

typedef struct {
    link_packet *queue;
    int          count;
    uint64_t     random_state;
    int          loss_percent, duplicate_percent;
    int64_t      delay_us, jitter_us, per_packet_us;   /* one-way delay, reorder spread, bottleneck */
    int64_t      next_free_us[2];
    int64_t      now_us;
    uint64_t     dropped;
} sim_link;

typedef struct {
    sim_link *link;
    int       side;   /* 0: initiator A, 1: acceptor B */
} sim_endpoint;

static uint32_t sim_random(sim_link *link) {
    link->random_state ^= link->random_state << 13;
    link->random_state ^= link->random_state >> 7;
    link->random_state ^= link->random_state << 17;
    return (uint32_t)(link->random_state >> 32);
}

static void sim_enqueue(sim_link *link, int to, const uint8_t *bytes, size_t length) {
    if (link->count >= LINK_QUEUE) {
        link->dropped++;
        return;
    }
    int64_t start = link->now_us > link->next_free_us[to] ? link->now_us : link->next_free_us[to];
    link->next_free_us[to] = start + link->per_packet_us;
    link_packet *packet = &link->queue[link->count++];
    memcpy(packet->bytes, bytes, length);
    packet->length = length;
    packet->deliver_us = link->next_free_us[to] + link->delay_us + (link->jitter_us ? sim_random(link) % link->jitter_us : 0);
    packet->to = to;
}

static void sim_emit(void *context, const uint8_t *datagram, size_t length) {
    sim_endpoint *from = context;
    sim_link *link = from->link;
    if ((int)(sim_random(link) % 100) < link->loss_percent) {
        link->dropped++;
        return;
    }
    sim_enqueue(link, 1 - from->side, datagram, length);
    if ((int)(sim_random(link) % 100) < link->duplicate_percent) sim_enqueue(link, 1 - from->side, datagram, length);
}

typedef struct {
    tsw_utp_connection *connection;
    const uint8_t      *send_bytes;
    size_t              send_total, sent;
    uint8_t            *received;
    size_t              receive_total, received_count;
    int                 closed;
} sim_side;

static void sim_pump(sim_side *side, int64_t now) {
    if (!side->connection) return;
    if (side->sent < side->send_total)
        side->sent += tsw_utp_connection_write(side->connection, side->send_bytes + side->sent, side->send_total - side->sent, now);
    if (side->sent == side->send_total && !side->closed && tsw_utp_connection_state(side->connection) == TSW_UTP_CONNECTED) {
        tsw_utp_connection_close(side->connection, now);
        side->closed = 1;
    }
    const uint8_t *bytes;
    size_t length;
    while ((length = tsw_utp_connection_peek(side->connection, &bytes)) > 0) {
        if (side->received_count + length > side->receive_total) length = side->receive_total - side->received_count;
        if (length == 0) break;
        memcpy(side->received + side->received_count, bytes, length);
        side->received_count += length;
        tsw_utp_connection_consume(side->connection, length, now);
    }
    tsw_utp_connection_tick(side->connection, now);
}

/* Delivers due packets in delivery-time order (B is created by the first SYN). */
static void sim_deliver(sim_link *link, sim_side sides[2], sim_endpoint endpoints[2]) {
    for (;;) {
        int next = -1;
        for (int i = 0; i < link->count; i++)
            if (link->queue[i].deliver_us <= link->now_us && (next < 0 || link->queue[i].deliver_us < link->queue[next].deliver_us)) next = i;
        if (next < 0) return;
        link_packet packet = link->queue[next];
        memmove(&link->queue[next], &link->queue[next + 1], (size_t)(link->count - next - 1) * sizeof packet);
        link->count--;
        tsw_utp_packet parsed;
        if (tsw_utp_packet_parse(packet.bytes, packet.length, &parsed) != 0) continue;
        sim_side *to = &sides[packet.to];
        if (packet.to == 1 && parsed.type == TSW_UTP_ST_SYN &&
            (!to->connection || tsw_utp_connection_state(to->connection) == TSW_UTP_CLOSED)) {   /* as the engine does */
            tsw_utp_connection_free(to->connection);
            to->connection = tsw_utp_connection_accept(&parsed, 0x7000, sim_emit, &endpoints[1], link->now_us);
        }
        else if (to->connection)
            tsw_utp_connection_receive(to->connection, &parsed, link->now_us);
    }
}

typedef struct {
    int      completed;
    int64_t  elapsed_us;
    uint64_t resent, timeouts;
    uint32_t rtt_us;
} sim_result;

/* A sends a_bytes to B and B sends b_bytes to A over the link; both close when done. */
static sim_result run_transfer(sim_link *link, size_t a_bytes, size_t b_bytes) {
    sim_result result = { 0 };
    uint8_t *a_data = malloc(a_bytes), *b_data = malloc(b_bytes);
    sim_side sides[2] = { { .send_bytes = a_data, .send_total = a_bytes, .received = malloc(b_bytes), .receive_total = b_bytes },
                          { .send_bytes = b_data, .send_total = b_bytes, .received = malloc(a_bytes), .receive_total = a_bytes } };
    for (size_t i = 0; i < a_bytes; i++) a_data[i] = (uint8_t)(i * 31 + 7);
    for (size_t i = 0; i < b_bytes; i++) b_data[i] = (uint8_t)(i * 17 + 3);
    sim_endpoint endpoints[2] = { { link, 0 }, { link, 1 } };
    link->queue = calloc(LINK_QUEUE, sizeof *link->queue);
    sides[0].connection = tsw_utp_connection_connect(0x1234, 0xfff0, sim_emit, &endpoints[0], 0);
    for (link->now_us = 0; link->now_us < 600 * 1000000LL; link->now_us += 500) {
        sim_deliver(link, sides, endpoints);
        sim_pump(&sides[0], link->now_us);
        sim_pump(&sides[1], link->now_us);
        if (sides[1].connection && tsw_utp_connection_done(sides[0].connection) && tsw_utp_connection_done(sides[1].connection)) break;
    }
    result.elapsed_us = link->now_us;
    result.completed = sides[1].connection && sides[0].received_count == b_bytes && sides[1].received_count == a_bytes &&
                       memcmp(sides[0].received, b_data, b_bytes) == 0 && memcmp(sides[1].received, a_data, a_bytes) == 0 &&
                       tsw_utp_connection_peer_finished(sides[0].connection) && tsw_utp_connection_peer_finished(sides[1].connection) &&
                       tsw_utp_connection_error(sides[0].connection) == TSW_UTP_NO_ERROR &&
                       tsw_utp_connection_error(sides[1].connection) == TSW_UTP_NO_ERROR;
    tsw_utp_connection_stats stats[2];
    tsw_utp_connection_get_stats(sides[0].connection, &stats[0]);
    if (sides[1].connection) tsw_utp_connection_get_stats(sides[1].connection, &stats[1]);
    else memset(&stats[1], 0, sizeof stats[1]);
    result.resent = stats[0].packets_resent + stats[1].packets_resent;
    result.timeouts = stats[0].timeouts + stats[1].timeouts;
    result.rtt_us = stats[0].rtt_us;
    for (int s = 0; s < 2; s++) {
        tsw_utp_connection_free(sides[s].connection);
        free(sides[s].received);
    }
    free(a_data);
    free(b_data);
    free(link->queue);
    return result;
}

static void test_simulated_link(void) {
    struct { const char *name; int loss, duplicate; int64_t delay, jitter, per_packet; size_t a_bytes, b_bytes; } cases[] = {
        { "clean, 20 ms",                    0, 0, 20000, 0,     0,   3u << 20, 1u << 20 },
        { "bottleneck 12 MB/s, 20 ms",       0, 0, 20000, 0,     100, 3u << 20, 1u << 20 },
        { "5% loss",                         5, 0, 20000, 0,     100, 3u << 20, 1u << 20 },
        { "10% loss, duplicates, reorder",   10, 5, 20000, 15000, 100, 3u << 20, 1u << 20 },
        { "30% loss, 256 KiB each way",      30, 0, 5000,  2000,  0,   256u << 10, 256u << 10 },
    };
    for (size_t c = 0; c < sizeof cases / sizeof cases[0]; c++) {
        sim_link link = { .random_state = 0x9e3779b97f4a7c15ull + c, .loss_percent = cases[c].loss,
                          .duplicate_percent = cases[c].duplicate, .delay_us = cases[c].delay, .jitter_us = cases[c].jitter,
                          .per_packet_us = cases[c].per_packet };
        sim_result result = run_transfer(&link, cases[c].a_bytes, cases[c].b_bytes);
        printf("utp sim: %-32s %s in %.2f s (simulated), %llu resent, %llu timeouts, %llu dropped, rtt %.1f ms\n",
               cases[c].name, result.completed ? "complete" : "INCOMPLETE", (double)result.elapsed_us / 1e6,
               (unsigned long long)result.resent, (unsigned long long)result.timeouts, (unsigned long long)link.dropped,
               result.rtt_us / 1000.0);
        TSW_CHECK(result.completed);
        if (cases[c].loss) TSW_CHECK(result.resent > 0);
        if (c == 1) TSW_CHECK(result.rtt_us < 400000);   /* LEDBAT keeps the bottleneck queue near its 100 ms target */
    }
}

/* ---- hostile packets ----------------------------------------------------------------------------------------- */

typedef struct {
    uint8_t last[TSW_UTP_MAX_PACKET];
    size_t  last_length;
    int     count;
} capture;

static void capture_emit(void *context, const uint8_t *datagram, size_t length) {
    capture *into = context;
    memcpy(into->last, datagram, length);
    into->last_length = length;
    into->count++;
}

static void test_hostile_packets(void) {
    capture a_out = { 0 }, b_out = { 0 };
    tsw_utp_connection *a = tsw_utp_connection_connect(100, 500, capture_emit, &a_out, 0);
    tsw_utp_packet syn, state, packet;
    TSW_CHECK(a && tsw_utp_packet_parse(a_out.last, a_out.last_length, &syn) == 0 && syn.type == TSW_UTP_ST_SYN);
    tsw_utp_connection *b = tsw_utp_connection_accept(&syn, 9000, capture_emit, &b_out, 0);
    TSW_CHECK(b && tsw_utp_connection_state(b) == TSW_UTP_SYN_RECEIVED);

    /* first data that does not ack our random sequence (a spoofed source) is ignored */
    uint8_t byte = 'x';
    packet = (tsw_utp_packet){ .type = TSW_UTP_ST_DATA, .connection_id = 101, .seq_nr = 501, .ack_nr = 1234,
                               .window_size = 100000, .payload = &byte, .payload_length = 1 };
    TSW_CHECK(tsw_utp_connection_receive(b, &packet, 1000) != 0 && tsw_utp_connection_state(b) == TSW_UTP_SYN_RECEIVED);

    TSW_CHECK(tsw_utp_packet_parse(b_out.last, b_out.last_length, &state) == 0 && state.seq_nr == 9000 && state.ack_nr == 500);
    TSW_CHECK(tsw_utp_connection_receive(a, &state, 2000) == 0 && tsw_utp_connection_state(a) == TSW_UTP_CONNECTED);
    TSW_CHECK(tsw_utp_connection_write(a, &byte, 1, 2000) == 1);
    TSW_CHECK(tsw_utp_packet_parse(a_out.last, a_out.last_length, &packet) == 0 && packet.ack_nr == 8999);
    TSW_CHECK(tsw_utp_connection_receive(b, &packet, 3000) == 0 && tsw_utp_connection_state(b) == TSW_UTP_CONNECTED);

    /* an ack for packets never sent is ignored */
    packet = (tsw_utp_packet){ .type = TSW_UTP_ST_STATE, .connection_id = 100, .seq_nr = 9000, .ack_nr = 700,
                               .window_size = 100000 };
    TSW_CHECK(tsw_utp_connection_receive(a, &packet, 4000) != 0);

    /* data far past the window is dropped; in-window out-of-order data is held only up to the receive buffer */
    uint8_t block[TSW_UTP_PAYLOAD];
    memset(block, 'y', sizeof block);
    int held_before = b_out.count;
    for (int i = 0; i < 400; i++) {
        packet = (tsw_utp_packet){ .type = TSW_UTP_ST_DATA, .connection_id = 101, .seq_nr = (uint16_t)(503 + i), .ack_nr = 8999,
                                   .window_size = 100000, .payload = block, .payload_length = sizeof block };
        tsw_utp_connection_receive(b, &packet, 5000);
    }
    TSW_CHECK(b_out.count > held_before);
    TSW_CHECK(tsw_utp_packet_parse(b_out.last, b_out.last_length, &packet) == 0);
    TSW_CHECK(packet.window_size <= TSW_UTP_RECEIVE_BUFFER && packet.window_size < 2 * TSW_UTP_PAYLOAD);   /* full */
    TSW_CHECK(packet.ack_nr == 501);    /* seq 502 never came: nothing past it is readable */
    const uint8_t *bytes;
    TSW_CHECK(tsw_utp_connection_peek(b, &bytes) == 1 && bytes[0] == 'x');

    /* a reset closes */
    packet = (tsw_utp_packet){ .type = TSW_UTP_ST_RESET, .connection_id = 101 };
    TSW_CHECK(tsw_utp_connection_receive(b, &packet, 6000) == 0 && tsw_utp_connection_error(b) == TSW_UTP_RESET);
    tsw_utp_connection_free(a);
    tsw_utp_connection_free(b);
}

/* ---- the engine over loopback -------------------------------------------------------------------------------- */

#define ENGINE_BYTES (4u << 20)

typedef struct {
    int      fd;
    uint8_t *bytes;
    size_t   length;
    int      ok;
} stream_job;

static void *write_stream(void *argument) {
    stream_job *job = argument;
    size_t sent = 0;
    while (sent < job->length) {
        ssize_t n = send(job->fd, job->bytes + sent, job->length - sent, 0);
        if (n <= 0) return NULL;
        sent += (size_t)n;
    }
    shutdown(job->fd, SHUT_WR);
    job->ok = 1;
    return NULL;
}

static size_t read_stream(int fd, uint8_t *into, size_t capacity, int timeout_ms) {
    size_t got = 0;
    int64_t deadline = tsw_clock_ms() + timeout_ms;
    while (tsw_clock_ms() < deadline) {
        struct pollfd watch = { fd, POLLIN, 0 };
        if (poll(&watch, 1, 100) <= 0) continue;
        ssize_t n = recv(fd, into + got, capacity - got, 0);
        if (n <= 0) return got;   /* EOF */
        got += (size_t)n;
        if (got == capacity) {
            uint8_t extra;
            return recv(fd, &extra, 1, 0) == 0 ? got : capacity + 1;
        }
    }
    return got;
}

static int wait_accept(tsw_utp *server, int timeout_ms) {
    struct pollfd watch = { tsw_utp_accept_poll_fd(server), POLLIN, 0 };
    if (poll(&watch, 1, timeout_ms) <= 0) return -1;
    struct sockaddr_storage from;
    return tsw_utp_accept(server, &from);
}

static void test_engine_loopback(void) {
    tsw_utp_config server_config = { .accept_incoming = 1 }, client_config = { 0 };
    tsw_utp *server = tsw_utp_start(&server_config), *client = tsw_utp_start(&client_config);
    TSW_CHECK(server && client && tsw_utp_local_port(server) > 0);
    if (!server || !client) return;
    int client_fd = tsw_utp_connect(client, "127.0.0.1", tsw_utp_local_port(server), 5000);
    TSW_CHECK(client_fd >= 0);
    stream_job job = { client_fd, malloc(ENGINE_BYTES), ENGINE_BYTES, 0 };
    for (size_t i = 0; i < ENGINE_BYTES; i++) job.bytes[i] = (uint8_t)(i ^ (i >> 9));
    pthread_t writer;
    pthread_create(&writer, NULL, write_stream, &job);
    int server_fd = wait_accept(server, 5000);
    TSW_CHECK(server_fd >= 0);
    uint8_t *received = malloc(ENGINE_BYTES + 1);
    int64_t started = tsw_clock_ms();
    size_t got = server_fd >= 0 ? read_stream(server_fd, received, ENGINE_BYTES, 30000) : 0;
    double seconds = (double)(tsw_clock_ms() - started) / 1000.0;
    printf("utp engine: %zu bytes over loopback in %.2f s (%.1f MB/s)\n", got, seconds, got / 1e6 / (seconds > 0 ? seconds : 1));
    TSW_CHECK(got == ENGINE_BYTES && memcmp(received, job.bytes, ENGINE_BYTES) == 0);   /* then EOF from our FIN */
    pthread_join(writer, NULL);
    TSW_CHECK(job.ok);
    const char reply[] = "reply";
    TSW_CHECK(server_fd >= 0 && send(server_fd, reply, sizeof reply, 0) == (ssize_t)sizeof reply);
    if (server_fd >= 0) close(server_fd);
    uint8_t back[16];
    TSW_CHECK(read_stream(client_fd, back, sizeof back, 5000) == sizeof reply && memcmp(back, reply, sizeof reply) == 0);
    close(client_fd);
    free(job.bytes);
    free(received);

    /* nothing listens on a client engine: a connect to it fails */
    TSW_CHECK(tsw_utp_connect(server, "127.0.0.1", tsw_utp_local_port(client), 1500) < 0);
    tsw_utp_stop(client);
    tsw_utp_stop(server);
}

static void test_half_open_cap(void) {
    tsw_utp_config config = { .accept_incoming = 1, .max_half_open = 4 };
    tsw_utp *server = tsw_utp_start(&config);
    TSW_CHECK(server != NULL);
    if (!server) return;
    int raw = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(tsw_utp_local_port(server)) };
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    for (int i = 0; i < 50; i++) {   /* a SYN flood from one source with fresh connection ids */
        tsw_utp_packet syn = { .type = TSW_UTP_ST_SYN, .connection_id = (uint16_t)(1000 + 2 * i), .seq_nr = 1, .window_size = 1 << 20 };
        uint8_t datagram[64];
        int length = tsw_utp_packet_encode(&syn, datagram, sizeof datagram);
        sendto(raw, datagram, (size_t)length, 0, (struct sockaddr *)&to, sizeof to);
    }
    tsw_clock_sleep_ms(300);
    tsw_utp_stats stats;
    tsw_utp_get_stats(server, &stats);
    TSW_CHECK(stats.half_open == 4 && stats.connections == 4 && stats.queued == 0);
    close(raw);
    tsw_utp_stop(server);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    test_packets();
    test_simulated_link();
    test_hostile_packets();
    test_engine_loopback();
    test_half_open_cap();
    return TSW_TEST_REPORT("test_utp");
}
