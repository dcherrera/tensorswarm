/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_test_flip_proxy.c
 * @brief Test tool, not part of the product: a TCP proxy between a downloader and a real seeder that flips one
 *        byte inside the Nth `piece` message's block data (seeder -> downloader), to prove a bad peer is caught.
 *        Usage: tsw_test_flip_proxy <listen_port> <seeder_port> <piece_message_number | -1> [delay_ms]
 *        piece_message_number 0 relays without flipping; delay_ms slows every piece message (kill-resume test).
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/net/tsw_tcp_socket.h"

#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    int  from_fd;
    int  to_fd;
    long flip_at_piece;    /* 0: plain relay; -1: corrupt tsw_get replies (extended messages) */
    long delay_ms;         /* sleep before relaying each piece message */
} relay_direction;

static void *relay_plain(void *argument) {
    relay_direction *direction = argument;
    uint8_t buffer[65536];
    ssize_t got;
    while ((got = recv(direction->from_fd, buffer, sizeof buffer, 0)) > 0)
        if (tsw_tcp_send_all(direction->to_fd, buffer, (size_t)got, 60000) != 0) break;
    shutdown(direction->to_fd, SHUT_WR);
    return NULL;
}

/* Seeder -> downloader: handshake, then framed messages; corrupts block data of the chosen piece message. */
static void relay_flipping(relay_direction *direction) {
    uint8_t handshake[68], header[4];
    static uint8_t body[1 << 21];
    long piece_messages = 0;
    if (tsw_tcp_receive_exact(direction->from_fd, handshake, sizeof handshake, 60000) != 0 ||
        tsw_tcp_send_all(direction->to_fd, handshake, sizeof handshake, 60000) != 0) return;
    while (tsw_tcp_receive_exact(direction->from_fd, header, 4, 120000) == 0) {
        uint32_t length = ((uint32_t)header[0] << 24) | ((uint32_t)header[1] << 16) | ((uint32_t)header[2] << 8) | header[3];
        if (length > sizeof body || (length && tsw_tcp_receive_exact(direction->from_fd, body, length, 60000) != 0)) break;
        if (direction->flip_at_piece < 0 && length > 120 && body[0] == 20 && body[1] != 0) {   /* tsw_get reply data */
            body[length - 100] ^= 0x01;
            fprintf(stderr, "flip_proxy: flipped one byte in an extended message\n");
        }
        if (length > 9 + 100 && body[0] == 7 && ++piece_messages == direction->flip_at_piece) {
            body[9 + 100] ^= 0x01;
            fprintf(stderr, "flip_proxy: flipped one byte in piece message %ld\n", piece_messages);
        }
        if (length > 9 && body[0] == 7 && direction->delay_ms > 0) {
            struct timespec pause = { direction->delay_ms / 1000, (direction->delay_ms % 1000) * 1000000L };
            nanosleep(&pause, NULL);
        }
        if (tsw_tcp_send_all(direction->to_fd, header, 4, 60000) != 0 || tsw_tcp_send_all(direction->to_fd, body, length, 60000) != 0) break;
    }
    shutdown(direction->to_fd, SHUT_WR);
}

int main(int argc, char **argv) {
    if (argc != 4 && argc != 5) {
        fprintf(stderr, "usage: tsw_test_flip_proxy <listen_port> <seeder_port> <piece_message_number> [delay_ms]\n");
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    int listen_fd = tsw_tcp_listen((uint16_t)atoi(argv[1]));
    if (listen_fd < 0) return 1;
    for (;;) {
        int client = accept(listen_fd, NULL, NULL);
        if (client < 0) continue;
        int seeder = tsw_tcp_connect("127.0.0.1", (uint16_t)atoi(argv[2]), 5000);
        if (seeder < 0) {
            close(client);
            continue;
        }
        relay_direction up = { client, seeder, 0, 0 }, down = { seeder, client, atol(argv[3]), argc == 5 ? atol(argv[4]) : 0 };
        pthread_t up_thread;
        pthread_create(&up_thread, NULL, relay_plain, &up);
        relay_flipping(&down);
        shutdown(client, SHUT_RDWR);
        shutdown(seeder, SHUT_RDWR);
        pthread_join(up_thread, NULL);
        close(client);
        close(seeder);
    }
}
