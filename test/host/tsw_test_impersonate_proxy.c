/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_test_impersonate_proxy.c
 * @brief Test tool, not part of the product: makes a real seeder of one file pose as a holder of another (same
 *        size). It rewrites the handshake key both ways and the sha256 in the seeder's `tsw` record, so the downloader
 *        sees a claimed root for other bytes: the spot check against a web seed must refuse it (spec §6.2).
 *        Usage: tsw_test_impersonate_proxy <listen_port> <seeder_port> <seeded_sha256> <claimed_sha256>
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/hash/tsw_hex.h"
#include "../../src/net/tsw_tcp_socket.h"
#include "../../src/record/tsw_file_record.h"

#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static uint8_t seeded_key[20], claimed_key[20], claimed_sha256[32];

typedef struct {
    int from_fd;
    int to_fd;
} relay_pair;

static void *relay_plain(void *argument) {
    relay_pair *pair = argument;
    uint8_t buffer[65536];
    ssize_t got;
    while ((got = recv(pair->from_fd, buffer, sizeof buffer, 0)) > 0)
        if (tsw_tcp_send_all(pair->to_fd, buffer, (size_t)got, 60000) != 0) break;
    shutdown(pair->to_fd, SHUT_WR);
    return NULL;
}

/* Seeder -> downloader: handshake key swapped back, `6:sha25632:` in the extended handshake rewritten. */
static void relay_rewriting(int from_fd, int to_fd) {
    uint8_t handshake[68], header[4];
    static uint8_t body[1 << 21];
    if (tsw_tcp_receive_exact(from_fd, handshake, sizeof handshake, 60000) != 0) return;
    memcpy(handshake + 28, claimed_key, 20);
    if (tsw_tcp_send_all(to_fd, handshake, sizeof handshake, 60000) != 0) return;
    while (tsw_tcp_receive_exact(from_fd, header, 4, 120000) == 0) {
        uint32_t length = ((uint32_t)header[0] << 24) | ((uint32_t)header[1] << 16) | ((uint32_t)header[2] << 8) | header[3];
        if (length > sizeof body || (length && tsw_tcp_receive_exact(from_fd, body, length, 60000) != 0)) break;
        if (length > 2 && body[0] == 20 && body[1] == 0)
            for (uint32_t i = 2; i + 11 + 32 <= length; i++)
                if (memcmp(body + i, "6:sha25632:", 11) == 0) memcpy(body + i + 11, claimed_sha256, 32);
        if (tsw_tcp_send_all(to_fd, header, 4, 60000) != 0 || tsw_tcp_send_all(to_fd, body, length, 60000) != 0) break;
    }
    shutdown(to_fd, SHUT_WR);
}

int main(int argc, char **argv) {
    uint8_t seeded_sha256[32];
    if (argc != 5 || tsw_hex_decode(argv[3], seeded_sha256, 32) != 0 || tsw_hex_decode(argv[4], claimed_sha256, 32) != 0) {
        fprintf(stderr, "usage: tsw_test_impersonate_proxy <listen_port> <seeder_port> <seeded_sha256> <claimed_sha256>\n");
        return 2;
    }
    tsw_file_record_lookup_key(seeded_sha256, seeded_key);
    tsw_file_record_lookup_key(claimed_sha256, claimed_key);
    signal(SIGPIPE, SIG_IGN);
    int listen_fd = tsw_tcp_listen((uint16_t)atoi(argv[1]));
    if (listen_fd < 0) return 1;
    for (;;) {
        int client = accept(listen_fd, NULL, NULL);
        if (client < 0) continue;
        uint8_t handshake[68];
        int seeder = tsw_tcp_connect("127.0.0.1", (uint16_t)atoi(argv[2]), 5000);
        if (seeder >= 0 && tsw_tcp_receive_exact(client, handshake, sizeof handshake, 10000) == 0) {
            memcpy(handshake + 28, seeded_key, 20);
            if (tsw_tcp_send_all(seeder, handshake, sizeof handshake, 10000) == 0) {
                relay_pair up = { client, seeder };
                pthread_t up_thread;
                pthread_create(&up_thread, NULL, relay_plain, &up);
                relay_rewriting(seeder, client);
                shutdown(client, SHUT_RDWR);
                shutdown(seeder, SHUT_RDWR);
                pthread_join(up_thread, NULL);
            }
        }
        if (seeder >= 0) close(seeder);
        close(client);
    }
}
