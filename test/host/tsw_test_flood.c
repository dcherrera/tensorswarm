/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_test_flood.c
 * @brief Test-only attacker for the seeder: opens many TCP connections and either holds them idle or trickles a
 *        BEP 3 handshake one byte per second (slow-loris), then prints how many the seeder still keeps open.
 *        Usage: tsw_test_flood <port> <connections> idle|trickle <seconds>
 *
 * @status None
 * @issues None
 * @todo None
 */

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define FLOOD_MAX 512

/* 1: the connection is still open (no EOF or error seen). */
static int still_open(int fd) {
    struct pollfd watch = { fd, POLLIN, 0 };
    if (poll(&watch, 1, 0) <= 0) return 1;
    char byte;
    ssize_t got = recv(fd, &byte, 1, MSG_DONTWAIT);
    return got > 0 || (got < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
}

int main(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "usage: tsw_test_flood <port> <connections> idle|trickle <seconds>\n");
        return 2;
    }
    int port = atoi(argv[1]), count = atoi(argv[2]), seconds = atoi(argv[4]);
    int trickle = strcmp(argv[3], "trickle") == 0;
    if (count < 1 || count > FLOOD_MAX || port <= 0 || seconds < 0) return 2;
    signal(SIGPIPE, SIG_IGN);
    static int fds[FLOOD_MAX];
    struct sockaddr_in address = { 0 };
    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t)port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int connected = 0;
    for (int i = 0; i < count; i++) {
        fds[i] = socket(AF_INET, SOCK_STREAM, 0);
        if (fds[i] >= 0 && connect(fds[i], (struct sockaddr *)&address, sizeof address) == 0) connected++;
    }
    static const char handshake[] = "\x13" "BitTorrent protocol";
    for (int second = 0; second < seconds; second++) {
        for (int i = 0; trickle && i < count; i++)
            if (fds[i] >= 0 && still_open(fds[i])) send(fds[i], &handshake[second % 20], 1, MSG_DONTWAIT);
        sleep(1);
    }
    int open = 0;
    for (int i = 0; i < count; i++) open += fds[i] >= 0 && still_open(fds[i]);
    printf("connected %d open %d\n", connected, open);
    return 0;
}
