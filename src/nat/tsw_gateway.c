/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_gateway.c
 * @brief Implementation of default-gateway discovery.
 *
 * @status None
 * @issues None
 * @todo None
 */

#define _DEFAULT_SOURCE   /* glibc: inet_ntop prototypes with the BSD networking headers */

#include "tsw_gateway.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifdef __APPLE__
#include <net/route.h>
#include <sys/sysctl.h>
#endif

#define PROC_ROUTE_MAX (64 * 1024)
#define RTF_GATEWAY_FLAG 0x2

int tsw_gateway_parse_proc_route(const char *contents, char *text, size_t capacity) {
    for (const char *line = strchr(contents, '\n'); line && line[1]; line = strchr(line + 1, '\n')) {   /* skip the header */
        char interface[64];
        unsigned destination, gateway, flags;
        if (sscanf(line + 1, "%63s %x %x %x", interface, &destination, &gateway, &flags) != 4) continue;
        if (destination != 0 || !(flags & RTF_GATEWAY_FLAG) || gateway == 0) continue;
        struct in_addr address = { .s_addr = gateway };   /* the file holds the address in host byte order */
        return inet_ntop(AF_INET, &address, text, (socklen_t)capacity) ? 0 : -1;
    }
    return -1;
}

#ifdef __APPLE__
/* Walks the routing table for a default IPv4 route with a gateway. */
static int routing_table_gateway(char *text, size_t capacity) {
    int request[6] = { CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_FLAGS, RTF_GATEWAY };
    size_t length = 0;
    if (sysctl(request, 6, NULL, &length, NULL, 0) != 0 || length == 0 || length > (16u << 20)) return -1;
    char *table = malloc(length);
    if (!table || sysctl(request, 6, table, &length, NULL, 0) != 0) {
        free(table);
        return -1;
    }
    int found = -1;
    for (size_t at = 0; found != 0 && at + sizeof(struct rt_msghdr) <= length; ) {
        struct rt_msghdr *message = (struct rt_msghdr *)(table + at);
        if (message->rtm_msglen == 0 || at + message->rtm_msglen > length) break;
        struct sockaddr *addresses = (struct sockaddr *)(message + 1);
        if ((message->rtm_addrs & (RTA_DST | RTA_GATEWAY)) == (RTA_DST | RTA_GATEWAY) &&
            addresses->sa_family == AF_INET && ((struct sockaddr_in *)addresses)->sin_addr.s_addr == 0) {
            size_t step = addresses->sa_len ? (addresses->sa_len + 3u) & ~3u : 4u;   /* sockaddrs are 4-byte aligned */
            struct sockaddr *gateway = (struct sockaddr *)((char *)addresses + step);
            if ((char *)gateway + sizeof(struct sockaddr_in) <= table + at + message->rtm_msglen && gateway->sa_family == AF_INET &&
                inet_ntop(AF_INET, &((struct sockaddr_in *)gateway)->sin_addr, text, (socklen_t)capacity))
                found = 0;
        }
        at += message->rtm_msglen;
    }
    free(table);
    return found;
}
#endif

int tsw_default_gateway(char *text, size_t capacity) {
#ifdef __APPLE__
    return routing_table_gateway(text, capacity);
#else
    FILE *file = fopen("/proc/net/route", "r");
    if (!file) return -1;
    char *contents = calloc(1, PROC_ROUTE_MAX + 1);
    size_t got = contents ? fread(contents, 1, PROC_ROUTE_MAX, file) : 0;
    fclose(file);
    int result = contents && got > 0 ? tsw_gateway_parse_proc_route(contents, text, capacity) : -1;
    free(contents);
    return result;
#endif
}

int tsw_local_address_towards(const char *host, char *text, size_t capacity) {
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(9) };
    if (inet_pton(AF_INET, host, &to.sin_addr) != 1) return -1;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in local;
    socklen_t length = sizeof local;
    int result = connect(fd, (struct sockaddr *)&to, sizeof to) == 0 && getsockname(fd, (struct sockaddr *)&local, &length) == 0 &&
                 inet_ntop(AF_INET, &local.sin_addr, text, (socklen_t)capacity) ? 0 : -1;
    close(fd);
    return result;
}
