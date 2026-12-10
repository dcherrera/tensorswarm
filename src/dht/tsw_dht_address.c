/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_dht_address.c
 * @brief Implementation of DHT endpoint helpers.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_dht_address.h"
#include "../net/tsw_tcp_socket.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>

int tsw_dht_address_from_compact(const uint8_t *compact, size_t length, tsw_dht_address *address) {
    memset(address, 0, sizeof *address);
    size_t ip_length = length == TSW_DHT_COMPACT_V4 ? 4 : length == TSW_DHT_COMPACT_V6 ? 16 : 0;
    if (ip_length == 0) return -1;
    address->family = ip_length == 4 ? 4 : 6;
    memcpy(address->ip, compact, ip_length);
    address->port = (uint16_t)(compact[ip_length] << 8 | compact[ip_length + 1]);
    return address->port ? 0 : -1;
}

size_t tsw_dht_address_to_compact(const tsw_dht_address *address, uint8_t out[TSW_DHT_COMPACT_V6]) {
    size_t ip_length = address->family == 4 ? 4 : 16;
    memcpy(out, address->ip, ip_length);
    out[ip_length] = (uint8_t)(address->port >> 8);
    out[ip_length + 1] = (uint8_t)address->port;
    return ip_length + 2;
}

int tsw_dht_address_from_sockaddr(const struct sockaddr *socket_address, tsw_dht_address *address) {
    memset(address, 0, sizeof *address);
    if (socket_address->sa_family == AF_INET) {
        const struct sockaddr_in *v4 = (const struct sockaddr_in *)socket_address;
        address->family = 4;
        memcpy(address->ip, &v4->sin_addr, 4);
        address->port = ntohs(v4->sin_port);
        return 0;
    }
    if (socket_address->sa_family == AF_INET6) {
        const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *)socket_address;
        static const uint8_t mapped_prefix[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
        if (memcmp(&v6->sin6_addr, mapped_prefix, 12) == 0) {   /* ::ffff:a.b.c.d */
            address->family = 4;
            memcpy(address->ip, (const uint8_t *)&v6->sin6_addr + 12, 4);
        } else {
            address->family = 6;
            memcpy(address->ip, &v6->sin6_addr, 16);
        }
        address->port = ntohs(v6->sin6_port);
        return 0;
    }
    return -1;
}

socklen_t tsw_dht_address_to_sockaddr(const tsw_dht_address *address, struct sockaddr_storage *out) {
    memset(out, 0, sizeof *out);
    if (address->family == 4) {
        struct sockaddr_in *v4 = (struct sockaddr_in *)out;
        v4->sin_family = AF_INET;
        memcpy(&v4->sin_addr, address->ip, 4);
        v4->sin_port = htons(address->port);
        return sizeof *v4;
    }
    struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)out;
    v6->sin6_family = AF_INET6;
    memcpy(&v6->sin6_addr, address->ip, 16);
    v6->sin6_port = htons(address->port);
    return sizeof *v6;
}

int tsw_dht_address_resolve(const char *endpoint, int family, tsw_dht_address *address) {
    char host[256], port_text[8];
    uint16_t port;
    if (tsw_tcp_parse_endpoint(endpoint, host, sizeof host, &port) != 0 || port == 0) return -1;
    snprintf(port_text, sizeof port_text, "%u", port);
    struct addrinfo hints, *results = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = family == 4 ? AF_INET : family == 6 ? AF_INET6 : AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host, port_text, &hints, &results) != 0) return -1;
    int result = -1;
    for (struct addrinfo *entry = results; entry && result != 0; entry = entry->ai_next)
        result = tsw_dht_address_from_sockaddr(entry->ai_addr, address);
    freeaddrinfo(results);
    return result;
}

void tsw_dht_address_format(const tsw_dht_address *address, char *text, size_t capacity) {
    char ip_text[INET6_ADDRSTRLEN];
    inet_ntop(address->family == 4 ? AF_INET : AF_INET6, address->ip, ip_text, sizeof ip_text);
    if (address->family == 4) snprintf(text, capacity, "%s:%u", ip_text, address->port);
    else snprintf(text, capacity, "[%s]:%u", ip_text, address->port);
}

int tsw_dht_address_equal(const tsw_dht_address *left, const tsw_dht_address *right) {
    return left->family == right->family && left->port == right->port &&
           memcmp(left->ip, right->ip, left->family == 4 ? 4 : 16) == 0;
}

int tsw_dht_address_same_network(const tsw_dht_address *left, const tsw_dht_address *right) {
    return left->family == right->family && memcmp(left->ip, right->ip, left->family == 4 ? 3 : 6) == 0;
}

int tsw_dht_address_is_local(const tsw_dht_address *address) {
    const uint8_t *ip = address->ip;
    if (address->family == 4)
        return ip[0] == 10 || ip[0] == 127 || (ip[0] == 172 && (ip[1] & 0xf0) == 16) || (ip[0] == 192 && ip[1] == 168) ||
               (ip[0] == 169 && ip[1] == 254) || ip[0] == 0;
    static const uint8_t loopback[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    return memcmp(ip, loopback, 16) == 0 || (ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80) || (ip[0] & 0xfe) == 0xfc;
}
