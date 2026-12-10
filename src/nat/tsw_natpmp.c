/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_natpmp.c
 * @brief Implementation of PCP and NAT-PMP mapping requests.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_natpmp.h"
#include "../wire/tsw_peer_id.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define PCP_VERSION           2
#define PCP_OPCODE_MAP        1
#define PCP_RESPONSE_BIT      0x80
#define PCP_UNSUPP_VERSION    1
#define NATPMP_VERSION        0
#define NATPMP_UNSUPP_VERSION 1
#define FIRST_WAIT_MS         250
#define TRIES                 4

static void put16(uint8_t *at, uint16_t value) { at[0] = (uint8_t)(value >> 8); at[1] = (uint8_t)value; }
static void put32(uint8_t *at, uint32_t value) { for (int i = 0; i < 4; i++) at[i] = (uint8_t)(value >> (24 - 8 * i)); }
static uint16_t get16(const uint8_t *at) { return (uint16_t)(at[0] << 8 | at[1]); }
static uint32_t get32(const uint8_t *at) { return (uint32_t)at[0] << 24 | (uint32_t)at[1] << 16 | (uint32_t)at[2] << 8 | at[3]; }

/* IPv4 as an IPv4-mapped IPv6 address (::ffff:a.b.c.d). */
static void put_mapped(uint8_t *at, const uint8_t ip[4]) {
    memset(at, 0, 10);
    at[10] = at[11] = 0xff;
    memcpy(at + 12, ip, 4);
}

int tsw_pcp_encode_map(const tsw_port_mapping *mapping, const uint8_t client_ip[4], uint8_t *out, size_t capacity) {
    static const uint8_t any_ip[4] = { 0 };
    if (capacity < TSW_PCP_MAP_SIZE || (mapping->protocol != TSW_MAP_TCP && mapping->protocol != TSW_MAP_UDP)) return -1;
    memset(out, 0, TSW_PCP_MAP_SIZE);
    out[0] = PCP_VERSION;
    out[1] = PCP_OPCODE_MAP;
    put32(out + 4, mapping->lifetime);
    put_mapped(out + 8, client_ip);
    memcpy(out + 24, mapping->nonce, 12);
    out[36] = (uint8_t)mapping->protocol;
    put16(out + 40, mapping->internal_port);
    put16(out + 42, mapping->external_port);
    put_mapped(out + 44, any_ip);
    return TSW_PCP_MAP_SIZE;
}

int tsw_pcp_parse_map(const uint8_t *packet, size_t length, const tsw_port_mapping *request, tsw_port_mapping *result,
                      int *result_code) {
    *result_code = 0;
    if (length >= 4 && packet[0] == NATPMP_VERSION && get16(packet + 2) == NATPMP_UNSUPP_VERSION) return 1;   /* NAT-PMP only */
    if (length >= 4 && packet[0] != PCP_VERSION && packet[3] == PCP_UNSUPP_VERSION) return 1;
    if (length < TSW_PCP_MAP_SIZE || length > TSW_PCP_MAX_PACKET || length % 4 != 0) return -1;
    if (packet[0] != PCP_VERSION || packet[1] != (PCP_RESPONSE_BIT | PCP_OPCODE_MAP)) return -1;
    if (memcmp(packet + 24, request->nonce, 12) != 0 || packet[36] != request->protocol ||
        get16(packet + 40) != request->internal_port) return -1;
    *result_code = packet[3];
    if (packet[3] != 0) return 2;
    static const uint8_t mapped_prefix[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    if (memcmp(packet + 44, mapped_prefix, 12) != 0) return -1;   /* we asked for IPv4 */
    *result = *request;
    result->lifetime = get32(packet + 4);
    result->external_port = get16(packet + 42);
    memcpy(result->external_ip, packet + 56, 4);
    result->method = 1;
    return 0;
}

int tsw_natpmp_encode_map(const tsw_port_mapping *mapping, uint8_t *out, size_t capacity) {
    if (capacity < TSW_NATPMP_MAP_SIZE || (mapping->protocol != TSW_MAP_TCP && mapping->protocol != TSW_MAP_UDP)) return -1;
    memset(out, 0, TSW_NATPMP_MAP_SIZE);
    out[0] = NATPMP_VERSION;
    out[1] = mapping->protocol == TSW_MAP_UDP ? 1 : 2;
    put16(out + 4, mapping->internal_port);
    put16(out + 6, mapping->lifetime ? mapping->external_port : 0);   /* a delete names no external port */
    put32(out + 8, mapping->lifetime);
    return TSW_NATPMP_MAP_SIZE;
}

int tsw_natpmp_parse_map(const uint8_t *packet, size_t length, const tsw_port_mapping *request, tsw_port_mapping *result,
                         int *result_code) {
    *result_code = 0;
    uint8_t opcode = request->protocol == TSW_MAP_UDP ? 1 : 2;
    if (length != TSW_NATPMP_REPLY_SIZE || packet[0] != NATPMP_VERSION || packet[1] != (128 | opcode)) return -1;
    if (get16(packet + 8) != request->internal_port) return -1;
    *result_code = get16(packet + 2);
    if (*result_code != 0) return 2;
    *result = *request;
    result->external_port = get16(packet + 10);
    result->lifetime = get32(packet + 12);
    result->method = 2;
    return 0;
}

int tsw_natpmp_parse_address(const uint8_t *packet, size_t length, uint8_t external_ip[4], int *result_code) {
    *result_code = 0;
    if (length != 12 || packet[0] != NATPMP_VERSION || packet[1] != 128) return -1;
    *result_code = get16(packet + 2);
    if (*result_code != 0) return 2;
    memcpy(external_ip, packet + 8, 4);
    return 0;
}

/* A UDP socket connected to the gateway (replies from elsewhere are filtered by the kernel); fills our address. */
static int open_gateway_socket(const char *gateway, uint16_t port, uint8_t client_ip[4]) {
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port ? port : TSW_NATPMP_PORT) };
    if (inet_pton(AF_INET, gateway, &to.sin_addr) != 1) return -1;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in local;
    socklen_t local_length = sizeof local;
    if (connect(fd, (struct sockaddr *)&to, sizeof to) != 0 || getsockname(fd, (struct sockaddr *)&local, &local_length) != 0) {
        close(fd);
        return -1;
    }
    memcpy(client_ip, &local.sin_addr, 4);
    return fd;
}

typedef int (*reply_parser)(const uint8_t *packet, size_t length, const tsw_port_mapping *request, tsw_port_mapping *result,
                            int *result_code);

/* Sends request with retries until parse accepts a reply. @return the parser's result, or -1 on no answer. */
static int exchange(int fd, const uint8_t *request, size_t request_length, reply_parser parse,
                    const tsw_port_mapping *mapping, tsw_port_mapping *result, int *result_code) {
    for (int attempt = 0, wait_ms = FIRST_WAIT_MS; attempt < TRIES; attempt++, wait_ms *= 2) {
        if (send(fd, request, request_length, 0) != (ssize_t)request_length) return -1;
        struct pollfd watch = { fd, POLLIN, 0 };
        while (poll(&watch, 1, wait_ms) > 0) {
            uint8_t reply[TSW_PCP_MAX_PACKET + 1];
            ssize_t got = recv(fd, reply, sizeof reply, 0);
            if (got <= 0) break;
            int parsed = parse(reply, (size_t)got, mapping, result, result_code);
            if (parsed >= 0) return parsed;   /* anything else is not a reply to this request: keep waiting */
        }
    }
    return -1;
}

static int request_pcp(int fd, const uint8_t client_ip[4], tsw_port_mapping *mapping, int *result_code) {
    uint8_t packet[TSW_PCP_MAP_SIZE];
    if (mapping->method != 1 && tsw_random_bytes(mapping->nonce, sizeof mapping->nonce) != 0) return -1;
    int length = tsw_pcp_encode_map(mapping, client_ip, packet, sizeof packet);
    tsw_port_mapping result;
    int parsed = length < 0 ? -1 : exchange(fd, packet, (size_t)length, tsw_pcp_parse_map, mapping, &result, result_code);
    if (parsed == 0) *mapping = result;
    return parsed;
}

static int address_parser(const uint8_t *packet, size_t length, const tsw_port_mapping *request, tsw_port_mapping *result,
                          int *result_code) {
    (void)request;
    return tsw_natpmp_parse_address(packet, length, result->external_ip, result_code);
}

static int request_natpmp(int fd, tsw_port_mapping *mapping, int *result_code) {
    uint8_t packet[TSW_NATPMP_MAP_SIZE];
    int length = tsw_natpmp_encode_map(mapping, packet, sizeof packet);
    tsw_port_mapping result;
    int parsed = length < 0 ? -1 : exchange(fd, packet, (size_t)length, tsw_natpmp_parse_map, mapping, &result, result_code);
    if (parsed != 0) return parsed;
    static const uint8_t address_request[2] = { NATPMP_VERSION, 0 };
    int address_code;
    if (mapping->lifetime && exchange(fd, address_request, 2, address_parser, mapping, &result, &address_code) != 0)
        memset(result.external_ip, 0, 4);   /* the mapping stands; the address stays unknown */
    *mapping = result;
    return 0;
}

int tsw_natpmp_request(const char *gateway, uint16_t port, tsw_port_mapping *mapping, int verbose) {
    uint8_t client_ip[4];
    int fd = open_gateway_socket(gateway, port, client_ip);
    if (fd < 0) return -1;
    int result_code = 0, parsed = mapping->method == 2 ? 1 : request_pcp(fd, client_ip, mapping, &result_code);
    if (parsed == 1 || parsed == -1) parsed = request_natpmp(fd, mapping, &result_code);   /* some NAT-PMP gateways stay silent */
    close(fd);
    if (parsed == 2 && verbose) fprintf(stderr, "tswarm: gateway %s refused the port mapping (code %d)\n", gateway, result_code);
    return parsed == 0 ? 0 : -1;
}
