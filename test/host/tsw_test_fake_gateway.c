/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_test_fake_gateway.c
 * @brief A home gateway for the port-mapping tests, on loopback: a PCP / NAT-PMP server (UDP), an SSDP responder
 *        (UDP, unicast) and a UPnP IGD (HTTP: chunked description, SOAP control). External address 203.0.113.7.
 *        Every request it serves is logged one per line. Modes: pcp (PCP; external port = internal + 1000), natpmp
 *        (PCP answered "unsupported version", NAT-PMP served), upnp (no PCP / NAT-PMP), upnp725 (UPnP that takes only
 *        permanent leases), hostile (SSDP points at another host).
 *        Usage: tsw_test_fake_gateway <mode> <natpmp-port> <ssdp-port> <http-port> <log>
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/nat/tsw_natpmp.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static const uint8_t external_ip[4] = { 203, 0, 113, 7 };
static const char *mode;
static FILE *log_file;
static int http_port;

static int open_socket(int type, uint16_t port) {
    int fd = socket(AF_INET, type, 0), yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    struct sockaddr_in address = { .sin_family = AF_INET, .sin_port = htons(port) };
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (fd < 0 || bind(fd, (struct sockaddr *)&address, sizeof address) != 0 || (type == SOCK_STREAM && listen(fd, 8) != 0)) {
        perror("fake gateway: bind");
        exit(1);
    }
    return fd;
}

static void log_line(const char *format, ...) __attribute__((format(printf, 1, 2)));
static void log_line(const char *format, ...) {
    va_list arguments;
    va_start(arguments, format);
    vfprintf(log_file, format, arguments);
    va_end(arguments);
    fputc('\n', log_file);
    fflush(log_file);
}

static uint16_t get16(const uint8_t *at) { return (uint16_t)(at[0] << 8 | at[1]); }
static uint32_t get32(const uint8_t *at) { return (uint32_t)at[0] << 24 | (uint32_t)at[1] << 16 | (uint32_t)at[2] << 8 | at[3]; }
static void put16(uint8_t *at, uint16_t value) { at[0] = (uint8_t)(value >> 8); at[1] = (uint8_t)value; }
static void put32(uint8_t *at, uint32_t value) { for (int i = 0; i < 4; i++) at[i] = (uint8_t)(value >> (24 - 8 * i)); }

/* A PCP MAP request: echo it as a response with the assigned port and address. */
static size_t answer_pcp(const uint8_t *request, size_t length, uint8_t *reply) {
    if (length < TSW_PCP_MAP_SIZE) return 0;
    uint32_t lifetime = get32(request + 4);
    uint16_t internal = get16(request + 40);
    log_line("pcp map %s %u lifetime %u", request[36] == TSW_MAP_TCP ? "tcp" : "udp", internal, lifetime);
    memcpy(reply, request, TSW_PCP_MAP_SIZE);
    reply[1] = 0x81;
    reply[3] = 0;
    memset(reply + 8, 0, 16);
    put16(reply + 42, lifetime ? (uint16_t)(internal + 1000) : 0);
    memset(reply + 44, 0, 10);
    reply[54] = reply[55] = 0xff;
    memcpy(reply + 56, external_ip, 4);
    return TSW_PCP_MAP_SIZE;
}

static size_t answer_natpmp(const uint8_t *request, size_t length, uint8_t *reply) {
    memset(reply, 0, 16);
    if (length == 2 && request[1] == 0) {
        reply[1] = 128;
        memcpy(reply + 8, external_ip, 4);
        return 12;
    }
    if (length != 12 || (request[1] != 1 && request[1] != 2)) return 0;
    uint16_t internal = get16(request + 4);
    uint32_t lifetime = get32(request + 8);
    log_line("natpmp map %s %u lifetime %u", request[1] == 2 ? "tcp" : "udp", internal, lifetime);
    reply[1] = (uint8_t)(128 | request[1]);
    put16(reply + 8, internal);
    put16(reply + 10, lifetime ? internal : 0);
    put32(reply + 12, lifetime);
    return 16;
}

static void serve_natpmp(int fd) {
    uint8_t request[1100], reply[TSW_PCP_MAP_SIZE];
    struct sockaddr_in from;
    socklen_t from_length = sizeof from;
    ssize_t got = recvfrom(fd, request, sizeof request, 0, (struct sockaddr *)&from, &from_length);
    if (got <= 0) return;
    size_t length = 0;
    if (request[0] == 2 && strcmp(mode, "pcp") == 0) length = answer_pcp(request, (size_t)got, reply);
    else if (request[0] == 2) {   /* a NAT-PMP-only gateway: "unsupported version" in NAT-PMP form */
        memset(reply, 0, 8);
        reply[1] = (uint8_t)(128 | request[1]);
        put16(reply + 2, 1);
        length = 8;
    } else if (request[0] == 0) length = answer_natpmp(request, (size_t)got, reply);
    if (length) sendto(fd, reply, length, 0, (struct sockaddr *)&from, from_length);
}

static void serve_ssdp(int fd) {
    char request[1500], reply[512];
    struct sockaddr_in from;
    socklen_t from_length = sizeof from;
    ssize_t got = recvfrom(fd, request, sizeof request - 1, 0, (struct sockaddr *)&from, &from_length);
    if (got <= 0) return;
    request[got] = '\0';
    if (strncmp(request, "M-SEARCH", 8) != 0) return;
    log_line("ssdp search");
    int hostile = strcmp(mode, "hostile") == 0;
    int length = snprintf(reply, sizeof reply, "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\n"
                          "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nUSN: uuid:fake::igd\r\n"
                          "Location: http://%s:%d/rootDesc.xml\r\n\r\n", hostile ? "10.9.9.9" : "127.0.0.1", http_port);
    sendto(fd, reply, (size_t)length, 0, (struct sockaddr *)&from, from_length);
}

#define DESCRIPTION \
    "<?xml version=\"1.0\"?><root xmlns=\"urn:schemas-upnp-org:device-1-0\"><device><deviceType>" \
    "urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><serviceList><service><serviceType>" \
    "urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType><controlURL>/ctl/L3F</controlURL></service></serviceList>" \
    "<deviceList><device><deviceList><device><serviceList><service>\n  <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1" \
    "</serviceType>\n  <serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>\n  <controlURL> /ctl/IPConn </controlURL>" \
    "</service></serviceList></device></deviceList></device></deviceList></device></root>"

static void send_text(int fd, const char *text) {
    for (size_t sent = 0, length = strlen(text); sent < length; ) {
        ssize_t n = send(fd, text + sent, length - sent, 0);
        if (n <= 0) return;
        sent += (size_t)n;
    }
}

/* The description in two chunks (chunked coding); SOAP answers with Content-Length. */
static void answer_http(int fd, const char *request) {
    char reply[2048];
    if (strncmp(request, "GET /rootDesc.xml", 17) == 0) {
        static const char description[] = DESCRIPTION;
        size_t half = strlen(description) / 2;
        snprintf(reply, sizeof reply, "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nTransfer-Encoding: chunked\r\n\r\n%zx\r\n%.*s\r\n%zx\r\n%s\r\n0\r\n\r\n",
                 half, (int)half, description, strlen(description) - half, &description[half]);
        send_text(fd, reply);
        return;
    }
    const char *action = strstr(request, "WANIPConnection:1#");
    const char *port = strstr(request, "<NewExternalPort>"), *protocol = strstr(request, "<NewProtocol>"), *lease = strstr(request, "<NewLeaseDuration>");
    char body[1024];
    int status = 200;
    if (action && strncmp(action + 18, "AddPortMapping", 14) == 0 && port && protocol && lease) {
        long lease_seconds = atol(lease + 18);
        log_line("upnp add %.3s %ld lease %ld", protocol + 13, atol(port + 17), lease_seconds);
        status = strcmp(mode, "upnp725") == 0 && lease_seconds != 0 ? 500 : 200;
        snprintf(body, sizeof body, status == 200 ? "<s:Envelope><s:Body><u:AddPortMappingResponse/></s:Body></s:Envelope>"
                 : "<s:Envelope><s:Body><s:Fault><detail><UPnPError><errorCode>725</errorCode></UPnPError></detail></s:Fault></s:Body></s:Envelope>");
    } else if (action && strncmp(action + 18, "DeletePortMapping", 17) == 0 && port && protocol) {
        log_line("upnp delete %.3s %ld", protocol + 13, atol(port + 17));
        snprintf(body, sizeof body, "<s:Envelope><s:Body><u:DeletePortMappingResponse/></s:Body></s:Envelope>");
    } else if (action && strncmp(action + 18, "GetExternalIPAddress", 20) == 0) {
        snprintf(body, sizeof body, "<s:Envelope><s:Body><u:GetExternalIPAddressResponse><NewExternalIPAddress>203.0.113.7"
                 "</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>");
    } else {
        status = 404;
        body[0] = '\0';
    }
    snprintf(reply, sizeof reply, "HTTP/1.1 %d X\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s", status, strlen(body), body);
    send_text(fd, reply);
}

static void serve_http(int listen_fd) {
    int fd = accept(listen_fd, NULL, NULL);
    if (fd < 0) return;
    char request[8192];
    size_t length = 0;
    for (;;) {   /* headers, then Content-Length bytes of body */
        struct pollfd watch = { fd, POLLIN, 0 };
        if (poll(&watch, 1, 2000) <= 0) break;
        ssize_t got = recv(fd, request + length, sizeof request - 1 - length, 0);
        if (got <= 0) break;
        length += (size_t)got;
        request[length] = '\0';
        char *end = strstr(request, "\r\n\r\n"), *content = strstr(request, "Content-Length:");
        if (end && (!content || strlen(end + 4) >= (size_t)atol(content + 15))) break;
    }
    answer_http(fd, request);
    close(fd);
}

int main(int argc, char **argv) {
    if (argc != 6) {
        fprintf(stderr, "usage: tsw_test_fake_gateway <pcp|natpmp|upnp|upnp725|hostile> <natpmp-port> <ssdp-port> <http-port> <log>\n");
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    mode = argv[1];
    http_port = atoi(argv[4]);
    log_file = fopen(argv[5], "w");
    if (!log_file) return 1;
    int upnp_only = strncmp(mode, "upnp", 4) == 0 || strcmp(mode, "hostile") == 0;
    int natpmp_fd = upnp_only ? -1 : open_socket(SOCK_DGRAM, (uint16_t)atoi(argv[2]));
    int ssdp_fd = open_socket(SOCK_DGRAM, (uint16_t)atoi(argv[3]));
    int http_fd = open_socket(SOCK_STREAM, (uint16_t)http_port);
    for (;;) {
        struct pollfd fds[3] = { { ssdp_fd, POLLIN, 0 }, { http_fd, POLLIN, 0 }, { natpmp_fd, POLLIN, 0 } };
        if (poll(fds, natpmp_fd >= 0 ? 3 : 2, -1) < 0) continue;
        if (fds[0].revents & POLLIN) serve_ssdp(ssdp_fd);
        if (fds[1].revents & POLLIN) serve_http(http_fd);
        if (natpmp_fd >= 0 && fds[2].revents & POLLIN) serve_natpmp(natpmp_fd);
    }
}
