/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_dht_address.h
 * @brief IPv4 / IPv6 endpoints for the DHT: compact forms (BEP 5: 6 bytes, BEP 32: 18 bytes), socket address
 *        conversion, network prefixes (/24, /48) and the local ranges BEP 42 exempts.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_DHT_ADDRESS_H
#define TSW_DHT_ADDRESS_H

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#define TSW_DHT_COMPACT_V4 6
#define TSW_DHT_COMPACT_V6 18

typedef struct {
    int      family;      /* 4 or 6 */
    uint8_t  ip[16];      /* IPv4 uses the first 4 bytes */
    uint16_t port;
} tsw_dht_address;

/** Reads a 6- or 18-byte compact endpoint. @return 0, or -1 for another length or port 0. */
int tsw_dht_address_from_compact(const uint8_t *compact, size_t length, tsw_dht_address *address);

/** Writes the compact form (out holds 6 bytes for IPv4, 18 for IPv6). @return bytes written. */
size_t tsw_dht_address_to_compact(const tsw_dht_address *address, uint8_t *out);

int       tsw_dht_address_from_sockaddr(const struct sockaddr *socket_address, tsw_dht_address *address);
socklen_t tsw_dht_address_to_sockaddr(const tsw_dht_address *address, struct sockaddr_storage *out);

/** Resolves "host:port" ([v6]:port) to its first address of `family` (0: any). @return 0, or -1. */
int tsw_dht_address_resolve(const char *endpoint, int family, tsw_dht_address *address);

/** "1.2.3.4:6881" or "[2001:db8::1]:6881". */
void tsw_dht_address_format(const tsw_dht_address *address, char *text, size_t capacity);

int tsw_dht_address_equal(const tsw_dht_address *left, const tsw_dht_address *right);

/** Same /24 (IPv4) or /48 (IPv6) network: used to cap how many nodes one network places in a lookup. */
int tsw_dht_address_same_network(const tsw_dht_address *left, const tsw_dht_address *right);

/** Loopback, private, link-local or unique-local: exempt from BEP 42 checks and never an external-address vote. */
int tsw_dht_address_is_local(const tsw_dht_address *address);

#endif
