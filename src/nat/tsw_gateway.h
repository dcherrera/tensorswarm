/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_gateway.h
 * @brief The default IPv4 gateway (the NAT-PMP / PCP server): the routing table through sysctl on macOS and the BSDs,
 *        `/proc/net/route` on Linux; and the local address used to reach a host.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_GATEWAY_H
#define TSW_GATEWAY_H

#include <stddef.h>

/** Writes the default gateway as dotted IPv4 text. @return 0, or -1 when there is none. */
int tsw_default_gateway(char *text, size_t capacity);

/** Parses `/proc/net/route` contents (Linux) for the default route's gateway. @return 0, or -1. */
int tsw_gateway_parse_proc_route(const char *contents, char *text, size_t capacity);

/** The local IPv4 address the kernel would use to reach host (no packet is sent). @return 0, or -1. */
int tsw_local_address_towards(const char *host, char *text, size_t capacity);

#endif
