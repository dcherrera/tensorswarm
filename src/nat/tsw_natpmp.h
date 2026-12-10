/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_natpmp.h
 * @brief Port mapping on the gateway with PCP (RFC 6887, MAP opcode) and NAT-PMP (RFC 6886), IPv4. Encoders and
 *        strict parsers of the gateway's replies (size, version, response bit, opcode, nonce, protocol and internal
 *        port checked), and a blocking request with retries (250 ms doubling, 4 tries) that tries PCP first and falls
 *        back to NAT-PMP when the gateway answers "unsupported version" or not at all.
 *
 * @status None
 * @issues IPv4 only (IPv6 hosts usually need no mapping, only a firewall pinhole).
 * @todo None
 */

#ifndef TSW_NATPMP_H
#define TSW_NATPMP_H

#include <stddef.h>
#include <stdint.h>

#define TSW_NATPMP_PORT         5351
#define TSW_PCP_MAP_SIZE        60     /* 24-byte header + 36-byte MAP payload */
#define TSW_PCP_MAX_PACKET      1100
#define TSW_NATPMP_MAP_SIZE     12
#define TSW_NATPMP_REPLY_SIZE   16

enum { TSW_MAP_TCP = 6, TSW_MAP_UDP = 17 };

typedef struct {
    int      protocol;          /* TSW_MAP_TCP or TSW_MAP_UDP */
    uint16_t internal_port;
    uint16_t external_port;     /* request: suggested (0: any); result: assigned */
    uint32_t lifetime;          /* seconds; 0 deletes */
    uint8_t  external_ip[4];    /* result (PCP, or NAT-PMP's address request) */
    uint8_t  nonce[12];         /* PCP: the same nonce renews or deletes the mapping */
    int      method;            /* result: 1 PCP, 2 NAT-PMP */
} tsw_port_mapping;

/** PCP MAP request from client_ip (our address towards the gateway). @return bytes written (60), or -1. */
int tsw_pcp_encode_map(const tsw_port_mapping *mapping, const uint8_t client_ip[4], uint8_t *out, size_t capacity);

/**
 * Parses a PCP MAP response for `request` and fills the assigned port, address and lifetime into result.
 * @return 0 success; 1 the gateway speaks only NAT-PMP (unsupported version); 2 a PCP error (result code in
 *         *result_code); -1 not a response to this request.
 */
int tsw_pcp_parse_map(const uint8_t *packet, size_t length, const tsw_port_mapping *request, tsw_port_mapping *result,
                      int *result_code);

/** NAT-PMP mapping request. @return bytes written (12), or -1. */
int tsw_natpmp_encode_map(const tsw_port_mapping *mapping, uint8_t *out, size_t capacity);

/** Parses a NAT-PMP mapping reply for `request`. @return 0 success, 2 an error (code in *result_code), -1 not ours. */
int tsw_natpmp_parse_map(const uint8_t *packet, size_t length, const tsw_port_mapping *request, tsw_port_mapping *result,
                         int *result_code);

/** Parses a NAT-PMP external-address reply. @return 0, 2 an error code, -1 malformed. */
int tsw_natpmp_parse_address(const uint8_t *packet, size_t length, uint8_t external_ip[4], int *result_code);

/**
 * Maps (or with lifetime 0 deletes) on gateway:port (port 0: 5351), PCP first, then NAT-PMP. mapping is the
 * request (keep it: its nonce and method renew or delete the mapping) and is updated with the result.
 * @return 0 mapped, -1 no answer or refused (reason on stderr when verbose).
 */
int tsw_natpmp_request(const char *gateway, uint16_t port, tsw_port_mapping *mapping, int verbose);

#endif
