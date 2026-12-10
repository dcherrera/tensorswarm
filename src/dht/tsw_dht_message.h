/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_dht_message.h
 * @brief Mainline DHT KRPC messages (BEP 5, 32, 42, 43): a bounded parser of untrusted UDP packets and canonical
 *        encoders for queries (ping, find_node, get_peers, announce_peer), responses and errors.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_DHT_MESSAGE_H
#define TSW_DHT_MESSAGE_H

#include <stddef.h>
#include <stdint.h>

#include "../buffer/tsw_byte_buffer.h"
#include "tsw_dht_address.h"
#include "tsw_dht_node_id.h"

#define TSW_DHT_MAX_PACKET        1500   /* larger datagrams are dropped unread */
#define TSW_DHT_MAX_SEND          1024   /* BEP 32: never send more */
#define TSW_DHT_MAX_TRANSACTION   16
#define TSW_DHT_MAX_TOKEN         64
#define TSW_DHT_MAX_VALUES        64     /* peers kept from one get_peers response */
#define TSW_DHT_COMPACT_NODE_V4   26
#define TSW_DHT_COMPACT_NODE_V6   38
#define TSW_DHT_CLIENT_VERSION    "TS\x00\x01"

typedef enum { TSW_DHT_QUERY, TSW_DHT_RESPONSE, TSW_DHT_ERROR } tsw_dht_message_kind;

typedef enum {
    TSW_DHT_METHOD_NONE,
    TSW_DHT_PING,
    TSW_DHT_FIND_NODE,
    TSW_DHT_GET_PEERS,
    TSW_DHT_ANNOUNCE_PEER,
    TSW_DHT_METHOD_UNKNOWN,
} tsw_dht_method;

typedef struct {
    tsw_dht_message_kind kind;
    tsw_dht_method       method;                 /* queries */
    uint8_t              transaction[TSW_DHT_MAX_TRANSACTION];
    size_t               transaction_length;
    uint8_t              id[TSW_DHT_ID_SIZE];    /* sender's node id (queries and responses) */
    int                  has_target;
    uint8_t              target[TSW_DHT_ID_SIZE];/* find_node target, get_peers / announce_peer info_hash */
    uint8_t              token[TSW_DHT_MAX_TOKEN];
    size_t               token_length;
    uint16_t             port;                   /* announce_peer */
    int                  implied_port;
    int                  want_v4, want_v6;       /* BEP 32 want; both 0 when absent */
    int                  read_only;              /* BEP 43 ro=1 */
    const uint8_t       *nodes;                  /* compact v4 nodes, a multiple of 26 bytes (points into packet) */
    size_t               nodes_length;
    const uint8_t       *nodes6;                 /* compact v6 nodes, a multiple of 38 bytes */
    size_t               nodes6_length;
    tsw_dht_address      values[TSW_DHT_MAX_VALUES];
    int                  value_count;
    int                  values_truncated;       /* more values were sent than kept */
    int                  has_external;           /* BEP 42 top-level ip: our address as the sender saw it */
    tsw_dht_address      external;
    int64_t              error_code;
} tsw_dht_message;

/** Parses one packet. Pointers in message point into packet. @return 0, or -1 malformed / oversized / incomplete. */
int tsw_dht_message_parse(const uint8_t *packet, size_t length, tsw_dht_message *message);

typedef struct {
    tsw_dht_method method;
    const uint8_t *transaction;
    size_t         transaction_length;
    const uint8_t *own_id;
    const uint8_t *target;         /* find_node, get_peers, announce_peer */
    const uint8_t *token;          /* announce_peer */
    size_t         token_length;
    uint16_t       port;           /* announce_peer */
    int            read_only;
    int            want_v4, want_v6;
} tsw_dht_query;

typedef struct {
    const uint8_t         *transaction;
    size_t                 transaction_length;
    const uint8_t         *own_id;
    const tsw_dht_address *requester;     /* echoed as `ip` (BEP 42) */
    const uint8_t         *nodes;         /* compact, may be NULL */
    size_t                 nodes_length;
    const uint8_t         *nodes6;
    size_t                 nodes6_length;
    const uint8_t         *token;         /* get_peers */
    size_t                 token_length;
    const tsw_dht_address *values;        /* get_peers */
    int                    value_count;
} tsw_dht_response;

/** @return 0, or -1 when the encoding failed or exceeds TSW_DHT_MAX_SEND. */
int tsw_dht_encode_query(const tsw_dht_query *query, tsw_byte_buffer *out);
int tsw_dht_encode_response(const tsw_dht_response *response, tsw_byte_buffer *out);
int tsw_dht_encode_error(const uint8_t *transaction, size_t transaction_length, int code, const char *text,
                         tsw_byte_buffer *out);

#endif
