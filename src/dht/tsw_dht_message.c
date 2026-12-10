/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_dht_message.c
 * @brief Implementation of KRPC parsing (bounded, any key order) and canonical encoding.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_dht_message.h"
#include "../bencode/tsw_bencode.h"

#include <string.h>

#define MESSAGE_MAX_NODES 256

typedef struct {
    const tsw_bencode_document *document;
    const tsw_bencode_node     *nodes;
} message_view;

static long find_typed(const message_view *view, long dict, const char *key, tsw_bencode_type type) {
    if (dict < 0) return -1;
    long value = tsw_bencode_dict_find(view->document, (size_t)dict, key);
    return (value >= 0 && view->nodes[value].type == type) ? value : -1;
}

/* Copies a string field of exactly `length` bytes. @return 0, or -1. */
static int copy_exact(const message_view *view, long dict, const char *key, uint8_t *out, size_t length) {
    long value = find_typed(view, dict, key, TSW_BENCODE_STRING);
    if (value < 0 || view->nodes[value].string_length != length) return -1;
    memcpy(out, view->nodes[value].string, length);
    return 0;
}

static tsw_dht_method method_named(const tsw_bencode_node *name) {
    static const struct { const char *text; tsw_dht_method method; } methods[] = {
        { "ping", TSW_DHT_PING }, { "find_node", TSW_DHT_FIND_NODE },
        { "get_peers", TSW_DHT_GET_PEERS }, { "announce_peer", TSW_DHT_ANNOUNCE_PEER },
    };
    for (size_t i = 0; i < sizeof methods / sizeof methods[0]; i++)
        if (name->string_length == strlen(methods[i].text) && memcmp(name->string, methods[i].text, name->string_length) == 0)
            return methods[i].method;
    return TSW_DHT_METHOD_UNKNOWN;
}

static void read_want(const message_view *view, long arguments, tsw_dht_message *message) {
    long want = find_typed(view, arguments, "want", TSW_BENCODE_LIST);
    for (size_t i = 0; want >= 0 && i < view->nodes[want].child_count; i++) {
        long item = tsw_bencode_child(view->document, (size_t)want, i);
        if (item < 0 || view->nodes[item].type != TSW_BENCODE_STRING || view->nodes[item].string_length != 2) continue;
        if (memcmp(view->nodes[item].string, "n4", 2) == 0) message->want_v4 = 1;
        if (memcmp(view->nodes[item].string, "n6", 2) == 0) message->want_v6 = 1;
    }
}

static int read_token(const message_view *view, long dict, tsw_dht_message *message) {
    long token = find_typed(view, dict, "token", TSW_BENCODE_STRING);
    if (token < 0) return 0;
    if (view->nodes[token].string_length == 0 || view->nodes[token].string_length > TSW_DHT_MAX_TOKEN) return -1;
    message->token_length = view->nodes[token].string_length;
    memcpy(message->token, view->nodes[token].string, message->token_length);
    return 1;
}

static int parse_query(const message_view *view, tsw_dht_message *message) {
    long name = find_typed(view, 0, "q", TSW_BENCODE_STRING);
    long arguments = find_typed(view, 0, "a", TSW_BENCODE_DICT);
    if (name < 0 || arguments < 0 || copy_exact(view, arguments, "id", message->id, TSW_DHT_ID_SIZE) != 0) return -1;
    message->method = method_named(&view->nodes[name]);
    long read_only = find_typed(view, 0, "ro", TSW_BENCODE_INTEGER);
    message->read_only = read_only >= 0 && view->nodes[read_only].integer == 1;
    read_want(view, arguments, message);
    const char *target_key = message->method == TSW_DHT_FIND_NODE ? "target" : "info_hash";
    if (message->method == TSW_DHT_FIND_NODE || message->method == TSW_DHT_GET_PEERS || message->method == TSW_DHT_ANNOUNCE_PEER) {
        if (copy_exact(view, arguments, target_key, message->target, TSW_DHT_ID_SIZE) != 0) return -1;
        message->has_target = 1;
    }
    if (message->method != TSW_DHT_ANNOUNCE_PEER) return 0;
    if (read_token(view, arguments, message) != 1) return -1;
    long implied = find_typed(view, arguments, "implied_port", TSW_BENCODE_INTEGER);
    message->implied_port = implied >= 0 && view->nodes[implied].integer == 1;
    long port = find_typed(view, arguments, "port", TSW_BENCODE_INTEGER);
    if (port >= 0 && view->nodes[port].integer > 0 && view->nodes[port].integer <= 65535) message->port = (uint16_t)view->nodes[port].integer;
    return (message->port || message->implied_port) ? 0 : -1;
}

static void read_values(const message_view *view, long reply, tsw_dht_message *message) {
    long values = find_typed(view, reply, "values", TSW_BENCODE_LIST);
    for (size_t i = 0; values >= 0 && i < view->nodes[values].child_count; i++) {
        long item = tsw_bencode_child(view->document, (size_t)values, i);
        if (item < 0 || view->nodes[item].type != TSW_BENCODE_STRING) continue;
        if (message->value_count == TSW_DHT_MAX_VALUES) {
            message->values_truncated = 1;
            break;
        }
        if (tsw_dht_address_from_compact(view->nodes[item].string, view->nodes[item].string_length,
                                         &message->values[message->value_count]) == 0) message->value_count++;
    }
}

static void read_nodes(const message_view *view, long reply, const char *key, size_t entry, const uint8_t **out, size_t *out_length) {
    long nodes = find_typed(view, reply, key, TSW_BENCODE_STRING);
    if (nodes < 0 || view->nodes[nodes].string_length % entry != 0) return;   /* malformed lists are ignored whole */
    *out = view->nodes[nodes].string;
    *out_length = view->nodes[nodes].string_length;
}

static int parse_response(const message_view *view, tsw_dht_message *message) {
    long reply = find_typed(view, 0, "r", TSW_BENCODE_DICT);
    if (reply < 0 || copy_exact(view, reply, "id", message->id, TSW_DHT_ID_SIZE) != 0) return -1;
    if (read_token(view, reply, message) < 0) return -1;
    read_nodes(view, reply, "nodes", TSW_DHT_COMPACT_NODE_V4, &message->nodes, &message->nodes_length);
    read_nodes(view, reply, "nodes6", TSW_DHT_COMPACT_NODE_V6, &message->nodes6, &message->nodes6_length);
    read_values(view, reply, message);
    return 0;
}

static int parse_error(const message_view *view, tsw_dht_message *message) {
    long error = find_typed(view, 0, "e", TSW_BENCODE_LIST);
    long code = error >= 0 ? tsw_bencode_child(view->document, (size_t)error, 0) : -1;
    if (code < 0 || view->nodes[code].type != TSW_BENCODE_INTEGER) return -1;
    message->error_code = view->nodes[code].integer;
    return 0;
}

int tsw_dht_message_parse(const uint8_t *packet, size_t length, tsw_dht_message *message) {
    memset(message, 0, sizeof *message);
    if (length == 0 || length > TSW_DHT_MAX_PACKET) return -1;
    tsw_bencode_node nodes[MESSAGE_MAX_NODES];
    tsw_bencode_document document = { nodes, MESSAGE_MAX_NODES, 0 };
    if (tsw_bencode_decode_unsorted(packet, length, &document) != 0 || nodes[0].type != TSW_BENCODE_DICT) return -1;
    message_view view = { &document, nodes };
    long transaction = find_typed(&view, 0, "t", TSW_BENCODE_STRING);
    long kind = find_typed(&view, 0, "y", TSW_BENCODE_STRING);
    if (transaction < 0 || nodes[transaction].string_length == 0 || nodes[transaction].string_length > TSW_DHT_MAX_TRANSACTION) return -1;
    if (kind < 0 || nodes[kind].string_length != 1) return -1;
    message->transaction_length = nodes[transaction].string_length;
    memcpy(message->transaction, nodes[transaction].string, message->transaction_length);
    long external = find_typed(&view, 0, "ip", TSW_BENCODE_STRING);
    if (external >= 0 && tsw_dht_address_from_compact(nodes[external].string, nodes[external].string_length, &message->external) == 0)
        message->has_external = 1;
    switch (nodes[kind].string[0]) {
    case 'q': message->kind = TSW_DHT_QUERY; return parse_query(&view, message);
    case 'r': message->kind = TSW_DHT_RESPONSE; return parse_response(&view, message);
    case 'e': message->kind = TSW_DHT_ERROR; return parse_error(&view, message);
    default:  return -1;
    }
}

static const char *method_text(tsw_dht_method method) {
    switch (method) {
    case TSW_DHT_PING:          return "ping";
    case TSW_DHT_FIND_NODE:     return "find_node";
    case TSW_DHT_GET_PEERS:     return "get_peers";
    case TSW_DHT_ANNOUNCE_PEER: return "announce_peer";
    default:                    return NULL;
    }
}

static int finish(tsw_bencode_writer *writer, tsw_byte_buffer *out) {
    return (tsw_bencode_writer_status(writer) == 0 && out->length <= TSW_DHT_MAX_SEND) ? 0 : -1;
}

int tsw_dht_encode_query(const tsw_dht_query *query, tsw_byte_buffer *out) {
    const char *name = method_text(query->method);
    if (!name) return -1;
    tsw_bencode_writer writer;
    tsw_bencode_writer_init(&writer, out);
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "a");
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "id");
    tsw_bencode_write_string(&writer, query->own_id, TSW_DHT_ID_SIZE);
    if (query->method == TSW_DHT_ANNOUNCE_PEER) {
        tsw_bencode_write_key(&writer, "implied_port");
        tsw_bencode_write_integer(&writer, 0);
    }
    if (query->method == TSW_DHT_GET_PEERS || query->method == TSW_DHT_ANNOUNCE_PEER) {
        tsw_bencode_write_key(&writer, "info_hash");
        tsw_bencode_write_string(&writer, query->target, TSW_DHT_ID_SIZE);
    }
    if (query->method == TSW_DHT_ANNOUNCE_PEER) {
        tsw_bencode_write_key(&writer, "port");
        tsw_bencode_write_integer(&writer, query->port);
    }
    if (query->method == TSW_DHT_FIND_NODE) {
        tsw_bencode_write_key(&writer, "target");
        tsw_bencode_write_string(&writer, query->target, TSW_DHT_ID_SIZE);
    }
    if (query->method == TSW_DHT_ANNOUNCE_PEER) {
        tsw_bencode_write_key(&writer, "token");
        tsw_bencode_write_string(&writer, query->token, query->token_length);
    }
    if ((query->want_v4 || query->want_v6) && (query->method == TSW_DHT_FIND_NODE || query->method == TSW_DHT_GET_PEERS)) {
        tsw_bencode_write_key(&writer, "want");
        tsw_bencode_begin_list(&writer);
        if (query->want_v4) tsw_bencode_write_text(&writer, "n4");
        if (query->want_v6) tsw_bencode_write_text(&writer, "n6");
        tsw_bencode_end(&writer);
    }
    tsw_bencode_end(&writer);
    tsw_bencode_write_key(&writer, "q");
    tsw_bencode_write_text(&writer, name);
    if (query->read_only) {
        tsw_bencode_write_key(&writer, "ro");
        tsw_bencode_write_integer(&writer, 1);
    }
    tsw_bencode_write_key(&writer, "t");
    tsw_bencode_write_string(&writer, query->transaction, query->transaction_length);
    tsw_bencode_write_key(&writer, "v");
    tsw_bencode_write_string(&writer, TSW_DHT_CLIENT_VERSION, 4);
    tsw_bencode_write_key(&writer, "y");
    tsw_bencode_write_text(&writer, "q");
    tsw_bencode_end(&writer);
    return finish(&writer, out);
}

int tsw_dht_encode_response(const tsw_dht_response *response, tsw_byte_buffer *out) {
    uint8_t compact[TSW_DHT_COMPACT_V6];
    tsw_bencode_writer writer;
    tsw_bencode_writer_init(&writer, out);
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "ip");
    tsw_bencode_write_string(&writer, compact, tsw_dht_address_to_compact(response->requester, compact));
    tsw_bencode_write_key(&writer, "r");
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "id");
    tsw_bencode_write_string(&writer, response->own_id, TSW_DHT_ID_SIZE);
    if (response->nodes_length) {
        tsw_bencode_write_key(&writer, "nodes");
        tsw_bencode_write_string(&writer, response->nodes, response->nodes_length);
    }
    if (response->nodes6_length) {
        tsw_bencode_write_key(&writer, "nodes6");
        tsw_bencode_write_string(&writer, response->nodes6, response->nodes6_length);
    }
    if (response->token_length) {
        tsw_bencode_write_key(&writer, "token");
        tsw_bencode_write_string(&writer, response->token, response->token_length);
    }
    if (response->value_count > 0) {
        tsw_bencode_write_key(&writer, "values");
        tsw_bencode_begin_list(&writer);
        for (int i = 0; i < response->value_count; i++)
            tsw_bencode_write_string(&writer, compact, tsw_dht_address_to_compact(&response->values[i], compact));
        tsw_bencode_end(&writer);
    }
    tsw_bencode_end(&writer);
    tsw_bencode_write_key(&writer, "t");
    tsw_bencode_write_string(&writer, response->transaction, response->transaction_length);
    tsw_bencode_write_key(&writer, "v");
    tsw_bencode_write_string(&writer, TSW_DHT_CLIENT_VERSION, 4);
    tsw_bencode_write_key(&writer, "y");
    tsw_bencode_write_text(&writer, "r");
    tsw_bencode_end(&writer);
    return finish(&writer, out);
}

int tsw_dht_encode_error(const uint8_t *transaction, size_t transaction_length, int code, const char *text,
                         tsw_byte_buffer *out) {
    tsw_bencode_writer writer;
    tsw_bencode_writer_init(&writer, out);
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "e");
    tsw_bencode_begin_list(&writer);
    tsw_bencode_write_integer(&writer, code);
    tsw_bencode_write_text(&writer, text);
    tsw_bencode_end(&writer);
    tsw_bencode_write_key(&writer, "t");
    tsw_bencode_write_string(&writer, transaction, transaction_length);
    tsw_bencode_write_key(&writer, "v");
    tsw_bencode_write_string(&writer, TSW_DHT_CLIENT_VERSION, 4);
    tsw_bencode_write_key(&writer, "y");
    tsw_bencode_write_text(&writer, "e");
    tsw_bencode_end(&writer);
    return finish(&writer, out);
}
