/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_dht_state_file.c
 * @brief Implementation of `dht.dat` load and save.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_dht_state_file.h"
#include "tsw_dht_message.h"
#include "../bencode/tsw_bencode.h"

#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void read_nodes(const tsw_bencode_document *document, const char *key, size_t entry, tsw_dht_state *state) {
    long nodes = tsw_bencode_dict_find(document, 0, key);
    if (nodes < 0 || document->nodes[nodes].type != TSW_BENCODE_STRING || document->nodes[nodes].string_length % entry) return;
    const uint8_t *bytes = document->nodes[nodes].string;
    int taken = 0;
    for (size_t offset = 0; offset + entry <= document->nodes[nodes].string_length && taken < TSW_DHT_STATE_MAX_NODES; offset += entry) {
        tsw_dht_node *node = &state->nodes[state->node_count];
        memset(node, 0, sizeof *node);
        memcpy(node->id, bytes + offset, TSW_DHT_ID_SIZE);
        if (tsw_dht_address_from_compact(bytes + offset + TSW_DHT_ID_SIZE, entry - TSW_DHT_ID_SIZE, &node->address) != 0) continue;
        node->in_use = 1;
        state->node_count++;
        taken++;
    }
}

int tsw_dht_state_parse(const uint8_t *bytes, size_t length, tsw_dht_state *state) {
    memset(state, 0, sizeof *state);
    tsw_bencode_node nodes[16];
    tsw_bencode_document document = { nodes, 16, 0 };
    if (length > TSW_DHT_STATE_MAX_BYTES || tsw_bencode_decode(bytes, length, &document) != 0 || nodes[0].type != TSW_BENCODE_DICT) return -1;
    long version = tsw_bencode_dict_find(&document, 0, "v");
    long id = tsw_bencode_dict_find(&document, 0, "id");
    if (version < 0 || nodes[version].type != TSW_BENCODE_INTEGER || nodes[version].integer != 1) return -1;
    if (id < 0 || nodes[id].type != TSW_BENCODE_STRING || nodes[id].string_length != TSW_DHT_ID_SIZE) return -1;
    memcpy(state->id, nodes[id].string, TSW_DHT_ID_SIZE);
    read_nodes(&document, "nodes", TSW_DHT_COMPACT_NODE_V4, state);
    read_nodes(&document, "nodes6", TSW_DHT_COMPACT_NODE_V6, state);
    return 0;
}

int tsw_dht_state_load(const char *path, tsw_dht_state *state) {
    static uint8_t bytes[TSW_DHT_STATE_MAX_BYTES + 1];
    FILE *file = fopen(path, "rb");
    if (!file) return -1;
    size_t length = fread(bytes, 1, sizeof bytes, file);
    fclose(file);
    return tsw_dht_state_parse(bytes, length, state);
}

static void append_nodes(tsw_bencode_writer *writer, const tsw_dht_state *state, int family) {
    tsw_byte_buffer compact;
    tsw_byte_buffer_init(&compact);
    int written = 0;
    for (int i = 0; i < state->node_count && written < TSW_DHT_STATE_MAX_NODES; i++) {
        if (state->nodes[i].address.family != family) continue;
        uint8_t address[TSW_DHT_COMPACT_V6];
        tsw_byte_buffer_append(&compact, state->nodes[i].id, TSW_DHT_ID_SIZE);
        tsw_byte_buffer_append(&compact, address, tsw_dht_address_to_compact(&state->nodes[i].address, address));
        written++;
    }
    tsw_bencode_write_string(writer, compact.bytes ? compact.bytes : (const uint8_t *)"", compact.length);
    tsw_byte_buffer_free(&compact);
}

int tsw_dht_state_save(const char *path, const tsw_dht_state *state) {
    tsw_byte_buffer out;
    tsw_byte_buffer_init(&out);
    tsw_bencode_writer writer;
    tsw_bencode_writer_init(&writer, &out);
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "id");
    tsw_bencode_write_string(&writer, state->id, TSW_DHT_ID_SIZE);
    tsw_bencode_write_key(&writer, "nodes");
    append_nodes(&writer, state, 4);
    tsw_bencode_write_key(&writer, "nodes6");
    append_nodes(&writer, state, 6);
    tsw_bencode_write_key(&writer, "v");
    tsw_bencode_write_integer(&writer, 1);
    tsw_bencode_end(&writer);
    char temporary[4096];
    int ok = tsw_bencode_writer_status(&writer) == 0 && snprintf(temporary, sizeof temporary, "%s.tmp", path) < (int)sizeof temporary;
    int fd = ok ? open(temporary, O_WRONLY | O_CREAT | O_TRUNC, 0600) : -1;
    ok = fd >= 0 && write(fd, out.bytes, out.length) == (ssize_t)out.length;
    if (fd >= 0 && close(fd) != 0) ok = 0;
    if (ok && rename(temporary, path) != 0) ok = 0;
    if (!ok && fd >= 0) unlink(temporary);
    tsw_byte_buffer_free(&out);
    return ok ? 0 : -1;
}
