/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_pex_message.c
 * @brief Implementation of the `ut_pex` codec.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_pex_message.h"
#include "../bencode/tsw_bencode.h"

#include <string.h>

#define PEX_MAX_NODES 32

/* Writes the compact form of every peer of one family (and its flags when flags_key is not NULL). */
static void write_list(tsw_bencode_writer *writer, const tsw_pex_peer *peers, int count, int v6, const char *key,
                       const char *flags_key) {
    uint8_t compact[TSW_PEX_MAX_PER_LIST * 18], flags[TSW_PEX_MAX_PER_LIST];
    size_t entry = v6 ? 18 : 6, taken = 0;
    for (int i = 0; i < count && taken < TSW_PEX_MAX_PER_LIST; i++) {
        if (peers[i].is_v6 != v6) continue;
        memcpy(compact + taken * entry, v6 ? peers[i].ip : peers[i].ip + 12, entry - 2);
        compact[taken * entry + entry - 2] = (uint8_t)(peers[i].port >> 8);
        compact[taken * entry + entry - 1] = (uint8_t)peers[i].port;
        flags[taken++] = peers[i].flags;
    }
    tsw_bencode_write_key(writer, key);
    tsw_bencode_write_string(writer, compact, taken * entry);
    if (!flags_key) return;
    tsw_bencode_write_key(writer, flags_key);
    tsw_bencode_write_string(writer, flags, taken);
}

int tsw_pex_encode(const tsw_pex_message *message, tsw_byte_buffer *out) {
    tsw_bencode_writer writer;
    tsw_bencode_writer_init(&writer, out);
    tsw_bencode_begin_dict(&writer);
    write_list(&writer, message->added, message->added_count, 0, "added", "added.f");
    write_list(&writer, message->added, message->added_count, 1, "added6", "added6.f");
    write_list(&writer, message->dropped, message->dropped_count, 0, "dropped", NULL);
    write_list(&writer, message->dropped, message->dropped_count, 1, "dropped6", NULL);
    tsw_bencode_end(&writer);
    return tsw_bencode_writer_status(&writer);
}

/* Reads one compact list (and its flags, if present and of matching length). @return 0, or -1 when malformed. */
static int read_list(const tsw_bencode_document *document, const char *key, const char *flags_key, int v6,
                     tsw_pex_peer *peers, int *count) {
    long list = tsw_bencode_dict_find(document, 0, key);
    if (list < 0) return 0;
    const tsw_bencode_node *node = &document->nodes[list];
    size_t entry = v6 ? 18 : 6;
    if (node->type != TSW_BENCODE_STRING || node->string_length % entry) return -1;
    size_t entries = node->string_length / entry;
    long flags = flags_key ? tsw_bencode_dict_find(document, 0, flags_key) : -1;
    const tsw_bencode_node *flag_node = flags >= 0 ? &document->nodes[flags] : NULL;
    int flags_usable = flag_node && flag_node->type == TSW_BENCODE_STRING && flag_node->string_length == entries;
    for (size_t i = 0, read = 0; i < entries && read < TSW_PEX_MAX_PER_LIST; i++, read++) {
        const uint8_t *compact = node->string + i * entry;
        tsw_pex_peer peer = { .is_v6 = v6 };
        if (!v6) peer.ip[10] = peer.ip[11] = 0xff;
        memcpy(v6 ? peer.ip : peer.ip + 12, compact, entry - 2);
        peer.port = (uint16_t)(compact[entry - 2] << 8 | compact[entry - 1]);
        peer.flags = flags_usable ? flag_node->string[i] : 0;
        if (peer.port != 0) peers[(*count)++] = peer;
    }
    return 0;
}

int tsw_pex_decode(const uint8_t *body, size_t length, tsw_pex_message *message) {
    tsw_bencode_node nodes[PEX_MAX_NODES];
    tsw_bencode_document document = { nodes, PEX_MAX_NODES, 0 };
    memset(message, 0, sizeof *message);
    if (length > TSW_PEX_MAX_BODY || tsw_bencode_decode(body, length, &document) != 0 || nodes[0].type != TSW_BENCODE_DICT)
        return -1;
    if (read_list(&document, "added", "added.f", 0, message->added, &message->added_count) != 0 ||
        read_list(&document, "added6", "added6.f", 1, message->added, &message->added_count) != 0 ||
        read_list(&document, "dropped", NULL, 0, message->dropped, &message->dropped_count) != 0 ||
        read_list(&document, "dropped6", NULL, 1, message->dropped, &message->dropped_count) != 0)
        return -1;
    return 0;
}
