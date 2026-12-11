/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_link.c
 * @brief Implementation of link parsing and formatting.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_link.h"
#include "../hash/tsw_hex.h"

#include <stdio.h>
#include <string.h>

static int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Percent-decodes [text, text+length) into out; only printable non-space bytes may result. @return 0, or -1. */
static int percent_decode(const char *text, size_t length, char *out, size_t capacity) {
    size_t written = 0;
    for (size_t i = 0; i < length; i++) {
        int c = (unsigned char)text[i];
        if (c == '%') {
            if (length - i < 3 || hex_digit(text[i + 1]) < 0 || hex_digit(text[i + 2]) < 0) return -1;
            c = hex_digit(text[i + 1]) * 16 + hex_digit(text[i + 2]);
            i += 2;
        }
        if (c < 0x21 || c > 0x7e || written + 1 >= capacity) return -1;
        out[written++] = (char)c;
    }
    out[written] = '\0';
    return 0;
}

static int parse_hex32(const char *text, size_t length, uint8_t out[32]) {
    char buffer[65];
    if (length != 64) return -1;
    memcpy(buffer, text, 64);
    buffer[64] = '\0';
    return tsw_hex_decode(buffer, out, 32);
}

static int parse_decimal(const char *text, uint64_t *value) {
    uint64_t total = 0;
    if (!text[0] || (text[0] == '0' && text[1])) return -1;
    for (; *text; text++) {
        if (*text < '0' || *text > '9' || total > (UINT64_MAX - 9) / 10) return -1;
        total = total * 10 + (uint64_t)(*text - '0');
    }
    *value = total;
    return 0;
}

static int add_source(char (*list)[TSW_LINK_MAX_URL + 1], int *count, const char *value, int is_url) {
    if (*count >= TSW_LINK_MAX_SOURCES) return -1;
    if (is_url && strncmp(value, "https://", 8) != 0) return -1;
    snprintf(list[(*count)++], TSW_LINK_MAX_URL + 1, "%s", value);
    return 0;
}

/* One query parameter (already split at '='). Unknown keys are ignored. @return 0, or -1. */
static int apply_parameter(tsw_link *link, const char *key, size_t key_length, const char *value) {
    int magnet = link->kind == TSW_LINK_MAGNET;
    if ((!magnet && key_length == 1 && key[0] == 's') || (magnet && key_length == 2 && memcmp(key, "xl", 2) == 0)) {
        if (link->has_size || parse_decimal(value, &link->size) != 0) return -1;
        link->has_size = 1;
    } else if (!magnet && key_length == 1 && key[0] == 'r') {
        if (link->has_root || parse_hex32(value, strlen(value), link->root) != 0) return -1;
        link->has_root = 1;
    } else if ((!magnet && key_length == 1 && key[0] == 'w') || (magnet && key_length == 2 && memcmp(key, "ws", 2) == 0)) {
        return add_source(link->web, &link->web_count, value, 1);
    } else if ((!magnet && key_length == 1 && key[0] == 'p') || (magnet && key_length == 4 && memcmp(key, "x.pe", 4) == 0)) {
        if (link->peer_count >= TSW_LINK_MAX_SOURCES || strlen(value) >= TSW_LINK_MAX_ENDPOINT || !strchr(value, ':')) return -1;
        snprintf(link->peers[link->peer_count++], TSW_LINK_MAX_ENDPOINT, "%s", value);
    } else if (magnet && key_length == 2 && memcmp(key, "xt", 2) == 0) {
        static const char prefix[] = "urn:btmh:1220";   /* multihash: sha2-256, 32 bytes */
        if (strncmp(value, prefix, sizeof prefix - 1) != 0 || link->has_hash ||
            parse_hex32(value + sizeof prefix - 1, strlen(value + sizeof prefix - 1), link->hash) != 0)
            return -1;
        link->has_hash = 1;
    }
    return 0;
}

/* Keys this parser reads; any other (dn, tr, ...) is skipped without decoding its value. */
static int is_known_key(const tsw_link *link, const char *key, size_t length) {
    static const char *const tswarm_keys[] = { "s", "r", "w", "p" };
    static const char *const magnet_keys[] = { "xt", "xl", "ws", "x.pe" };
    const char *const *keys = link->kind == TSW_LINK_MAGNET ? magnet_keys : tswarm_keys;
    for (int i = 0; i < 4; i++)
        if (strlen(keys[i]) == length && memcmp(keys[i], key, length) == 0) return 1;
    return 0;
}

static int parse_query(tsw_link *link, const char *query) {
    char value[TSW_LINK_MAX_URL + 1];
    while (*query) {
        const char *end = strchr(query, '&');
        size_t length = end ? (size_t)(end - query) : strlen(query);
        const char *equals = memchr(query, '=', length);
        if (!equals || equals == query) return -1;
        size_t key_length = (size_t)(equals - query);
        if (is_known_key(link, query, key_length)) {
            if (percent_decode(equals + 1, length - key_length - 1, value, sizeof value) != 0) return -1;
            if (apply_parameter(link, query, key_length, value) != 0) return -1;
        }
        query += length + (end ? 1 : 0);
        if (end && !*query) return -1;   /* trailing '&' */
    }
    return 0;
}

static int parse_publisher(tsw_link *link, const char *rest) {
    const char *slash = strchr(rest, '/');
    if (!slash || parse_hex32(rest, (size_t)(slash - rest), link->hash) != 0) return -1;
    link->has_hash = 1;
    const char *query = strchr(slash + 1, '?');
    size_t name_length = query ? (size_t)(query - slash - 1) : strlen(slash + 1);
    if (name_length == 0 || name_length > TSW_LINK_MAX_NAME) return -1;
    if (percent_decode(slash + 1, name_length, link->name, sizeof link->name) != 0) return -1;
    return query ? parse_query(link, query + 1) : 0;
}

static int parse_tswarm(tsw_link *link, const char *rest) {
    if (rest[0] == 'k' && rest[1] == '/') {
        link->kind = TSW_LINK_PUBLISHER;
        return parse_publisher(link, rest + 2);
    }
    if ((rest[0] != 'f' && rest[0] != 'm') || rest[1] != '/') return -1;
    link->kind = rest[0] == 'f' ? TSW_LINK_FILE : TSW_LINK_MANIFEST;
    const char *query = strchr(rest + 2, '?');
    size_t hash_length = query ? (size_t)(query - rest - 2) : strlen(rest + 2);
    if (parse_hex32(rest + 2, hash_length, link->hash) != 0) return -1;
    link->has_hash = 1;
    if (query && parse_query(link, query + 1) != 0) return -1;
    if (link->kind == TSW_LINK_MANIFEST && (link->has_root || link->web_count)) return -1;
    if (link->kind == TSW_LINK_FILE && link->has_size && link->size == 0) return -1;
    return 0;
}

int tsw_link_parse(const char *text, tsw_link *link) {
    memset(link, 0, sizeof *link);
    size_t length = strnlen(text, TSW_LINK_MAX_LENGTH + 1);
    if (length == 0 || length > TSW_LINK_MAX_LENGTH) return -1;
    if (strncmp(text, "tswarm:", 7) == 0) return parse_tswarm(link, text + 7);
    if (strncmp(text, "magnet:?", 8) != 0) return -1;
    link->kind = TSW_LINK_MAGNET;
    return parse_query(link, text + 8) == 0 && link->has_hash ? 0 : -1;
}

int tsw_link_format_manifest(const uint8_t id[32], uint64_t size, char *out, size_t capacity) {
    char hex[65];
    tsw_hex_encode(id, 32, hex);
    int written = snprintf(out, capacity, "tswarm:m/%s?s=%llu", hex, (unsigned long long)size);
    return written > 0 && (size_t)written < capacity ? 0 : -1;
}

int tsw_link_format_file(const uint8_t sha256[32], uint64_t size, const uint8_t *root, char *out, size_t capacity) {
    char hex[65], root_hex[65];
    tsw_hex_encode(sha256, 32, hex);
    if (root) tsw_hex_encode(root, 32, root_hex);
    int written = snprintf(out, capacity, "tswarm:f/%s?s=%llu%s%s", hex, (unsigned long long)size, root ? "&r=" : "",
                           root ? root_hex : "");
    return written > 0 && (size_t)written < capacity ? 0 : -1;
}

/* Appends text, percent-encoding every byte outside RFC 3986 unreserved and `keep`. @return 0, or -1 when full. */
static int append_encoded(char *out, size_t capacity, size_t *used, const char *text, const char *keep) {
    static const char digits[] = "0123456789ABCDEF";
    for (; *text; text++) {
        unsigned char c = (unsigned char)*text;
        int plain = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || strchr("-._~", c) ||
                    (keep && strchr(keep, c));
        if (*used + (plain ? 1 : 3) >= capacity) return -1;
        if (plain) {
            out[(*used)++] = (char)c;
        } else {
            out[(*used)++] = '%';
            out[(*used)++] = digits[c >> 4];
            out[(*used)++] = digits[c & 15];
        }
    }
    out[*used] = '\0';
    return 0;
}

int tsw_link_format_magnet(const uint8_t infohash[32], uint64_t size, const char *name, const char *const *webs,
                           int web_count, const char *const *peers, int peer_count, char *out, size_t capacity) {
    char hex[65];
    tsw_hex_encode(infohash, 32, hex);
    int written = snprintf(out, capacity, "magnet:?xt=urn:btmh:1220%s", hex);
    if (written <= 0 || (size_t)written >= capacity) return -1;
    size_t used = (size_t)written;
    if (name && name[0] && (append_encoded(out, capacity, &used, "&dn=", "&=") != 0 ||
                            append_encoded(out, capacity, &used, name, NULL) != 0))
        return -1;
    written = snprintf(out + used, capacity - used, "&xl=%llu", (unsigned long long)size);
    if (written <= 0 || (size_t)written >= capacity - used) return -1;
    used += (size_t)written;
    for (int i = 0; i < web_count; i++)
        if (append_encoded(out, capacity, &used, "&ws=", "&=") != 0 || append_encoded(out, capacity, &used, webs[i], NULL) != 0)
            return -1;
    for (int i = 0; i < peer_count; i++)   /* libtorrent reads x.pe without unescaping: keep host:port as is */
        if (append_encoded(out, capacity, &used, "&x.pe=", "&=") != 0 || append_encoded(out, capacity, &used, peers[i], ":[]") != 0)
            return -1;
    return 0;
}
