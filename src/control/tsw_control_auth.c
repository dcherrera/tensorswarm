/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_control_auth.c
 * @brief Implementation of the control API's token file and request checks.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_control_auth.h"
#include "../hash/tsw_hex.h"
#include "../wire/tsw_peer_id.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

static int read_token(int fd, const char *path, char token_hex[TSW_CONTROL_TOKEN_HEX + 1]) {
    struct stat status;
    if (fstat(fd, &status) != 0 || !S_ISREG(status.st_mode) || status.st_uid != geteuid()) {
        fprintf(stderr, "tswarmd: %s is not a regular file of this user; refused\n", path);
        return -1;
    }
    if (status.st_mode & 077) {
        fprintf(stderr, "tswarmd: %s is readable or writable by others (mode %03o); refused (chmod 600)\n", path,
                (unsigned)(status.st_mode & 0777));
        return -1;
    }
    char text[TSW_CONTROL_TOKEN_HEX + 2];
    ssize_t got = read(fd, text, sizeof text);
    uint8_t decoded[TSW_CONTROL_TOKEN_BYTES];
    if (got == TSW_CONTROL_TOKEN_HEX + 1 && text[TSW_CONTROL_TOKEN_HEX] == '\n') got--;
    text[got > 0 ? got : 0] = '\0';
    if (got != TSW_CONTROL_TOKEN_HEX || tsw_hex_decode(text, decoded, TSW_CONTROL_TOKEN_BYTES) != 0) {
        fprintf(stderr, "tswarmd: %s does not hold a token; refused\n", path);
        return -1;
    }
    memcpy(token_hex, text, TSW_CONTROL_TOKEN_HEX + 1);
    return 0;
}

static int create_token(const char *path, char token_hex[TSW_CONTROL_TOKEN_HEX + 1]) {
    uint8_t token[TSW_CONTROL_TOKEN_BYTES];
    if (tsw_random_bytes(token, sizeof token) != 0) {
        fprintf(stderr, "tswarmd: cannot read the OS random source\n");
        return -1;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) return errno == EEXIST ? 1 : -1;
    tsw_hex_encode(token, sizeof token, token_hex);
    memset(token, 0, sizeof token);
    char line[TSW_CONTROL_TOKEN_HEX + 1];
    memcpy(line, token_hex, TSW_CONTROL_TOKEN_HEX);
    line[TSW_CONTROL_TOKEN_HEX] = '\n';
    int ok = write(fd, line, sizeof line) == (ssize_t)sizeof line;
    if (close(fd) != 0) ok = 0;
    if (!ok) unlink(path);
    return ok ? 0 : -1;
}

int tsw_control_token_load_or_create(const char *path, char token_hex[TSW_CONTROL_TOKEN_HEX + 1]) {
    for (int attempt = 0; attempt < 2; attempt++) {
        int fd = open(path, O_RDONLY | O_NOFOLLOW);
        if (fd >= 0) {
            int result = read_token(fd, path, token_hex);
            close(fd);
            return result;
        }
        if (errno != ENOENT) break;
        int created = create_token(path, token_hex);
        if (created == 0) return 0;
        if (created < 0) break;          /* created == 1: another process made it first; read theirs */
    }
    fprintf(stderr, "tswarmd: cannot read or create %s (a symlink is refused)\n", path);
    return -1;
}

int tsw_control_peer_is_loopback(const struct sockaddr *address) {
    if (address->sa_family == AF_INET) {
        const struct sockaddr_in *v4 = (const struct sockaddr_in *)address;
        return (ntohl(v4->sin_addr.s_addr) >> 24) == 127;
    }
    if (address->sa_family == AF_INET6) {
        const uint8_t *ip = ((const struct sockaddr_in6 *)address)->sin6_addr.s6_addr;
        static const uint8_t loopback[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
        static const uint8_t mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
        return memcmp(ip, loopback, 16) == 0 || (memcmp(ip, mapped, 12) == 0 && ip[12] == 127);
    }
    return 0;
}

/* host:port exactly, host compared without case. */
static int names_daemon(const char *value, const char *host, uint16_t port) {
    char expected[600];
    snprintf(expected, sizeof expected, "%s:%u", host, port);
    return strcasecmp(value, expected) == 0;
}

static int host_allowed(const tsw_control_policy *policy, const char *host) {
    return names_daemon(host, "127.0.0.1", policy->port) || names_daemon(host, "localhost", policy->port) ||
           names_daemon(host, "[::1]", policy->port) || (policy->lan_host && names_daemon(host, policy->lan_host, policy->port));
}

static int origin_allowed(const tsw_control_policy *policy, const char *origin) {
    return strncmp(origin, "http://", 7) == 0 && host_allowed(policy, origin + 7);
}

tsw_control_verdict tsw_control_check_static(const tsw_control_policy *policy, const tsw_control_request *request, int peer_is_loopback) {
    if (!peer_is_loopback && !policy->lan_host) return TSW_CONTROL_BAD_PEER;
    if (!request->has_host || !host_allowed(policy, request->host)) return TSW_CONTROL_BAD_HOST;
    return TSW_CONTROL_ALLOWED;
}

/* Constant time over the expected length; the bearer prefix is not secret. */
static int token_matches(const tsw_control_request *request, const char *token_hex) {
    static const char prefix[] = "Bearer ";
    if (!request->has_authorization || strncmp(request->authorization, prefix, sizeof prefix - 1) != 0) return 0;
    const char *given = request->authorization + sizeof prefix - 1;
    if (strlen(given) != TSW_CONTROL_TOKEN_HEX) return 0;
    uint8_t difference = 0;
    for (int i = 0; i < TSW_CONTROL_TOKEN_HEX; i++) difference |= (uint8_t)(given[i] ^ token_hex[i]);
    return difference == 0;
}

static int is_json(const char *content_type) {
    static const char json[] = "application/json";
    size_t length = sizeof json - 1;
    return strncasecmp(content_type, json, length) == 0 && (content_type[length] == '\0' || content_type[length] == ';');
}

tsw_control_verdict tsw_control_check_api(const tsw_control_policy *policy, const tsw_control_request *request, int peer_is_loopback) {
    tsw_control_verdict verdict = tsw_control_check_static(policy, request, peer_is_loopback);
    if (verdict != TSW_CONTROL_ALLOWED) return verdict;
    if (request->has_origin && !origin_allowed(policy, request->origin)) return TSW_CONTROL_CROSS_SITE;
    if (request->has_sec_fetch_site && strcmp(request->sec_fetch_site, "same-origin") != 0 &&
        strcmp(request->sec_fetch_site, "none") != 0) return TSW_CONTROL_CROSS_SITE;
    if (!token_matches(request, policy->token_hex)) return TSW_CONTROL_NO_TOKEN;
    if (request->method == TSW_CONTROL_POST && (!request->has_content_type || !is_json(request->content_type)))
        return TSW_CONTROL_NOT_JSON;
    return TSW_CONTROL_ALLOWED;
}

int tsw_control_verdict_status(tsw_control_verdict verdict) {
    switch (verdict) {
    case TSW_CONTROL_NO_TOKEN: return 401;
    case TSW_CONTROL_NOT_JSON: return 415;
    case TSW_CONTROL_ALLOWED:  return 200;
    default:                   return 403;
    }
}
