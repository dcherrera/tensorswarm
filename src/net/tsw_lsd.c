/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_lsd.c
 * @brief Implementation of the BEP 14 node: sockets, announce timer, answers to searches, peers per wanted key.
 *
 * @status None
 * @issues None
 * @todo None
 */

#define _DEFAULT_SOURCE   /* glibc: struct ipv6_mreq and NI_MAXHOST are outside strict POSIX */

#include "tsw_lsd.h"
#include "tsw_clock.h"
#include "tsw_lsd_message.h"
#include "../hash/tsw_hex.h"
#include "../wire/tsw_peer_id.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define LSD_POLL_MS 250

typedef struct {
    uint8_t key[20];
    int64_t last_answer_ms;       /* held: last answer to a search (rate limit) */
} lsd_key;

typedef struct {
    int  key_index;               /* into wanted */
    char endpoint[128];
} lsd_found;

struct tsw_lsd {
    tsw_lsd_config  config;
    int             sockets[2];   /* IPv4, IPv6; -1 when unavailable */
    pthread_t       thread;
    pthread_mutex_t lock;
    int             stopping;
    char            cookie[TSW_LSD_COOKIE_LENGTH + 1];
    lsd_key        *held;
    int             held_count;
    int             held_dirty;   /* a key added since the last timer announce */
    lsd_key         wanted[TSW_LSD_MAX_WANTED];
    int             wanted_count;
    int             wanted_pending;   /* wanted keys from this index on are not yet searched for */
    lsd_found      *found;
    int             found_count;
    int64_t         next_announce_ms;
};

static int open_socket(int v6, uint16_t port) {
    int fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
#ifdef SO_REUSEPORT
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &yes, sizeof yes);
#endif
    int bound, joined;
    if (v6) {
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof yes);
        struct sockaddr_in6 address = { 0 };
        address.sin6_family = AF_INET6;
        address.sin6_port = htons(port);
        address.sin6_addr = in6addr_any;
        bound = bind(fd, (struct sockaddr *)&address, sizeof address);
        struct ipv6_mreq group = { 0 };
        inet_pton(AF_INET6, TSW_LSD_GROUP_V6, &group.ipv6mr_multiaddr);
        joined = setsockopt(fd, IPPROTO_IPV6, IPV6_JOIN_GROUP, &group, sizeof group);
        int hops = 1;
        setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof hops);
    } else {
        struct sockaddr_in address = { 0 };
        address.sin_family = AF_INET;
        address.sin_port = htons(port);
        address.sin_addr.s_addr = htonl(INADDR_ANY);
        bound = bind(fd, (struct sockaddr *)&address, sizeof address);
        struct ip_mreq group = { 0 };
        inet_pton(AF_INET, TSW_LSD_GROUP_V4, &group.imr_multiaddr);
        group.imr_interface.s_addr = htonl(INADDR_ANY);
        joined = setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &group, sizeof group);
        unsigned char ttl = 1, loop = 1;
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof ttl);
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof loop);
    }
    if (bound != 0 || joined != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Sends one announce of keys on every family. */
static void send_announce(tsw_lsd *lsd, const uint8_t (*keys)[20], int count) {
    uint16_t port = lsd->config.group_port;
    for (int f = 0; f < 2; f++) {
        if (lsd->sockets[f] < 0) continue;
        char host[64], packet[TSW_LSD_MAX_PACKET + 1];
        snprintf(host, sizeof host, f ? "[%s]:%u" : "%s:%u", f ? TSW_LSD_GROUP_V6 : TSW_LSD_GROUP_V4, port);
        tsw_lsd_announce announce = { .port = lsd->config.announce_port, .key_count = count };
        memcpy(announce.keys, keys, (size_t)count * 20);
        memcpy(announce.cookie, lsd->cookie, sizeof announce.cookie);
        int length = tsw_lsd_encode(host, &announce, packet, sizeof packet);
        if (length <= 0) continue;
        struct sockaddr_storage group = { 0 };
        socklen_t group_length;
        if (f) {
            struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&group;
            v6->sin6_family = AF_INET6;
            v6->sin6_port = htons(port);
            inet_pton(AF_INET6, TSW_LSD_GROUP_V6, &v6->sin6_addr);
            group_length = sizeof *v6;
        } else {
            struct sockaddr_in *v4 = (struct sockaddr_in *)&group;
            v4->sin_family = AF_INET;
            v4->sin_port = htons(port);
            inet_pton(AF_INET, TSW_LSD_GROUP_V4, &v4->sin_addr);
            group_length = sizeof *v4;
        }
        sendto(lsd->sockets[f], packet, (size_t)length, 0, (struct sockaddr *)&group, group_length);
    }
}

/* Under the lock: sends the given keys in packets of TSW_LSD_MAX_KEYS. */
static void announce_keys(tsw_lsd *lsd, const lsd_key *keys, int count) {
    uint8_t batch[TSW_LSD_MAX_KEYS][20];
    int in_batch = 0;
    for (int i = 0; i < count; i++) {
        memcpy(batch[in_batch++], keys[i].key, 20);
        if (in_batch == TSW_LSD_MAX_KEYS || i == count - 1) {
            send_announce(lsd, (const uint8_t (*)[20])batch, in_batch);
            in_batch = 0;
        }
    }
}

static int find_key(const lsd_key *keys, int count, const uint8_t key[20]) {
    for (int i = 0; i < count; i++)
        if (memcmp(keys[i].key, key, 20) == 0) return i;
    return -1;
}

/* Under the lock: an announce heard from sender. */
static void heard(tsw_lsd *lsd, const tsw_lsd_announce *announce, const struct sockaddr *sender, socklen_t length, int64_t now) {
    char host[NI_MAXHOST];
    if (strcmp(announce->cookie, lsd->cookie) == 0) return;   /* our own, looped back */
    if (getnameinfo(sender, length, host, sizeof host, NULL, 0, NI_NUMERICHOST) != 0) return;
    lsd_key answers[TSW_LSD_MAX_KEYS];
    int answer_count = 0;
    for (int k = 0; k < announce->key_count; k++) {
        int wanted = find_key(lsd->wanted, lsd->wanted_count, announce->keys[k]);
        if (wanted >= 0 && lsd->found_count < TSW_LSD_MAX_FOUND) {
            lsd_found *found = &lsd->found[lsd->found_count];
            snprintf(found->endpoint, sizeof found->endpoint, strchr(host, ':') ? "[%s]:%u" : "%s:%u", host, announce->port);
            int duplicate = 0;
            for (int i = 0; i < lsd->found_count && !duplicate; i++)
                duplicate = lsd->found[i].key_index == wanted && strcmp(lsd->found[i].endpoint, found->endpoint) == 0;
            if (!duplicate) found->key_index = wanted, lsd->found_count++;
        }
        int held = find_key(lsd->held, lsd->held_count, announce->keys[k]);
        if (held >= 0 && (lsd->held[held].last_answer_ms == 0 || now - lsd->held[held].last_answer_ms >= TSW_LSD_ANSWER_MS)) {
            lsd->held[held].last_answer_ms = now;
            answers[answer_count++] = lsd->held[held];
        }
    }
    if (answer_count > 0) announce_keys(lsd, answers, answer_count);
}

static void receive_ready(tsw_lsd *lsd, int fd) {
    uint8_t packet[TSW_LSD_MAX_PACKET + 1];
    struct sockaddr_storage sender;
    socklen_t sender_length = sizeof sender;
    ssize_t got = recvfrom(fd, packet, sizeof packet, 0, (struct sockaddr *)&sender, &sender_length);
    tsw_lsd_announce announce;
    if (got <= 0 || got > TSW_LSD_MAX_PACKET || tsw_lsd_parse(packet, (size_t)got, &announce) != 0) return;
    pthread_mutex_lock(&lsd->lock);
    heard(lsd, &announce, (struct sockaddr *)&sender, sender_length, tsw_clock_ms());
    pthread_mutex_unlock(&lsd->lock);
}

/* Under the lock: the 5-minute announce of held keys, and searches for newly wanted keys. */
static void send_due(tsw_lsd *lsd, int64_t now) {
    if (lsd->held_count > 0 && (now >= lsd->next_announce_ms || lsd->held_dirty)) {
        announce_keys(lsd, lsd->held, lsd->held_count);
        lsd->next_announce_ms = now + TSW_LSD_ANNOUNCE_MS;
        lsd->held_dirty = 0;
    }
    if (lsd->wanted_pending < lsd->wanted_count) {
        announce_keys(lsd, lsd->wanted + lsd->wanted_pending, lsd->wanted_count - lsd->wanted_pending);
        lsd->wanted_pending = lsd->wanted_count;
    }
}

static void *lsd_thread(void *argument) {
    tsw_lsd *lsd = argument;
    for (int stopping = 0; !stopping;) {
        struct pollfd fds[2];
        int count = 0;
        for (int f = 0; f < 2; f++)
            if (lsd->sockets[f] >= 0) fds[count++] = (struct pollfd){ lsd->sockets[f], POLLIN, 0 };
        int ready = poll(fds, (nfds_t)count, LSD_POLL_MS);
        for (int i = 0; ready > 0 && i < count; i++)
            if (fds[i].revents & POLLIN) receive_ready(lsd, fds[i].fd);
        pthread_mutex_lock(&lsd->lock);
        send_due(lsd, tsw_clock_ms());
        stopping = lsd->stopping;
        pthread_mutex_unlock(&lsd->lock);
    }
    return NULL;
}

tsw_lsd *tsw_lsd_start(const tsw_lsd_config *config) {
    tsw_lsd *lsd = calloc(1, sizeof *lsd);
    if (!lsd) return NULL;
    lsd->config = *config;
    if (!lsd->config.group_port) lsd->config.group_port = TSW_LSD_DEFAULT_PORT;
    if (!lsd->config.announce_port) {
        free(lsd);
        return NULL;
    }
    lsd->held = calloc(TSW_LSD_MAX_HELD, sizeof *lsd->held);
    lsd->found = calloc(TSW_LSD_MAX_FOUND, sizeof *lsd->found);
    uint8_t random_bytes[TSW_LSD_COOKIE_LENGTH / 2];
    lsd->sockets[0] = open_socket(0, lsd->config.group_port);
    lsd->sockets[1] = open_socket(1, lsd->config.group_port);
    if (!lsd->held || !lsd->found || tsw_random_bytes(random_bytes, sizeof random_bytes) != 0 ||
        (lsd->sockets[0] < 0 && lsd->sockets[1] < 0)) {
        fprintf(stderr, "tswarm: local discovery (LSD) unavailable: no multicast on UDP port %u\n", lsd->config.group_port);
        for (int f = 0; f < 2; f++) if (lsd->sockets[f] >= 0) close(lsd->sockets[f]);
        free(lsd->held);
        free(lsd->found);
        free(lsd);
        return NULL;
    }
    tsw_hex_encode(random_bytes, sizeof random_bytes, lsd->cookie);
    pthread_mutex_init(&lsd->lock, NULL);
    if (pthread_create(&lsd->thread, NULL, lsd_thread, lsd) != 0) {
        lsd->stopping = 1;
        tsw_lsd_stop(lsd);
        return NULL;
    }
    return lsd;
}

void tsw_lsd_hold(tsw_lsd *lsd, const uint8_t key[20]) {
    pthread_mutex_lock(&lsd->lock);
    if (lsd->held_count < TSW_LSD_MAX_HELD && find_key(lsd->held, lsd->held_count, key) < 0) {
        memcpy(lsd->held[lsd->held_count++].key, key, 20);
        lsd->held_dirty = 1;
    }
    pthread_mutex_unlock(&lsd->lock);
}

void tsw_lsd_want(tsw_lsd *lsd, const uint8_t key[20]) {
    pthread_mutex_lock(&lsd->lock);
    if (lsd->wanted_count < TSW_LSD_MAX_WANTED && find_key(lsd->wanted, lsd->wanted_count, key) < 0)
        memcpy(lsd->wanted[lsd->wanted_count++].key, key, 20);
    pthread_mutex_unlock(&lsd->lock);
}

int tsw_lsd_peers(tsw_lsd *lsd, const uint8_t key[20], char (*endpoints)[128], int count, int max) {
    pthread_mutex_lock(&lsd->lock);
    int wanted = find_key(lsd->wanted, lsd->wanted_count, key);
    for (int i = 0; wanted >= 0 && i < lsd->found_count && count < max; i++) {
        if (lsd->found[i].key_index != wanted) continue;
        int duplicate = 0;
        for (int e = 0; e < count && !duplicate; e++) duplicate = strcmp(endpoints[e], lsd->found[i].endpoint) == 0;
        if (!duplicate) snprintf(endpoints[count++], 128, "%s", lsd->found[i].endpoint);
    }
    pthread_mutex_unlock(&lsd->lock);
    return count;
}

void tsw_lsd_stop(tsw_lsd *lsd) {
    if (!lsd) return;
    pthread_mutex_lock(&lsd->lock);
    int running = !lsd->stopping;
    lsd->stopping = 1;
    pthread_mutex_unlock(&lsd->lock);
    if (running) pthread_join(lsd->thread, NULL);
    for (int f = 0; f < 2; f++) if (lsd->sockets[f] >= 0) close(lsd->sockets[f]);
    pthread_mutex_destroy(&lsd->lock);
    free(lsd->held);
    free(lsd->found);
    free(lsd);
}
