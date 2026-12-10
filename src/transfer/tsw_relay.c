/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_relay.c
 * @brief Implementation of the BEP 55 relay registry.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_relay.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    int                   used;
    uint8_t               ip[16];
    uint16_t              endpoint_port;
    uint16_t              listen_port;
    int                   supports_holepunch;
    int64_t               last_rendezvous_ms;
    tsw_holepunch_message outbox[TSW_RELAY_OUTBOX];
    int                   outbox_count;
} relay_member;

struct tsw_relay {
    pthread_mutex_t lock;
    relay_member   *members;
    int             capacity;
};

static const uint8_t v4_mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };

tsw_relay *tsw_relay_new(int capacity) {
    tsw_relay *relay = calloc(1, sizeof *relay);
    if (!relay || !(relay->members = calloc((size_t)capacity, sizeof *relay->members))) {
        free(relay);
        return NULL;
    }
    relay->capacity = capacity;
    pthread_mutex_init(&relay->lock, NULL);
    return relay;
}

void tsw_relay_free(tsw_relay *relay) {
    if (!relay) return;
    pthread_mutex_destroy(&relay->lock);
    free(relay->members);
    free(relay);
}

int tsw_relay_join(tsw_relay *relay, int slot, const uint8_t ip[16], uint16_t endpoint_port, uint16_t listen_port,
                   int supports_holepunch) {
    pthread_mutex_lock(&relay->lock);
    if (slot < 0 || slot >= relay->capacity || !relay->members[slot].used)
        for (slot = 0; slot < relay->capacity && relay->members[slot].used; slot++) { }
    if (slot < relay->capacity) {
        relay_member *member = &relay->members[slot];
        if (!member->used) memset(member, 0, sizeof *member);
        member->used = 1;
        memcpy(member->ip, ip, 16);
        member->endpoint_port = endpoint_port;
        member->listen_port = listen_port;
        member->supports_holepunch = supports_holepunch;
    }
    pthread_mutex_unlock(&relay->lock);
    return slot < relay->capacity ? slot : -1;
}

void tsw_relay_leave(tsw_relay *relay, int slot) {
    if (slot < 0 || slot >= relay->capacity) return;
    pthread_mutex_lock(&relay->lock);
    relay->members[slot].used = 0;
    pthread_mutex_unlock(&relay->lock);
}

/* The 16-byte form of a message's address (IPv4 mapped). */
static void message_ip(const tsw_holepunch_message *message, uint8_t ip[16]) {
    if (message->is_v6) {
        memcpy(ip, message->ip, 16);
    } else {
        memcpy(ip, v4_mapped, 12);
        memcpy(ip + 12, message->ip, 4);
    }
}

static void endpoint_message(tsw_holepunch_message *message, uint8_t type, const relay_member *member) {
    memset(message, 0, sizeof *message);
    message->type = type;
    message->is_v6 = memcmp(member->ip, v4_mapped, 12) != 0;
    memcpy(message->ip, message->is_v6 ? member->ip : member->ip + 12, message->is_v6 ? 16 : 4);
    message->port = member->endpoint_port;
}

/* Under the lock: the target's slot, or a BEP 55 error code as a negative number. */
static int find_target(const tsw_relay *relay, int slot, const tsw_holepunch_message *rendezvous) {
    uint8_t ip[16];
    message_ip(rendezvous, ip);
    static const uint8_t zero[16] = { 0 };
    if (memcmp(ip + 12, zero, 4) == 0 && memcmp(ip, v4_mapped, 12) == 0) return -TSW_HOLEPUNCH_NO_SUCH_PEER;
    if (memcmp(ip, zero, 16) == 0) return -TSW_HOLEPUNCH_NO_SUCH_PEER;
    const relay_member *self = &relay->members[slot];
    if (memcmp(ip, self->ip, 16) == 0 && rendezvous->port == self->endpoint_port) return -TSW_HOLEPUNCH_NO_SELF;
    for (int i = 0; i < relay->capacity; i++) {
        const relay_member *member = &relay->members[i];
        int named = member->endpoint_port == rendezvous->port || (member->listen_port && member->listen_port == rendezvous->port);
        if (i == slot || !member->used || !named || memcmp(member->ip, ip, 16) != 0) continue;
        return member->supports_holepunch ? i : -TSW_HOLEPUNCH_NO_SUPPORT;
    }
    return -TSW_HOLEPUNCH_NOT_CONNECTED;
}

int tsw_relay_rendezvous(tsw_relay *relay, int slot, const tsw_holepunch_message *rendezvous, tsw_holepunch_message *reply,
                         int64_t now_ms) {
    if (slot < 0 || slot >= relay->capacity || rendezvous->type != TSW_HOLEPUNCH_RENDEZVOUS) return 0;
    pthread_mutex_lock(&relay->lock);
    relay_member *self = &relay->members[slot];
    if (!self->used || (self->last_rendezvous_ms && now_ms - self->last_rendezvous_ms < TSW_RELAY_RENDEZVOUS_GAP_MS)) {
        pthread_mutex_unlock(&relay->lock);
        return 0;
    }
    self->last_rendezvous_ms = now_ms;
    int target = self->endpoint_port ? find_target(relay, slot, rendezvous) : -TSW_HOLEPUNCH_NO_SUCH_PEER;
    if (target >= 0 && relay->members[target].outbox_count >= TSW_RELAY_OUTBOX) target = -TSW_HOLEPUNCH_NOT_CONNECTED;
    if (target >= 0) {
        relay_member *other = &relay->members[target];
        endpoint_message(&other->outbox[other->outbox_count++], TSW_HOLEPUNCH_CONNECT, self);
        endpoint_message(reply, TSW_HOLEPUNCH_CONNECT, other);
    } else {
        *reply = *rendezvous;   /* an error names the endpoint it is about */
        reply->type = TSW_HOLEPUNCH_ERROR;
        reply->error_code = (uint32_t)-target;
    }
    pthread_mutex_unlock(&relay->lock);
    return 1;
}

int tsw_relay_take(tsw_relay *relay, int slot, tsw_holepunch_message *message) {
    if (slot < 0 || slot >= relay->capacity) return 0;
    pthread_mutex_lock(&relay->lock);
    relay_member *member = &relay->members[slot];
    int taken = member->used && member->outbox_count > 0;
    if (taken) {
        *message = member->outbox[0];
        memmove(member->outbox, member->outbox + 1, (size_t)(--member->outbox_count) * sizeof *message);
    }
    pthread_mutex_unlock(&relay->lock);
    return taken;
}
