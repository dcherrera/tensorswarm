/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_utp.c
 * @brief Implementation of the uTP engine: connection table, socketpair bridge, accept queue, engine thread.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_utp.h"
#include "tsw_utp_connection.h"
#include "../net/tsw_clock.h"
#include "../wire/tsw_peer_id.h"

#include <errno.h>
#include <fcntl.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

#define ENGINE_POLL_MS        10
#define BRIDGE_BUFFER_BYTES   (256 * 1024)
#define READ_CHUNK            (16 * 1024)
#define MAX_DATAGRAMS_PER_RUN 256
#define CONTACTED_ADDRESSES   64
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0            /* macOS: SO_NOSIGPIPE on the socketpair instead */
#endif

typedef struct {
    tsw_utp_connection     *connection;
    struct sockaddr_storage peer;
    socklen_t               peer_length;
    int                     engine_fd;        /* our end of the socketpair; -1 before an incoming one is accepted */
    int                     user_fd;          /* the caller's end, until handed over */
    int                     incoming;
    int                     local_closed;     /* EOF read from engine_fd: FIN queued */
    int                     write_shut;       /* the peer's FIN passed on */
    int                     connect_waiting;  /* a tsw_utp_connect caller still owns this entry */
    int                     abandoned;        /* that caller gave up */
    int                     punch;            /* BEP 55 punch: reset once connected */
    struct tsw_utp         *engine;
} engine_entry;

typedef struct {
    int                     fd;
    struct sockaddr_storage from;
} accepted_connection;

struct tsw_utp {
    tsw_utp_config      config;
    int                 sockets[2];           /* own sockets: [0] IPv4, [1] IPv6; -1 when absent */
    uint16_t            port;
    int                 wake_pipe[2];
    int                 accept_pipe[2];
    accepted_connection accept_queue[TSW_UTP_ACCEPT_QUEUE];
    int                 accept_head, accept_count;
    engine_entry      **entries;
    int                 entry_capacity;
    struct sockaddr_storage contacted[CONTACTED_ADDRESSES];   /* drop_unsolicited: addresses we connected to */
    int                 contacted_next;
    pthread_t           thread;
    pthread_mutex_t     lock;
    pthread_cond_t      changed;
    int                 stopping;
};

static int64_t now_us(void) { return tsw_clock_ms() * 1000; }

static int same_address(const struct sockaddr_storage *a, const struct sockaddr *b) {
    if (a->ss_family != b->sa_family) return 0;
    if (b->sa_family == AF_INET) {
        const struct sockaddr_in *x = (const struct sockaddr_in *)a, *y = (const struct sockaddr_in *)b;
        return x->sin_port == y->sin_port && x->sin_addr.s_addr == y->sin_addr.s_addr;
    }
    const struct sockaddr_in6 *x = (const struct sockaddr_in6 *)a, *y = (const struct sockaddr_in6 *)b;
    return b->sa_family == AF_INET6 && x->sin6_port == y->sin6_port && memcmp(&x->sin6_addr, &y->sin6_addr, 16) == 0;
}

static void entry_emit(void *context, const uint8_t *datagram, size_t length) {
    engine_entry *entry = context;
    tsw_utp *utp = entry->engine;
    if (utp->config.send) {
        utp->config.send(utp->config.send_context, (const struct sockaddr *)&entry->peer, entry->peer_length, datagram, length);
        return;
    }
    int fd = utp->sockets[entry->peer.ss_family == AF_INET ? 0 : 1];
    if (fd >= 0) sendto(fd, datagram, length, 0, (const struct sockaddr *)&entry->peer, entry->peer_length);
}

static void wake(tsw_utp *utp) {
    uint8_t byte = 1;
    if (write(utp->wake_pipe[1], &byte, 1) < 0) { /* full pipe: the thread is already due to wake */ }
}

static int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    return flags < 0 ? -1 : fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

/* A socketpair with larger buffers; the engine end is non-blocking. @return 0, or -1. */
static int open_bridge(int *engine_fd, int *user_fd) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) return -1;
    int size = BRIDGE_BUFFER_BYTES;
    for (int i = 0; i < 2; i++) {
        setsockopt(pair[i], SOL_SOCKET, SO_SNDBUF, &size, sizeof size);
        setsockopt(pair[i], SOL_SOCKET, SO_RCVBUF, &size, sizeof size);
#ifdef SO_NOSIGPIPE
        int yes = 1;
        setsockopt(pair[i], SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof yes);
#endif
    }
    if (set_nonblocking(pair[0]) != 0) {
        close(pair[0]);
        close(pair[1]);
        return -1;
    }
    *engine_fd = pair[0];
    *user_fd = pair[1];
    return 0;
}

/* Under the lock. @return a free slot index, or -1 when the table is full. */
static int free_slot(const tsw_utp *utp) {
    for (int i = 0; i < utp->entry_capacity; i++) if (!utp->entries[i]) return i;
    return -1;
}

static int half_open_count(const tsw_utp *utp) {
    int count = 0;
    for (int i = 0; i < utp->entry_capacity; i++)
        if (utp->entries[i] && tsw_utp_connection_state(utp->entries[i]->connection) == TSW_UTP_SYN_RECEIVED) count++;
    return count;
}

static engine_entry *find_entry(const tsw_utp *utp, const struct sockaddr *from, uint16_t id, int match_send_id) {
    for (int i = 0; i < utp->entry_capacity; i++) {
        engine_entry *entry = utp->entries[i];
        if (!entry || !same_address(&entry->peer, from)) continue;
        if (tsw_utp_connection_receive_id(entry->connection) == id) return entry;
        if (match_send_id && tsw_utp_connection_send_id(entry->connection) == id) return entry;
    }
    return NULL;
}

/* drop_unsolicited: did we connect to this address and port lately (as a port-restricted NAT filters)? */
static int was_contacted(const tsw_utp *utp, const struct sockaddr *from) {
    for (int i = 0; i < CONTACTED_ADDRESSES; i++)
        if (same_address(&utp->contacted[i], from)) return 1;
    return 0;
}

static engine_entry *entry_new(tsw_utp *utp, const struct sockaddr *peer, socklen_t peer_length) {
    engine_entry *entry = calloc(1, sizeof *entry);
    if (!entry) return NULL;
    memcpy(&entry->peer, peer, peer_length);
    entry->peer_length = peer_length;
    entry->engine_fd = entry->user_fd = -1;
    entry->engine = utp;
    return entry;
}

static void entry_free(engine_entry *entry) {
    if (entry->engine_fd >= 0) close(entry->engine_fd);
    if (entry->user_fd >= 0) close(entry->user_fd);
    tsw_utp_connection_free(entry->connection);
    free(entry);
}

/* An incoming connection just proved its address: give it a socketpair and queue it for accept. */
static void queue_accepted(tsw_utp *utp, engine_entry *entry) {
    int user_fd;
    if (utp->accept_count >= TSW_UTP_ACCEPT_QUEUE || open_bridge(&entry->engine_fd, &user_fd) != 0) {
        tsw_utp_connection_reset(entry->connection, now_us());
        return;
    }
    accepted_connection *slot = &utp->accept_queue[(utp->accept_head + utp->accept_count) % TSW_UTP_ACCEPT_QUEUE];
    slot->fd = user_fd;
    memcpy(&slot->from, &entry->peer, entry->peer_length);
    utp->accept_count++;
    uint8_t byte = 1;
    if (write(utp->accept_pipe[1], &byte, 1) != 1) { /* the queue count, not the pipe, is authoritative */ }
}

/* Received bytes to the caller's end; the peer's FIN becomes EOF there. */
static void deliver_to_local(engine_entry *entry, int64_t now) {
    const uint8_t *bytes;
    size_t length;
    while ((length = tsw_utp_connection_peek(entry->connection, &bytes)) > 0) {
        ssize_t written = send(entry->engine_fd, bytes, length, MSG_NOSIGNAL);
        if (written < 0 && errno == EINTR) continue;
        if (written < 0 && errno != EAGAIN && errno != EWOULDBLOCK) written = (ssize_t)length;   /* reader gone: drop */
        if (written <= 0) break;
        tsw_utp_connection_consume(entry->connection, (size_t)written, now);
    }
    if (!entry->write_shut && tsw_utp_connection_peer_finished(entry->connection)) {
        shutdown(entry->engine_fd, SHUT_WR);
        entry->write_shut = 1;
    }
}

/* Bytes the caller wrote, into the connection while it has room; EOF queues our FIN. */
static void read_from_local(engine_entry *entry, int64_t now) {
    uint8_t buffer[READ_CHUNK];
    size_t room;
    while (!entry->local_closed && (room = tsw_utp_connection_send_room(entry->connection)) > 0) {
        ssize_t got = read(entry->engine_fd, buffer, room < sizeof buffer ? room : sizeof buffer);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        if (got <= 0) {
            entry->local_closed = 1;
            tsw_utp_connection_close(entry->connection, now);
            return;
        }
        if (tsw_utp_connection_write(entry->connection, buffer, (size_t)got, now) != (size_t)got) {
            tsw_utp_connection_reset(entry->connection, now);   /* out of memory: bytes would be lost */
            return;
        }
    }
}

/* Under the lock: routes one datagram. */
static void receive_locked(tsw_utp *utp, const uint8_t *datagram, size_t length, const struct sockaddr *from, socklen_t from_length) {
    tsw_utp_packet packet;
    if (tsw_utp_packet_parse(datagram, length, &packet) != 0) return;
    int64_t now = now_us();
    engine_entry *entry;
    if (packet.type == TSW_UTP_ST_SYN) {
        entry = find_entry(utp, from, (uint16_t)(packet.connection_id + 1), 0);
        if (entry) {
            tsw_utp_connection_receive(entry->connection, &packet, now);   /* repeated SYN: state packet again */
            return;
        }
        int slot = free_slot(utp);
        if (!utp->config.accept_incoming || slot < 0 || half_open_count(utp) >= utp->config.max_half_open) return;
        if (utp->config.drop_unsolicited && !was_contacted(utp, from)) return;
        uint16_t initial_seq;
        if (!(entry = entry_new(utp, from, from_length)) || tsw_random_bytes(&initial_seq, sizeof initial_seq) != 0 ||
            !(entry->connection = tsw_utp_connection_accept(&packet, initial_seq, entry_emit, entry, now))) {
            if (entry) entry_free(entry);
            return;
        }
        entry->incoming = 1;
        utp->entries[slot] = entry;
        return;
    }
    entry = find_entry(utp, from, packet.connection_id, packet.type == TSW_UTP_ST_RESET);
    if (!entry || tsw_utp_connection_receive(entry->connection, &packet, now) != 0) return;
    tsw_utp_state state = tsw_utp_connection_state(entry->connection);
    if (entry->incoming && entry->engine_fd < 0 && state == TSW_UTP_CONNECTED) queue_accepted(utp, entry);
    if (entry->engine_fd >= 0) deliver_to_local(entry, now);
    pthread_cond_broadcast(&utp->changed);
}

int tsw_utp_receive(tsw_utp *utp, const uint8_t *datagram, size_t length, const struct sockaddr *from, socklen_t from_length) {
    if (!tsw_utp_looks_like_packet(datagram, length)) return 0;
    pthread_mutex_lock(&utp->lock);
    receive_locked(utp, datagram, length, from, from_length);
    pthread_mutex_unlock(&utp->lock);
    wake(utp);
    return 1;
}

static void receive_own_socket(tsw_utp *utp, int fd) {
    uint8_t datagram[TSW_UTP_MAX_PACKET + 1];
    for (int i = 0; i < MAX_DATAGRAMS_PER_RUN; i++) {
        struct sockaddr_storage from;
        socklen_t from_length = sizeof from;
        ssize_t got = recvfrom(fd, datagram, sizeof datagram, 0, (struct sockaddr *)&from, &from_length);
        if (got < 0) return;
        if ((size_t)got <= TSW_UTP_MAX_PACKET) receive_locked(utp, datagram, (size_t)got, (struct sockaddr *)&from, from_length);
    }
}

/* Under the lock: timers, and frees finished entries nobody waits on. */
static void tick_entries(tsw_utp *utp, int64_t now) {
    for (int i = 0; i < utp->entry_capacity; i++) {
        engine_entry *entry = utp->entries[i];
        if (!entry) continue;
        tsw_utp_connection_tick(entry->connection, now);
        if (entry->engine_fd >= 0) deliver_to_local(entry, now);
        int finished = tsw_utp_connection_done(entry->connection);
        if (entry->punch && tsw_utp_connection_state(entry->connection) == TSW_UTP_CONNECTED) entry->abandoned = 1;
        if (entry->abandoned) tsw_utp_connection_reset(entry->connection, now);
        if ((finished || entry->abandoned) && !entry->connect_waiting) {
            entry_free(entry);
            utp->entries[i] = NULL;
        }
    }
    pthread_cond_broadcast(&utp->changed);
}

/* Under the lock: the poll set (wake pipe, own sockets, bridges with work). @return the count. */
static int build_poll_set(tsw_utp *utp, struct pollfd *fds, engine_entry **owners) {
    int count = 0;
    fds[count] = (struct pollfd){ utp->wake_pipe[0], POLLIN, 0 };
    owners[count++] = NULL;
    for (int f = 0; f < 2; f++) {
        if (utp->sockets[f] < 0) continue;
        fds[count] = (struct pollfd){ utp->sockets[f], POLLIN, 0 };
        owners[count++] = NULL;
    }
    for (int i = 0; i < utp->entry_capacity; i++) {
        engine_entry *entry = utp->entries[i];
        if (!entry || entry->engine_fd < 0 || entry->connect_waiting) continue;
        const uint8_t *bytes;
        short events = 0;
        if (!entry->local_closed && tsw_utp_connection_send_room(entry->connection) > 0) events |= POLLIN;
        if (tsw_utp_connection_peek(entry->connection, &bytes) > 0) events |= POLLOUT;
        if (!events) continue;
        fds[count] = (struct pollfd){ entry->engine_fd, events, 0 };
        owners[count++] = entry;
    }
    return count;
}

static void *engine_thread(void *argument) {
    tsw_utp *utp = argument;
    int capacity = utp->entry_capacity + 3;
    struct pollfd *fds = malloc((size_t)capacity * sizeof *fds);
    engine_entry **owners = malloc((size_t)capacity * sizeof *owners);
    for (int stopping = 0; fds && owners && !stopping; ) {
        pthread_mutex_lock(&utp->lock);
        int count = build_poll_set(utp, fds, owners);
        pthread_mutex_unlock(&utp->lock);
        poll(fds, (nfds_t)count, ENGINE_POLL_MS);
        pthread_mutex_lock(&utp->lock);
        uint8_t drain[64];
        if (fds[0].revents & POLLIN) while (read(utp->wake_pipe[0], drain, sizeof drain) > 0) { }
        int64_t now = now_us();
        for (int i = 1; i < count; i++) {
            if (!fds[i].revents) continue;
            if (!owners[i]) receive_own_socket(utp, fds[i].fd);
            else if (fds[i].revents & POLLOUT) deliver_to_local(owners[i], now);
            if (owners[i] && fds[i].revents & (POLLIN | POLLHUP | POLLERR)) read_from_local(owners[i], now);
        }
        tick_entries(utp, now);
        stopping = utp->stopping;
        pthread_mutex_unlock(&utp->lock);
    }
    free(fds);
    free(owners);
    return NULL;
}

static int open_own_socket(int family, uint16_t port) {
    int fd = socket(family == 4 ? AF_INET : AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_storage address;
    memset(&address, 0, sizeof address);
    socklen_t length;
    if (family == 4) {
        struct sockaddr_in *v4 = (struct sockaddr_in *)&address;
        v4->sin_family = AF_INET;
        v4->sin_port = htons(port);
        length = sizeof *v4;
    } else {
        int only = 1;
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &only, sizeof only);
        struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&address;
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons(port);
        length = sizeof *v6;
    }
    if (bind(fd, (struct sockaddr *)&address, length) != 0 || set_nonblocking(fd) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static uint16_t bound_port(int fd) {
    struct sockaddr_storage address;
    socklen_t length = sizeof address;
    if (getsockname(fd, (struct sockaddr *)&address, &length) != 0) return 0;
    return ntohs(address.ss_family == AF_INET ? ((struct sockaddr_in *)&address)->sin_port
                                              : ((struct sockaddr_in6 *)&address)->sin6_port);
}

/* IPv4 first (a port of 0 picks one), then IPv6 on the same port. @return 0 when at least one is open. */
static int open_own_sockets(tsw_utp *utp) {
    utp->sockets[0] = open_own_socket(4, utp->config.port);
    utp->port = utp->sockets[0] >= 0 ? bound_port(utp->sockets[0]) : utp->config.port;
    utp->sockets[1] = open_own_socket(6, utp->port);
    if (utp->sockets[0] < 0 && utp->sockets[1] >= 0) utp->port = bound_port(utp->sockets[1]);
    return utp->sockets[0] >= 0 || utp->sockets[1] >= 0 ? 0 : -1;
}

static void close_engine_fds(tsw_utp *utp) {
    for (int f = 0; f < 2; f++) if (utp->sockets[f] >= 0) close(utp->sockets[f]);
    for (int i = 0; i < 2; i++) {
        if (utp->wake_pipe[i] >= 0) close(utp->wake_pipe[i]);
        if (utp->accept_pipe[i] >= 0) close(utp->accept_pipe[i]);
    }
}

tsw_utp *tsw_utp_start(const tsw_utp_config *config) {
    tsw_utp *utp = calloc(1, sizeof *utp);
    if (!utp) return NULL;
    utp->config = *config;
    if (utp->config.max_connections <= 0) utp->config.max_connections = TSW_UTP_DEFAULT_MAX_CONNECTIONS;
    if (utp->config.max_half_open <= 0) utp->config.max_half_open = TSW_UTP_DEFAULT_MAX_HALF_OPEN;
    utp->entry_capacity = utp->config.max_connections;
    utp->sockets[0] = utp->sockets[1] = -1;
    utp->wake_pipe[0] = utp->wake_pipe[1] = utp->accept_pipe[0] = utp->accept_pipe[1] = -1;
    utp->entries = calloc((size_t)utp->entry_capacity, sizeof *utp->entries);
    int ready = utp->entries && pipe(utp->wake_pipe) == 0 && pipe(utp->accept_pipe) == 0;
    for (int i = 0; ready && i < 2; i++) ready = set_nonblocking(utp->wake_pipe[i]) == 0 && set_nonblocking(utp->accept_pipe[i]) == 0;
    if (ready && !config->send && open_own_sockets(utp) != 0) {
        fprintf(stderr, "tswarm: cannot open uTP on UDP port %u\n", config->port);
        ready = 0;
    }
    pthread_mutex_init(&utp->lock, NULL);
    pthread_cond_init(&utp->changed, NULL);
    if (!ready || pthread_create(&utp->thread, NULL, engine_thread, utp) != 0) {
        if (ready) fprintf(stderr, "tswarm: cannot start the uTP thread\n");
        close_engine_fds(utp);
        pthread_cond_destroy(&utp->changed);
        pthread_mutex_destroy(&utp->lock);
        free(utp->entries);
        free(utp);
        return NULL;
    }
    return utp;
}

uint16_t tsw_utp_local_port(const tsw_utp *utp) { return utp->config.send ? 0 : utp->port; }

/* Waits on the condition until the entry leaves SYN_SENT or the deadline passes (lock held). */
static void wait_connected(tsw_utp *utp, engine_entry *entry, int timeout_ms) {
    struct timeval now;
    gettimeofday(&now, NULL);
    int64_t deadline_us = (int64_t)now.tv_sec * 1000000 + now.tv_usec + (int64_t)timeout_ms * 1000;
    struct timespec deadline = { (time_t)(deadline_us / 1000000), (long)(deadline_us % 1000000) * 1000 };
    while (tsw_utp_connection_state(entry->connection) == TSW_UTP_SYN_SENT && !utp->stopping)
        if (pthread_cond_timedwait(&utp->changed, &utp->lock, &deadline) == ETIMEDOUT) break;
}

/* Starts a connection to `to` under the lock. @return the entry, or NULL. */
static engine_entry *start_connection(tsw_utp *utp, const struct sockaddr *to, socklen_t to_length, int with_bridge) {
    int slot = free_slot(utp);
    engine_entry *entry = slot >= 0 ? entry_new(utp, to, to_length) : NULL;
    uint16_t ids[2];
    if (!entry || (with_bridge && open_bridge(&entry->engine_fd, &entry->user_fd) != 0) || tsw_random_bytes(ids, sizeof ids) != 0 ||
        find_entry(utp, to, ids[0], 1) || find_entry(utp, to, (uint16_t)(ids[0] + 1), 1) ||
        !(entry->connection = tsw_utp_connection_connect(ids[0], ids[1], entry_emit, entry, now_us()))) {
        if (entry) entry_free(entry);
        return NULL;
    }
    memcpy(&utp->contacted[utp->contacted_next], to, to_length);
    utp->contacted_next = (utp->contacted_next + 1) % CONTACTED_ADDRESSES;
    utp->entries[slot] = entry;
    return entry;
}

static int connect_address(tsw_utp *utp, const struct sockaddr *to, socklen_t to_length, int timeout_ms) {
    pthread_mutex_lock(&utp->lock);
    engine_entry *entry = start_connection(utp, to, to_length, 1);
    if (!entry) {
        pthread_mutex_unlock(&utp->lock);
        return -1;
    }
    entry->connect_waiting = 1;
    wait_connected(utp, entry, timeout_ms);
    int fd = -1;
    if (tsw_utp_connection_state(entry->connection) == TSW_UTP_CONNECTED) {
        fd = entry->user_fd;
        entry->user_fd = -1;
    } else {
        entry->abandoned = 1;
    }
    entry->connect_waiting = 0;
    pthread_mutex_unlock(&utp->lock);
    wake(utp);
    return fd;
}

int tsw_utp_connect(tsw_utp *utp, const char *host, uint16_t port, int timeout_ms) {
    char port_text[8];
    snprintf(port_text, sizeof port_text, "%u", port);
    struct addrinfo hints = { 0 }, *addresses = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host, port_text, &hints, &addresses) != 0) return -1;
    int fd = -1;
    for (struct addrinfo *address = addresses; address && fd < 0; address = address->ai_next)
        if (utp->config.send || utp->sockets[address->ai_family == AF_INET ? 0 : 1] >= 0)
            fd = connect_address(utp, address->ai_addr, address->ai_addrlen, timeout_ms);
    freeaddrinfo(addresses);
    return fd;
}

int tsw_utp_punch(tsw_utp *utp, const char *host, uint16_t port) {
    struct sockaddr_storage to;
    memset(&to, 0, sizeof to);
    socklen_t length;
    if (inet_pton(AF_INET, host, &((struct sockaddr_in *)&to)->sin_addr) == 1) {
        to.ss_family = AF_INET;
        ((struct sockaddr_in *)&to)->sin_port = htons(port);
        length = sizeof(struct sockaddr_in);
    } else if (inet_pton(AF_INET6, host, &((struct sockaddr_in6 *)&to)->sin6_addr) == 1) {
        to.ss_family = AF_INET6;
        ((struct sockaddr_in6 *)&to)->sin6_port = htons(port);
        length = sizeof(struct sockaddr_in6);
    } else {
        return -1;
    }
    if (!utp->config.send && utp->sockets[to.ss_family == AF_INET ? 0 : 1] < 0) return -1;
    pthread_mutex_lock(&utp->lock);
    engine_entry *entry = start_connection(utp, (struct sockaddr *)&to, length, 0);
    if (entry) entry->punch = 1;
    pthread_mutex_unlock(&utp->lock);
    return entry ? 0 : -1;
}

int tsw_utp_accept_poll_fd(const tsw_utp *utp) { return utp->accept_pipe[0]; }

int tsw_utp_accept(tsw_utp *utp, struct sockaddr_storage *from) {
    uint8_t byte;
    if (read(utp->accept_pipe[0], &byte, 1) < 0) { /* drained already; the queue count decides */ }
    pthread_mutex_lock(&utp->lock);
    int fd = -1;
    if (utp->accept_count > 0) {
        accepted_connection *slot = &utp->accept_queue[utp->accept_head];
        fd = slot->fd;
        *from = slot->from;
        utp->accept_head = (utp->accept_head + 1) % TSW_UTP_ACCEPT_QUEUE;
        utp->accept_count--;
    }
    pthread_mutex_unlock(&utp->lock);
    return fd;
}

void tsw_utp_get_stats(tsw_utp *utp, tsw_utp_stats *stats) {
    pthread_mutex_lock(&utp->lock);
    stats->connections = 0;
    for (int i = 0; i < utp->entry_capacity; i++) stats->connections += utp->entries[i] != NULL;
    stats->half_open = half_open_count(utp);
    stats->queued = utp->accept_count;
    pthread_mutex_unlock(&utp->lock);
}

void tsw_utp_stop(tsw_utp *utp) {
    if (!utp) return;
    pthread_mutex_lock(&utp->lock);
    utp->stopping = 1;
    pthread_cond_broadcast(&utp->changed);
    pthread_mutex_unlock(&utp->lock);
    wake(utp);
    pthread_join(utp->thread, NULL);
    for (int i = 0; i < utp->entry_capacity; i++) if (utp->entries[i]) entry_free(utp->entries[i]);
    for (; utp->accept_count > 0; utp->accept_count--) {
        close(utp->accept_queue[utp->accept_head].fd);
        utp->accept_head = (utp->accept_head + 1) % TSW_UTP_ACCEPT_QUEUE;
    }
    close_engine_fds(utp);
    pthread_cond_destroy(&utp->changed);
    pthread_mutex_destroy(&utp->lock);
    free(utp->entries);
    free(utp);
}
