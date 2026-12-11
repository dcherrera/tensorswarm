/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarmd_server.c
 * @brief Implementation of tswarmd's HTTP server and supervision loop.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tswarmd_server.h"
#include "tswarmd_api.h"
#include "tswarmd_jobs.h"
#include "tswarmd_seeding.h"
#include "../net/tsw_clock.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define TICK_MS          250
#define CONNECTION_LIMIT (TSW_HTTP_REQUEST_MAX_HEAD + TSW_HTTP_REQUEST_MAX_BODY)
#define POLL_CAPACITY    (2 + TSWARMD_SERVER_MAX_CONNECTIONS + TSWARMD_MAX_JOBS + 1)

typedef struct {
    int      fd;                /* -1: free */
    uint8_t *buffer;
    size_t   length;
    int64_t  deadline_ms;
    int      loopback;
} connection;

static int listen_on(const char *host, uint16_t port) {
    struct sockaddr_in address;
    memset(&address, 0, sizeof address);
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    if (inet_pton(AF_INET, host, &address.sin_addr) != 1) return -1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int yes = 1;
    if (fd < 0) return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    if (bind(fd, (struct sockaddr *)&address, sizeof address) != 0 || listen(fd, 64) != 0) {
        close(fd);
        return -1;
    }
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    fcntl(fd, F_SETFL, O_NONBLOCK);
    return fd;
}

int tswarmd_server_open(tswarmd_server *server, uint16_t port, const char *lan_host) {
    server->listen_fds[0] = listen_on("127.0.0.1", port);
    server->listen_fds[1] = lan_host ? listen_on(lan_host, port) : -1;
    if (server->listen_fds[0] < 0 || (lan_host && server->listen_fds[1] < 0)) {
        fprintf(stderr, "tswarmd: cannot listen on %s port %u\n", server->listen_fds[0] < 0 ? "127.0.0.1" : lan_host, port);
        tswarmd_server_close(server);
        return -1;
    }
    return 0;
}

void tswarmd_server_close(tswarmd_server *server) {
    for (int i = 0; i < 2; i++)
        if (server->listen_fds[i] >= 0) close(server->listen_fds[i]);
    server->listen_fds[0] = server->listen_fds[1] = -1;
}

static const char *reason_phrase(int status) {
    switch (status) {
    case 200: return "OK";
    case 201: return "Created";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 408: return "Request Timeout";
    case 409: return "Conflict";
    case 413: return "Content Too Large";
    case 414: return "URI Too Long";
    case 415: return "Unsupported Media Type";
    case 431: return "Request Header Fields Too Large";
    case 501: return "Not Implemented";
    case 503: return "Service Unavailable";
    case 505: return "HTTP Version Not Supported";
    default:  return "Internal Server Error";
    }
}

/* Sends everything within the deadline (the socket is non-blocking: waits for writability in between). */
static void send_all(int fd, const uint8_t *bytes, size_t length, int64_t deadline_ms) {
    while (length > 0 && tsw_clock_ms() < deadline_ms) {
        ssize_t sent = send(fd, bytes, length, 0);
        if (sent > 0) {
            bytes += sent;
            length -= (size_t)sent;
            continue;
        }
        if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return;
        struct pollfd writable = { fd, POLLOUT, 0 };
        poll(&writable, 1, 100);
    }
}

/* No CORS headers, ever: a page on another origin cannot read replies or send the token (spec §18.4). */
static void respond(int fd, int status, const char *content_type, const uint8_t *body, size_t length) {
    char head[1024];
    int head_length = snprintf(head, sizeof head,
        "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nCache-Control: no-store\r\n"
        "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n"
        "Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; "
        "frame-ancestors 'none'\r\nConnection: close\r\n\r\n",
        status, reason_phrase(status), content_type, length);
    int64_t deadline = tsw_clock_ms() + TSWARMD_SERVER_DEADLINE_MS;
    send_all(fd, (const uint8_t *)head, (size_t)head_length, deadline);
    if (body && length) send_all(fd, body, length, deadline);
}

static void respond_error(int fd, int status, const char *reason) {
    char body[256];
    int length = snprintf(body, sizeof body, "{\"error\":\"%s\"}", reason);
    respond(fd, status, "application/json", (const uint8_t *)body, (size_t)length);
}

/* The UI's files: a fixed list, read from ui_dir. */
static void serve_static(const tswarmd *daemon, int fd, const char *target) {
    static const char *const names[][2] = { { "/", "index.html" }, { "/index.html", "index.html" },
                                            { "/tswarm_ui.js", "tswarm_ui.js" }, { "/tswarm_ui.wasm", "tswarm_ui.wasm" },
                                            { "/elimgui.js", "elimgui.js" } };
    const char *name = NULL;
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++)
        if (strcmp(target, names[i][0]) == 0) name = names[i][1];
    if (!name) {
        respond_error(fd, 404, "not found");
        return;
    }
    char path[TSWARMD_MAX_PATH + 32];
    snprintf(path, sizeof path, "%s/%s", daemon->ui_dir, name);
    int file = daemon->ui_dir[0] ? open(path, O_RDONLY | O_NOFOLLOW) : -1;
    struct stat status;
    if (file < 0 || fstat(file, &status) != 0 || !S_ISREG(status.st_mode) || status.st_size > TSWARMD_SERVER_MAX_FILE) {
        if (file >= 0) close(file);
        respond_error(fd, 404, "the UI is not built (make ui-web)");
        return;
    }
    uint8_t *bytes = malloc((size_t)status.st_size + 1);
    ssize_t got = bytes ? read(file, bytes, (size_t)status.st_size) : -1;
    close(file);
    const char *dot = strrchr(name, '.');
    const char *type = strcmp(dot, ".html") == 0 ? "text/html; charset=utf-8"
                     : strcmp(dot, ".wasm") == 0 ? "application/wasm" : "text/javascript; charset=utf-8";
    if (got == status.st_size) respond(fd, 200, type, bytes, (size_t)got);
    else respond_error(fd, 500, "cannot read the UI file");
    free(bytes);
}

static void handle_request(tswarmd_server *server, tswarmd *daemon, connection *client, const tsw_http_request *request) {
    int is_api = strncmp(request->target, "/api/", 5) == 0;
    tsw_control_verdict verdict = is_api ? tsw_control_check_api(&server->policy, request, client->loopback)
                                         : tsw_control_check_static(&server->policy, request, client->loopback);
    if (verdict != TSW_CONTROL_ALLOWED) {
        static const char *const reasons[] = { "", "not a local address", "wrong Host header", "cross-site request refused",
                                               "missing or wrong token", "the body must be application/json" };
        respond_error(client->fd, tsw_control_verdict_status(verdict), reasons[verdict]);
        return;
    }
    if (!is_api) {
        if (request->method != TSW_HTTP_GET) respond_error(client->fd, 405, "method not allowed");
        else serve_static(daemon, client->fd, request->target);
        return;
    }
    tsw_byte_buffer body;
    tsw_byte_buffer_init(&body);
    int status = tswarmd_api_handle(daemon, request, &body);
    if (body.out_of_memory) respond_error(client->fd, 500, "out of memory");
    else respond(client->fd, status, "application/json", body.bytes, body.length);
    tsw_byte_buffer_free(&body);
}

static void close_connection(connection *client) {
    close(client->fd);
    free(client->buffer);
    memset(client, 0, sizeof *client);
    client->fd = -1;
}

static void read_connection(tswarmd_server *server, tswarmd *daemon, connection *client) {
    ssize_t got = recv(client->fd, client->buffer + client->length, CONNECTION_LIMIT - client->length, 0);
    if (got < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return;
    if (got <= 0) {
        close_connection(client);
        return;
    }
    client->length += (size_t)got;
    tsw_http_request *request = malloc(sizeof *request);
    int parsed = request ? tsw_http_request_parse(client->buffer, client->length, request) : 500;
    if (parsed == 0 && client->length >= CONNECTION_LIMIT) parsed = 413;
    if (parsed == 1) handle_request(server, daemon, client, request);
    else if (parsed != 0) respond_error(client->fd, parsed, "malformed request");
    free(request);
    if (parsed != 0) close_connection(client);
}

static void accept_connections(int listen_fd, connection *clients) {
    for (;;) {
        struct sockaddr_storage from;
        socklen_t from_length = sizeof from;
        int fd = accept(listen_fd, (struct sockaddr *)&from, &from_length);
        if (fd < 0) return;
        connection *slot = NULL;
        for (int i = 0; i < TSWARMD_SERVER_MAX_CONNECTIONS && !slot; i++)
            if (clients[i].fd < 0) slot = &clients[i];
        uint8_t *buffer = slot ? malloc(CONNECTION_LIMIT) : NULL;
        if (!buffer) {                    /* over the cap: refused at once (spec §18.4 DoS) */
            close(fd);
            continue;
        }
        fcntl(fd, F_SETFL, O_NONBLOCK);
        fcntl(fd, F_SETFD, FD_CLOEXEC);
        slot->fd = fd;
        slot->buffer = buffer;
        slot->length = 0;
        slot->deadline_ms = tsw_clock_ms() + TSWARMD_SERVER_DEADLINE_MS;
        slot->loopback = tsw_control_peer_is_loopback((struct sockaddr *)&from);
    }
}

/* Reaps exited children: their last output first, then the state change. */
static void reap_children(tswarmd *daemon) {
    int status;
    for (pid_t pid; (pid = waitpid(-1, &status, WNOHANG)) > 0;) {
        tswarmd_child *child = daemon->seeding.child.pid == pid ? &daemon->seeding.child : NULL;
        for (int i = 0; !child && i < TSWARMD_MAX_JOBS; i++)
            if (daemon->jobs[i].id && daemon->jobs[i].child.pid == pid) child = &daemon->jobs[i].child;
        if (child && child->output_fd >= 0) {
            while (tswarmd_child_read(daemon, child) == 1) {}
            if (child->output_fd >= 0) close(child->output_fd);   /* a grandchild may still hold the pipe */
            child->output_fd = -1;
        }
        tswarmd_child_exited(daemon, pid, status);
    }
}

static int add_poll(struct pollfd *fds, int count, int fd) {
    fds[count].fd = fd;
    fds[count].events = POLLIN;
    fds[count].revents = 0;
    return count + 1;
}

static void stop_children(tswarmd *daemon) {
    tswarmd_child_stop(&daemon->seeding.child);
    for (int i = 0; i < TSWARMD_MAX_JOBS; i++)
        if (daemon->jobs[i].id) tswarmd_child_stop(&daemon->jobs[i].child);
    for (int64_t deadline = tsw_clock_ms() + 3000; tsw_clock_ms() < deadline;) {
        int running = daemon->seeding.child.pid > 0;
        for (int i = 0; i < TSWARMD_MAX_JOBS; i++) running += daemon->jobs[i].id && daemon->jobs[i].child.pid > 0;
        if (!running) return;
        reap_children(daemon);
        tsw_clock_sleep_ms(50);
    }
}

/* One poll round: connections, child output, deadlines. */
static void serve_round(tswarmd_server *server, tswarmd *daemon, connection *clients) {
    struct pollfd fds[POLL_CAPACITY];
    tswarmd_child *children[POLL_CAPACITY];
    int count = 0;
    for (int i = 0; i < 2; i++)
        if (server->listen_fds[i] >= 0) count = add_poll(fds, count, server->listen_fds[i]);
    int first_client = count;
    for (int i = 0; i < TSWARMD_SERVER_MAX_CONNECTIONS; i++) count = add_poll(fds, count, clients[i].fd);
    int first_child = count;
    if (daemon->seeding.child.output_fd >= 0) {
        children[count] = &daemon->seeding.child;
        count = add_poll(fds, count, daemon->seeding.child.output_fd);
    }
    for (int i = 0; i < TSWARMD_MAX_JOBS; i++)
        if (daemon->jobs[i].id && daemon->jobs[i].child.output_fd >= 0) {
            children[count] = &daemon->jobs[i].child;
            count = add_poll(fds, count, daemon->jobs[i].child.output_fd);
        }
    if (poll(fds, (nfds_t)count, TICK_MS) < 0 && errno != EINTR) return;
    for (int i = 0; i < first_client; i++)
        if (fds[i].revents & POLLIN) accept_connections(fds[i].fd, clients);
    int64_t now = tsw_clock_ms();
    for (int i = 0; i < TSWARMD_SERVER_MAX_CONNECTIONS; i++) {
        connection *client = &clients[i];
        if (client->fd >= 0 && (fds[first_client + i].revents & (POLLIN | POLLHUP | POLLERR))) read_connection(server, daemon, client);
        if (client->fd >= 0 && now >= client->deadline_ms) {    /* slow or silent client */
            respond_error(client->fd, 408, "request timeout");
            close_connection(client);
        }
    }
    for (int i = first_child; i < count; i++)
        if (fds[i].revents & (POLLIN | POLLHUP | POLLERR)) tswarmd_child_read(daemon, children[i]);
}

void tswarmd_server_run(tswarmd_server *server, tswarmd *daemon, const volatile sig_atomic_t *stop) {
    connection clients[TSWARMD_SERVER_MAX_CONNECTIONS];
    memset(clients, 0, sizeof clients);
    for (int i = 0; i < TSWARMD_SERVER_MAX_CONNECTIONS; i++) clients[i].fd = -1;
    while (!*stop) {
        serve_round(server, daemon, clients);
        reap_children(daemon);
        int64_t now = tsw_clock_ms();
        tswarmd_jobs_start_work(daemon, now);
        tswarmd_seeding_update(daemon, now);
    }
    for (int i = 0; i < TSWARMD_SERVER_MAX_CONNECTIONS; i++)
        if (clients[i].fd >= 0) close_connection(&clients[i]);
    stop_children(daemon);
}
