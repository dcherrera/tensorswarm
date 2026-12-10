/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_http_get.c
 * @brief Implementation of the capped GET: curl writes the body to one pipe and the headers (`-D /dev/fd/3`) to
 *        another; both are drained with poll so neither can block the other.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_http_get.h"

#include <errno.h>
#include <poll.h>
#include <spawn.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

#define HTTP_MAX_HEADER_BYTES 65536

extern char **environ;

/* Reads what is ready on fd into buffer. @return 1 more to come, 0 end of stream, -1 read error, -2 over cap. */
static int drain_ready(int fd, tsw_byte_buffer *buffer, size_t cap) {
    char chunk[16384];
    ssize_t got = read(fd, chunk, sizeof chunk);
    if (got < 0) return errno == EINTR || errno == EAGAIN ? 1 : -1;
    if (got == 0) return 0;
    if (buffer->length + (size_t)got > cap) return -2;
    tsw_byte_buffer_append(buffer, chunk, (size_t)got);
    return buffer->out_of_memory ? -1 : 1;
}

/* Drains body (fds[0]) and headers (fds[1], may be -1) to their ends. @return 0, -1 read error, -2 over cap. */
static int drain_both(int fds[2], tsw_byte_buffer *body, size_t max_bytes, tsw_byte_buffer *headers) {
    int open_count = fds[1] >= 0 ? 2 : 1, result = 0;
    while (open_count > 0 && result == 0) {
        struct pollfd waiting[2] = { { fds[0], POLLIN, 0 }, { fds[1], POLLIN, 0 } };
        if (poll(waiting, 2, -1) < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        for (int i = 0; i < 2 && result == 0; i++) {
            if (fds[i] < 0 || !(waiting[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            int state = i == 0 ? drain_ready(fds[0], body, max_bytes) : drain_ready(fds[1], headers, HTTP_MAX_HEADER_BYTES);
            if (state < 0) result = state;
            if (state == 0) {
                close(fds[i]);
                fds[i] = -1;
                open_count--;
            }
        }
    }
    return result;
}

int tsw_http_get(const char *url, const char *protocols, size_t max_bytes, tsw_byte_buffer *body, tsw_byte_buffer *headers) {
    const char *proto = protocols ? protocols : "=https";
    char max_text[32];
    snprintf(max_text, sizeof max_text, "%zu", max_bytes);
    char *const argv[] = { "curl", "-s", "-S", "-f", "-L", "--proto", (char *)proto, "--proto-redir", (char *)proto,
                           "--max-time", "300", "--max-filesize", max_text, "-D", headers ? "/dev/fd/3" : "/dev/null",
                           "--", (char *)url, NULL };
    int body_pipe[2], header_pipe[2] = { -1, -1 };
    if (pipe(body_pipe) != 0) return -1;
    if (headers && pipe(header_pipe) != 0) {
        close(body_pipe[0]);
        close(body_pipe[1]);
        return -1;
    }
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, body_pipe[1], STDOUT_FILENO);
    posix_spawn_file_actions_addclose(&actions, body_pipe[0]);
    if (headers) {
        posix_spawn_file_actions_adddup2(&actions, header_pipe[1], 3);
        posix_spawn_file_actions_addclose(&actions, header_pipe[0]);
    }
    pid_t child = 0;
    int spawned = posix_spawnp(&child, "curl", &actions, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    close(body_pipe[1]);
    if (headers) close(header_pipe[1]);
    int fds[2] = { body_pipe[0], header_pipe[0] };
    size_t body_start = body->length;
    int result = spawned == 0 ? drain_both(fds, body, max_bytes, headers) : -1;
    for (int i = 0; i < 2; i++)
        if (fds[i] >= 0) close(fds[i]);   /* an early close makes curl stop on EPIPE */
    int status = 0;
    if (spawned == 0)
        while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    if (result == 0 && !(WIFEXITED(status) && WEXITSTATUS(status) == 0)) result = WIFEXITED(status) && WEXITSTATUS(status) == 63 ? -2 : -1;
    if (result != 0) body->length = body_start;
    return result;
}
