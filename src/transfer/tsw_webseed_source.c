/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_webseed_source.c
 * @brief Implementation of web seed range fetches via a curl child process (posix_spawn, no shell).
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_webseed_source.h"

#include <errno.h>
#include <spawn.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static int read_exactly_from_pipe(int fd, uint8_t *buffer, size_t length) {
    size_t total = 0;
    while (total < length) {
        ssize_t got = read(fd, buffer + total, length - total);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) break;
        total += (size_t)got;
    }
    uint8_t extra;
    ssize_t more = read(fd, &extra, 1);
    return (total == length && more == 0) ? 0 : -1;
}

int tsw_webseed_fetch_range(const char *url, const char *protocols, uint64_t offset, size_t length, uint8_t *buffer) {
    if (length == 0) return -1;
    char range[64];
    snprintf(range, sizeof range, "%llu-%llu", (unsigned long long)offset, (unsigned long long)(offset + length - 1));
    char *const argv[] = { "curl", "-s", "-f", "-L", "--proto", (char *)protocols, "--proto-redir", (char *)protocols,
                           "--max-time", "600", "--retry", "3", "-r", range, "--", (char *)url, NULL };
    int pipe_fds[2];
    if (pipe(pipe_fds) != 0) return -1;
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, pipe_fds[1], STDOUT_FILENO);
    posix_spawn_file_actions_addclose(&actions, pipe_fds[0]);
    pid_t child = 0;
    int spawned = posix_spawnp(&child, "curl", &actions, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    close(pipe_fds[1]);
    if (spawned != 0) {
        close(pipe_fds[0]);
        return -1;
    }
    int read_result = read_exactly_from_pipe(pipe_fds[0], buffer, length);
    close(pipe_fds[0]);
    int status = 0;
    while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    return (read_result == 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}
