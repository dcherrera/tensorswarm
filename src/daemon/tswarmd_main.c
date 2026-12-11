/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarmd_main.c
 * @brief `tswarmd`, the TensorSwarm daemon (spec §14.1): one per machine, owns the downloads and the seeder, serves the
 *        control API and the WASM UI on 127.0.0.1. Writes `tswarmd.port` and keeps `token` (0600) in the state dir;
 *        `tswarm daemon url` prints the UI link with the token.
 *
 * @status None
 * @issues None
 * @todo None
 */

#define _DEFAULT_SOURCE   /* glibc: realpath and PATH_MAX next to _POSIX_C_SOURCE */

#include "tswarmd.h"
#include "tswarmd_server.h"
#include "tswarmd_store.h"

#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static volatile sig_atomic_t stop_requested = 0;

static void request_stop(int signal_number) {
    (void)signal_number;
    stop_requested = 1;
}

static int usage(void) {
    fprintf(stderr,
            "usage: tswarmd [--port P] [--state-dir DIR] [--downloads DIR] [--ui-dir DIR] [--tswarm PATH]\n"
            "               [--bind-lan ADDRESS] [--listen PORT] [--no-seed] [--no-dht] [--no-lsd] [--no-public-bootstrap]\n"
            "Control API and UI on http://127.0.0.1:P/ (default %d); `tswarm daemon url` prints the link with the token.\n"
            "--bind-lan also serves the API on that LAN address (off by default; the token is still required).\n"
            "--listen and the --no-* options change the saved settings.\n",
            TSWARMD_DEFAULT_PORT);
    return 2;
}

/* Starts argv[0]: stdin from /dev/null, stdout and stderr into a non-blocking pipe, no other descriptors. */
static pid_t spawn_child(void *context, char *const argv[], int *output_fd) {
    (void)context;
    int pipe_fds[2];
    if (pipe(pipe_fds) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        return -1;
    }
    if (pid == 0) {
        int null_fd = open("/dev/null", O_RDONLY);
        if (null_fd >= 0) dup2(null_fd, 0);
        dup2(pipe_fds[1], 1);
        dup2(pipe_fds[1], 2);
        long max_fd = sysconf(_SC_OPEN_MAX);
        for (int fd = 3; fd < (max_fd > 0 && max_fd < 4096 ? max_fd : 4096); fd++) close(fd);
        signal(SIGINT, SIG_DFL);
        signal(SIGTERM, SIG_DFL);
        execv(argv[0], argv);
        _exit(127);
    }
    close(pipe_fds[1]);
    fcntl(pipe_fds[0], F_SETFL, O_NONBLOCK);
    fcntl(pipe_fds[0], F_SETFD, FD_CLOEXEC);
    *output_fd = pipe_fds[0];
    return pid;
}

typedef struct {
    long        port;
    const char *state_dir, *downloads, *ui_dir, *tswarm, *lan_host;
    long        listen_port;
    int         no_seed, no_dht, no_lsd, no_public_bootstrap;
} daemon_options;

static int parse_options(int argc, char **argv, daemon_options *options) {
    for (int i = 1; i < argc; i++) {
        const char *option = argv[i];
        if (strcmp(option, "--no-seed") == 0) options->no_seed = 1;
        else if (strcmp(option, "--no-dht") == 0) options->no_dht = 1;
        else if (strcmp(option, "--no-lsd") == 0) options->no_lsd = 1;
        else if (strcmp(option, "--no-public-bootstrap") == 0) options->no_public_bootstrap = 1;
        else if (i + 1 >= argc) return -1;
        else if (strcmp(option, "--port") == 0 || strcmp(option, "--listen") == 0) {
            char *end = NULL;
            long value = strtol(argv[++i], &end, 10);
            if (!end || *end || value < 1 || value > 65535) return -1;
            if (option[2] == 'p') options->port = value;
            else options->listen_port = value;
        }
        else if (strcmp(option, "--state-dir") == 0) options->state_dir = argv[++i];
        else if (strcmp(option, "--downloads") == 0) options->downloads = argv[++i];
        else if (strcmp(option, "--ui-dir") == 0) options->ui_dir = argv[++i];
        else if (strcmp(option, "--tswarm") == 0) options->tswarm = argv[++i];
        else if (strcmp(option, "--bind-lan") == 0) options->lan_host = argv[++i];
        else return -1;
    }
    return 0;
}

/* Absolute paths: children run with the same paths whatever their working directory. */
static int absolute_path(const char *path, char *out, size_t capacity) {
    if (path[0] == '/') return snprintf(out, capacity, "%s", path) < (int)capacity ? 0 : -1;
    char cwd[PATH_MAX];
    if (!getcwd(cwd, sizeof cwd)) return -1;
    return snprintf(out, capacity, "%s/%s", cwd, path) < (int)capacity ? 0 : -1;
}

static int set_paths(tswarmd *daemon, const daemon_options *options, const char *argv0) {
    const char *home = getenv("HOME");
    char default_state[TSWARMD_MAX_PATH], default_downloads[TSWARMD_MAX_PATH], self[PATH_MAX], self_dir[PATH_MAX];
    snprintf(default_state, sizeof default_state, "%s/.tensorswarm", home ? home : ".");
    snprintf(default_downloads, sizeof default_downloads, "%s/TensorSwarm", home ? home : ".");
    if (!realpath(argv0, self)) snprintf(self, sizeof self, "%s", argv0);
    snprintf(self_dir, sizeof self_dir, "%s", dirname(self));
    char default_tswarm[PATH_MAX + 8], default_ui[PATH_MAX + 8];
    snprintf(default_tswarm, sizeof default_tswarm, "%s/tswarm", self_dir);
    snprintf(default_ui, sizeof default_ui, "%s/ui", self_dir);
    if (absolute_path(options->state_dir ? options->state_dir : default_state, daemon->state_dir, sizeof daemon->state_dir) != 0 ||
        absolute_path(options->downloads ? options->downloads : default_downloads, daemon->downloads_dir, sizeof daemon->downloads_dir) != 0 ||
        absolute_path(options->tswarm ? options->tswarm : default_tswarm, daemon->tswarm_path, sizeof daemon->tswarm_path) != 0 ||
        absolute_path(options->ui_dir ? options->ui_dir : default_ui, daemon->ui_dir, sizeof daemon->ui_dir) != 0)
        return -1;
    if (mkdir(daemon->state_dir, 0700) != 0 && errno != EEXIST) {
        fprintf(stderr, "tswarmd: cannot create %s\n", daemon->state_dir);
        return -1;
    }
    if (access(daemon->tswarm_path, X_OK) != 0) {
        fprintf(stderr, "tswarmd: %s is not executable (use --tswarm PATH)\n", daemon->tswarm_path);
        return -1;
    }
    return 0;
}

static void apply_overrides(tswarmd *daemon, const daemon_options *options) {
    if (options->listen_port) daemon->settings.listen_port = (int)options->listen_port;
    if (options->no_seed) daemon->settings.seeding = 0;
    if (options->no_dht) daemon->settings.dht = 0;
    if (options->no_lsd) daemon->settings.lsd = 0;
    if (options->no_public_bootstrap) daemon->settings.public_bootstrap = 0;
    tswarmd_store_save_settings(daemon);
}

static int write_port_file(const tswarmd *daemon, long port, char *path, size_t capacity) {
    snprintf(path, capacity, "%s/tswarmd.port", daemon->state_dir);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    char text[16];
    int length = snprintf(text, sizeof text, "%ld\n", port);
    int ok = fd >= 0 && write(fd, text, (size_t)length) == length;
    if (fd >= 0 && close(fd) != 0) ok = 0;
    if (!ok) fprintf(stderr, "tswarmd: cannot write %s\n", path);
    return ok ? 0 : -1;
}

int main(int argc, char **argv) {
    daemon_options options = { .port = TSWARMD_DEFAULT_PORT };
    if (parse_options(argc, argv, &options) != 0) return usage();
    static tswarmd daemon;
    tswarmd_job *jobs = calloc(TSWARMD_MAX_JOBS, sizeof *jobs);
    if (!jobs) return 1;
    for (int i = 0; i < TSWARMD_MAX_JOBS; i++) jobs[i].child.output_fd = -1;
    daemon.jobs = jobs;
    daemon.seeding.child.output_fd = -1;
    daemon.spawn = spawn_child;
    daemon.persist = 1;
    tswarmd_settings_default(&daemon.settings);
    if (set_paths(&daemon, &options, argv[0]) != 0) return 1;
    tswarmd_store_load(&daemon);
    apply_overrides(&daemon, &options);
    char token_path[TSWARMD_MAX_PATH + 16], token[TSW_CONTROL_TOKEN_HEX + 1], port_path[TSWARMD_MAX_PATH + 16];
    snprintf(token_path, sizeof token_path, "%s/token", daemon.state_dir);
    if (tsw_control_token_load_or_create(token_path, token) != 0) return 1;
    tswarmd_server server;
    server.policy = (tsw_control_policy){ (uint16_t)options.port, options.lan_host, token };
    if (tswarmd_server_open(&server, (uint16_t)options.port, options.lan_host) != 0) return 1;
    if (write_port_file(&daemon, options.port, port_path, sizeof port_path) != 0) return 1;
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, request_stop);
    signal(SIGTERM, request_stop);
    printf("tswarmd: control API and UI on http://127.0.0.1:%ld/ (token in %s; `tswarm daemon url` prints the link)\n",
           options.port, token_path);
    if (options.lan_host) printf("tswarmd: also on http://%s:%ld/ (LAN; token required)\n", options.lan_host, options.port);
    printf("tswarmd: downloads in %s\n", daemon.downloads_dir);
    fflush(stdout);
    tswarmd_server_run(&server, &daemon, &stop_requested);
    tswarmd_server_close(&server);
    unlink(port_path);
    memset(token, 0, sizeof token);
    tswarmd_store_save_jobs(&daemon);
    printf("tswarmd: stopped\n");
    free(jobs);
    return 0;
}
