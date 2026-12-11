/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarmd_seeding.c
 * @brief Implementation of tswarmd's seeder child.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tswarmd_seeding.h"
#include "tswarmd_jobs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>

#define SEED_FIXED_ARGS 32

static int served_count(const tswarmd *daemon) {
    int count = 0;
    for (int i = 0; i < TSWARMD_MAX_JOBS; i++)
        if (daemon->jobs[i].id && !daemon->jobs[i].removed && daemon->jobs[i].state == TSWARMD_DONE) count++;
    return count;
}

static void start_seeder(tswarmd *daemon, int64_t now_ms) {
    const tswarmd_settings *settings = &daemon->settings;
    char **argv = calloc((size_t)(4 * TSWARMD_MAX_JOBS + SEED_FIXED_ARGS), sizeof *argv);
    if (!argv) return;
    char port[16], upload[32], monthly[32];
    int argc = 0;
    argv[argc++] = daemon->tswarm_path;
    argv[argc++] = "seed";
    argv[argc++] = daemon->downloads_dir;
    for (int i = 0; i < TSWARMD_MAX_JOBS; i++) {
        tswarmd_job *job = &daemon->jobs[i];
        if (!job->id || job->removed || job->state != TSWARMD_DONE) continue;
        if (job->is_model) {
            argv[argc++] = "--dir";
            argv[argc++] = job->output;
            argv[argc++] = "--manifest";
            argv[argc++] = job->manifest_path;
        } else {
            argv[argc++] = "--file";
            argv[argc++] = job->output;
        }
    }
    snprintf(port, sizeof port, "%d", settings->listen_port);
    argv[argc++] = "--listen";
    argv[argc++] = port;
    if (settings->upload_rate) {
        snprintf(upload, sizeof upload, "%llu", (unsigned long long)settings->upload_rate);
        argv[argc++] = "--max-upload-rate";
        argv[argc++] = upload;
    }
    if (settings->monthly_upload) {
        snprintf(monthly, sizeof monthly, "%llu", (unsigned long long)settings->monthly_upload);
        argv[argc++] = "--monthly-upload";
        argv[argc++] = monthly;
    }
    if (settings->map_port) argv[argc++] = "--map-port";
    argv[argc++] = "--state-dir";
    argv[argc++] = daemon->state_dir;
    if (!settings->dht) argv[argc++] = "--no-dht";
    if (!settings->lsd) argv[argc++] = "--no-lsd";
    if (!settings->public_bootstrap) argv[argc++] = "--no-public-bootstrap";
    argv[argc] = NULL;
    tswarmd_child *child = &daemon->seeding.child;
    child->line_length = 0;
    child->line_overflow = 0;
    child->stop_requested = 0;
    daemon->seeding.error[0] = '\0';
    daemon->seeding.files = 0;
    daemon->seeding.last_start_ms = now_ms;
    child->pid = daemon->spawn(daemon->spawn_context, argv, &child->output_fd);
    if (child->pid <= 0) {
        child->pid = 0;
        child->output_fd = -1;
        snprintf(daemon->seeding.error, sizeof daemon->seeding.error, "cannot start tswarm (tswarmd --tswarm PATH)");
    }
    free(argv);
}

void tswarmd_seeding_update(tswarmd *daemon, int64_t now_ms) {
    tswarmd_seeding *seeding = &daemon->seeding;
    int wanted = daemon->settings.seeding && daemon->settings.mode == TSWARMD_MODE_SEED && served_count(daemon) > 0;
    if (seeding->child.pid > 0) {
        if (seeding->dirty || !wanted) tswarmd_child_stop(&seeding->child);   /* restarted after it exits */
        return;
    }
    if (!wanted) {
        seeding->dirty = 0;
        return;
    }
    int recent = seeding->last_start_ms && now_ms - seeding->last_start_ms < TSWARMD_SEED_RESTART_MS;
    if (seeding->dirty || !recent) {
        seeding->dirty = 0;
        start_seeder(daemon, now_ms);
    }
}

void tswarmd_seeding_line(tswarmd *daemon, const char *line) {
    int files, port;
    if (sscanf(line, "seeding %d files on port %d", &files, &port) == 2) {
        daemon->seeding.files = files;
        daemon->seeding.port = port;
    } else if (strncmp(line, "tswarm: ", 8) == 0) {
        snprintf(daemon->seeding.error, sizeof daemon->seeding.error, "%s", line + 8);
    }
}

void tswarmd_seeding_exited(tswarmd *daemon, int status) {
    tswarmd_seeding *seeding = &daemon->seeding;
    if (!seeding->child.stop_requested && !seeding->error[0])
        snprintf(seeding->error, sizeof seeding->error, "the seeder stopped (status %d)", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    seeding->child.pid = 0;
    seeding->files = 0;
}
