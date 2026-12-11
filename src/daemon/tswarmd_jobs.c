/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarmd_jobs.c
 * @brief Implementation of tswarmd's downloads and their `tswarm get` children.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tswarmd_jobs.h"
#include "tswarmd_seeding.h"
#include "tswarmd_store.h"
#include "../hash/tsw_hex.h"
#include "../manifest/tsw_link.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHILD_MAX_ARGS 32

const char *tswarmd_job_state_name(tswarmd_job_state state) {
    static const char *const names[] = { "resolving", "awaiting-accept", "queued", "downloading", "paused", "done", "failed" };
    return (unsigned)state < sizeof names / sizeof names[0] ? names[state] : "unknown";
}

size_t tswarmd_safe_name(const char *name, char *out, size_t capacity) {
    size_t length = 0;
    for (const char *c = name; *c && length + 1 < capacity && length < 100; c++) {
        char kept = *c;
        if (kept == '/' || kept == ' ') kept = '_';
        int allowed = (kept >= 'a' && kept <= 'z') || (kept >= 'A' && kept <= 'Z') || (kept >= '0' && kept <= '9') ||
                      kept == '.' || kept == '_' || kept == '-';
        if (!allowed || (length == 0 && kept == '.')) continue;
        out[length++] = kept;
    }
    if (capacity) out[length] = '\0';
    return length;
}

tswarmd_job *tswarmd_job_find(tswarmd *daemon, uint32_t id) {
    for (int i = 0; id && i < TSWARMD_MAX_JOBS; i++)
        if (daemon->jobs[i].id == id && !daemon->jobs[i].removed) return &daemon->jobs[i];
    return NULL;
}

static int output_in_use(const tswarmd *daemon, const tswarmd_job *self, const char *path) {
    for (int i = 0; i < TSWARMD_MAX_JOBS; i++)
        if (daemon->jobs[i].id && &daemon->jobs[i] != self && strcmp(daemon->jobs[i].output, path) == 0) return 1;
    return 0;
}

/* <downloads>/<safe name>, or <safe name>-<id> when another job has it. @return 0, or -1 when the path is too long. */
static int choose_output(tswarmd *daemon, tswarmd_job *job, const char *name) {
    char safe[128];
    int length;
    if (tswarmd_safe_name(name, safe, sizeof safe) == 0) snprintf(safe, sizeof safe, "download-%u", job->id);
    length = snprintf(job->output, sizeof job->output, "%s/%s", daemon->downloads_dir, safe);
    if (length >= 0 && length < (int)sizeof job->output && output_in_use(daemon, job, job->output))
        length = snprintf(job->output, sizeof job->output, "%s/%s-%u", daemon->downloads_dir, safe, job->id);
    if (length >= 0 && length < (int)sizeof job->output) return 0;
    job->output[0] = '\0';
    return -1;
}

tswarmd_job *tswarmd_job_add(tswarmd *daemon, const char *link_text, char *error, size_t capacity) {
    tsw_link *link = malloc(sizeof *link);
    if (!link) {
        snprintf(error, capacity, "out of memory");
        return NULL;
    }
    int parsed = strlen(link_text) <= TSWARMD_MAX_LINK && tsw_link_parse(link_text, link) == 0;
    tswarmd_job *job = NULL;
    for (int i = 0; parsed && !job && i < TSWARMD_MAX_JOBS; i++)
        if (daemon->jobs[i].id == 0) job = &daemon->jobs[i];
    if (!parsed) snprintf(error, capacity, "not a TensorSwarm link (tswarm:f/, tswarm:m/, tswarm:k/ or magnet)");
    else if (!job) snprintf(error, capacity, "too many downloads (%d); remove one first", TSWARMD_MAX_JOBS);
    else if (link->kind == TSW_LINK_FILE && !link->has_size) {
        snprintf(error, capacity, "a file link needs its size (s=)");
        job = NULL;
    }
    if (job) {
        memset(job, 0, sizeof *job);
        job->id = ++daemon->next_id;
        job->child.output_fd = -1;
        snprintf(job->link, sizeof job->link, "%s", link_text);
        job->is_model = link->kind == TSW_LINK_MANIFEST || link->kind == TSW_LINK_PUBLISHER;
        job->state = job->is_model ? TSWARMD_RESOLVING : TSWARMD_QUEUED;
        job->total = link->has_size && !job->is_model ? link->size : 0;
        char hex[65];
        tsw_hex_encode(link->hash, 32, hex);
        hex[16] = '\0';
        snprintf(job->name, sizeof job->name, "%s", link->name[0] ? link->name : hex);
        if (!job->is_model && choose_output(daemon, job, job->name) != 0) {
            job->state = TSWARMD_FAILED;
            snprintf(job->error, sizeof job->error, "the downloads directory path is too long");
        }
        tswarmd_store_save_jobs(daemon);
    }
    free(link);
    return job;
}

int tswarmd_job_accept(tswarmd *daemon, tswarmd_job *job) {
    if (job->state != TSWARMD_AWAITING_ACCEPT) return -1;
    job->state = TSWARMD_QUEUED;
    tswarmd_store_save_jobs(daemon);
    return 0;
}

int tswarmd_job_pause(tswarmd *daemon, tswarmd_job *job) {
    if (job->state != TSWARMD_QUEUED && job->state != TSWARMD_DOWNLOADING) return -1;
    if (job->child.pid > 0) tswarmd_child_stop(&job->child);   /* PAUSED when it exits; .part keeps the progress */
    else job->state = TSWARMD_PAUSED;
    tswarmd_store_save_jobs(daemon);
    return 0;
}

int tswarmd_job_resume(tswarmd *daemon, tswarmd_job *job) {
    if (job->state != TSWARMD_PAUSED && job->state != TSWARMD_FAILED) return -1;
    if (job->child.pid > 0) return -1;                         /* still stopping */
    job->state = job->is_model && !job->manifest_path[0] ? TSWARMD_RESOLVING : TSWARMD_QUEUED;
    job->error[0] = '\0';
    tswarmd_store_save_jobs(daemon);
    return 0;
}

/* Files stay where they are; the job leaves the list (and the seeder) once its child has exited. */
int tswarmd_job_remove(tswarmd *daemon, tswarmd_job *job) {
    int was_done = job->state == TSWARMD_DONE;
    if (job->child.pid > 0) {
        job->removed = 1;
        tswarmd_child_stop(&job->child);
    } else {
        if (job->manifest_path[0]) unlink(job->manifest_path);
        memset(job, 0, sizeof *job);
        job->child.output_fd = -1;
    }
    if (was_done) daemon->seeding.dirty = 1;
    tswarmd_store_save_jobs(daemon);
    return 0;
}

void tswarmd_child_stop(tswarmd_child *child) {
    if (child->pid > 0) {
        child->stop_requested = 1;
        kill(child->pid, SIGTERM);
    }
}

/* Appends the discovery and rate options every child shares. */
static int add_common_arguments(const tswarmd *daemon, char **argv, int argc) {
    const tswarmd_settings *settings = &daemon->settings;
    argv[argc++] = "--state-dir";
    argv[argc++] = (char *)daemon->state_dir;
    if (!settings->dht) argv[argc++] = "--no-dht";
    if (!settings->lsd) argv[argc++] = "--no-lsd";
    if (!settings->public_bootstrap) argv[argc++] = "--no-public-bootstrap";
    if (settings->mode != TSWARMD_MODE_SEED) {
        argv[argc++] = "--mode";
        argv[argc++] = (char *)tswarmd_mode_name(settings->mode);
    }
    return argc;
}

static int start_child(tswarmd *daemon, tswarmd_child *child, char **argv) {
    child->line_length = 0;
    child->line_overflow = 0;
    child->stop_requested = 0;
    child->pid = daemon->spawn(daemon->spawn_context, argv, &child->output_fd);
    if (child->pid <= 0) {
        child->pid = 0;
        child->output_fd = -1;
        return -1;
    }
    return 0;
}

static void start_resolve(tswarmd *daemon, tswarmd_job *job) {
    int length = snprintf(job->manifest_path, sizeof job->manifest_path, "%s/jobs/%u.tswm", daemon->state_dir, job->id);
    if (length < 0 || length >= (int)sizeof job->manifest_path) {
        job->state = TSWARMD_FAILED;
        job->manifest_path[0] = '\0';
        snprintf(job->error, sizeof job->error, "the state directory path is too long");
        return;
    }
    char jobs_dir[TSWARMD_MAX_PATH + 8];
    snprintf(jobs_dir, sizeof jobs_dir, "%s/jobs", daemon->state_dir);
    mkdir(jobs_dir, 0700);
    char *argv[CHILD_MAX_ARGS];
    int argc = 0;
    argv[argc++] = daemon->tswarm_path;
    argv[argc++] = "get";
    argv[argc++] = job->link;
    argv[argc++] = "--resolve-only";
    argv[argc++] = "--save-manifest";
    argv[argc++] = job->manifest_path;
    argv[argc++] = "--no-seed";
    argc = add_common_arguments(daemon, argv, argc);
    argv[argc] = NULL;
    job->licence[0] = job->error[0] = '\0';
    job->file_count = 0;
    if (start_child(daemon, &job->child, argv) != 0) {
        job->state = TSWARMD_FAILED;
        snprintf(job->error, sizeof job->error, "cannot start tswarm (tswarmd --tswarm PATH)");
    }
}

static void start_download(tswarmd *daemon, tswarmd_job *job) {
    char rate[32];
    char *argv[CHILD_MAX_ARGS];
    int argc = 0;
    argv[argc++] = daemon->tswarm_path;
    argv[argc++] = "get";
    argv[argc++] = job->link;
    if (job->is_model) {
        argv[argc++] = "--manifest-file";
        argv[argc++] = job->manifest_path;
    }
    argv[argc++] = "-o";
    argv[argc++] = job->output;
    argv[argc++] = "--progress";
    argv[argc++] = "--no-seed";        /* the daemon's seeder serves it once done */
    if (daemon->settings.download_rate) {
        snprintf(rate, sizeof rate, "%llu", (unsigned long long)daemon->settings.download_rate);
        argv[argc++] = "--max-download-rate";
        argv[argc++] = rate;
    }
    argc = add_common_arguments(daemon, argv, argc);
    argv[argc] = NULL;
    mkdir(daemon->downloads_dir, 0755);
    job->error[0] = '\0';
    if (start_child(daemon, &job->child, argv) == 0) job->state = TSWARMD_DOWNLOADING;
    else {
        job->state = TSWARMD_FAILED;
        snprintf(job->error, sizeof job->error, "cannot start tswarm (tswarmd --tswarm PATH)");
    }
}

static void update_rate(tswarmd_job *job, int64_t now_ms) {
    if (job->rate_time_ms == 0 || job->done < job->rate_bytes) {
        job->rate_time_ms = now_ms;
        job->rate_bytes = job->done;
        return;
    }
    int64_t elapsed = now_ms - job->rate_time_ms;
    if (elapsed < 1000) return;
    uint64_t instant = (job->done - job->rate_bytes) * 1000 / (uint64_t)elapsed;
    job->rate = job->rate ? (job->rate * 3 + instant) / 4 : instant;
    job->rate_time_ms = now_ms;
    job->rate_bytes = job->done;
}

void tswarmd_jobs_start_work(tswarmd *daemon, int64_t now_ms) {
    int active = 0;
    for (int i = 0; i < TSWARMD_MAX_JOBS; i++)
        if (daemon->jobs[i].id && daemon->jobs[i].state == TSWARMD_DOWNLOADING) active++;
    for (int i = 0; i < TSWARMD_MAX_JOBS; i++) {
        tswarmd_job *job = &daemon->jobs[i];
        if (!job->id || job->removed || job->child.pid > 0) {
            if (job->id && job->state == TSWARMD_DOWNLOADING) update_rate(job, now_ms);
            continue;
        }
        if (job->state == TSWARMD_RESOLVING) start_resolve(daemon, job);
        else if (job->state == TSWARMD_QUEUED && active < daemon->settings.max_active) {
            start_download(daemon, job);
            active += job->state == TSWARMD_DOWNLOADING;
        }
        if (job->state != TSWARMD_DOWNLOADING) job->rate = 0;
    }
}

/* "progress D T", "name N", "licence L", "file P S", "total T", "tswarm: <reason>". */
static void job_line(tswarmd_job *job, const char *line) {
    unsigned long long a, b;
    if (sscanf(line, "progress %llu %llu", &a, &b) == 2 && a <= b) {
        job->done = a;
        job->total = b;
    } else if (strncmp(line, "name ", 5) == 0 && job->state == TSWARMD_RESOLVING) {
        snprintf(job->name, sizeof job->name, "%s", line + 5);
    } else if (strncmp(line, "licence ", 8) == 0 && job->state == TSWARMD_RESOLVING) {
        snprintf(job->licence, sizeof job->licence, "%s", line + 8);
    } else if (strncmp(line, "file ", 5) == 0 && job->state == TSWARMD_RESOLVING) {
        job->file_count++;
    } else if (sscanf(line, "total %llu", &a) == 1 && job->state == TSWARMD_RESOLVING) {
        job->total = a;
    } else if (strncmp(line, "tswarm: ", 8) == 0) {
        snprintf(job->error, sizeof job->error, "%s", line + 8);
    }
}

static tswarmd_job *job_of_child(tswarmd *daemon, const tswarmd_child *child) {
    for (int i = 0; i < TSWARMD_MAX_JOBS; i++)
        if (daemon->jobs[i].id && &daemon->jobs[i].child == child) return &daemon->jobs[i];
    return NULL;
}

static void handle_line(tswarmd *daemon, tswarmd_child *child, const char *line) {
    if (child == &daemon->seeding.child) {
        tswarmd_seeding_line(daemon, line);
        return;
    }
    tswarmd_job *job = job_of_child(daemon, child);
    if (job) job_line(job, line);
}

int tswarmd_child_read(tswarmd *daemon, tswarmd_child *child) {
    char bytes[4096];
    ssize_t got = read(child->output_fd, bytes, sizeof bytes);
    if (got < 0 && (errno == EINTR || errno == EAGAIN)) return 0;
    if (got <= 0) {
        close(child->output_fd);
        child->output_fd = -1;
        return -1;
    }
    for (ssize_t i = 0; i < got; i++) {
        if (bytes[i] != '\n') {
            if (child->line_length + 1 < sizeof child->line) child->line[child->line_length++] = bytes[i];
            else child->line_overflow = 1;
            continue;
        }
        child->line[child->line_length] = '\0';
        if (!child->line_overflow) handle_line(daemon, child, child->line);
        child->line_length = 0;
        child->line_overflow = 0;
    }
    return 1;
}

static void finish_resolve(tswarmd *daemon, tswarmd_job *job, int succeeded) {
    struct stat status;
    if (succeeded && !job->licence[0]) snprintf(job->error, sizeof job->error, "the manifest names no licence; refused");
    if (succeeded && job->licence[0] && stat(job->manifest_path, &status) == 0) {
        job->state = TSWARMD_AWAITING_ACCEPT;
        if (choose_output(daemon, job, job->name) == 0) return;
        snprintf(job->error, sizeof job->error, "the downloads directory path is too long");
    }
    job->state = TSWARMD_FAILED;
    if (!job->error[0]) snprintf(job->error, sizeof job->error, "the manifest could not be fetched");
    unlink(job->manifest_path);
    job->manifest_path[0] = '\0';
}

void tswarmd_child_exited(tswarmd *daemon, pid_t pid, int status) {
    if (pid <= 0) return;
    if (daemon->seeding.child.pid == pid) {
        tswarmd_seeding_exited(daemon, status);
        return;
    }
    for (int i = 0; i < TSWARMD_MAX_JOBS; i++) {
        tswarmd_job *job = &daemon->jobs[i];
        if (!job->id || job->child.pid != pid) continue;
        job->child.pid = 0;
        int succeeded = WIFEXITED(status) && WEXITSTATUS(status) == 0;
        if (job->removed) {
            if (job->manifest_path[0]) unlink(job->manifest_path);
            memset(job, 0, sizeof *job);
            job->child.output_fd = -1;
        } else if (job->child.stop_requested && !succeeded) {
            job->state = TSWARMD_PAUSED;
        } else if (job->state == TSWARMD_RESOLVING) {
            finish_resolve(daemon, job, succeeded);
        } else if (succeeded) {
            job->state = TSWARMD_DONE;
            job->done = job->total;
            job->error[0] = '\0';
            daemon->seeding.dirty = 1;
        } else {
            job->state = TSWARMD_FAILED;
            if (!job->error[0]) snprintf(job->error, sizeof job->error, "download failed");
        }
        tswarmd_store_save_jobs(daemon);
        return;
    }
}
