/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarmd_jobs.h
 * @brief Downloads in tswarmd: add by link, the resolve → accept → download state machine, pause / resume / remove,
 *        and the `tswarm get` children that do the work (their `progress`, `licence`, `file`, `total` lines).
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSWARMD_JOBS_H
#define TSWARMD_JOBS_H

#include <stddef.h>
#include <stdint.h>

#include "tswarmd.h"

/** Adds a download. @return the job, or NULL with a reason in error (bad link, no size, table full). */
tswarmd_job *tswarmd_job_add(tswarmd *daemon, const char *link, char *error, size_t capacity);

tswarmd_job *tswarmd_job_find(tswarmd *daemon, uint32_t id);

/** User actions. @return 0, or -1 when the job's state does not allow it. */
int tswarmd_job_accept(tswarmd *daemon, tswarmd_job *job);
int tswarmd_job_pause(tswarmd *daemon, tswarmd_job *job);
int tswarmd_job_resume(tswarmd *daemon, tswarmd_job *job);
int tswarmd_job_remove(tswarmd *daemon, tswarmd_job *job);

/** Starts children for jobs that need one (resolve, queued up to max_active); updates rates. */
void tswarmd_jobs_start_work(tswarmd *daemon, int64_t now_ms);

/** Reads what a child wrote (output_fd is non-blocking) and acts on its complete lines.
 *  @return 1 bytes read, 0 nothing now, -1 its output closed (output_fd closed and set to -1). */
int tswarmd_child_read(tswarmd *daemon, tswarmd_child *child);

/** A child exited with status (as from waitpid): moves its job (or the seeder) on. */
void tswarmd_child_exited(tswarmd *daemon, pid_t pid, int status);

/** `name` as a safe file name: [A-Za-z0-9._-], '/' and ' ' as '_', no leading '.', at most 100 bytes. @return length. */
size_t tswarmd_safe_name(const char *name, char *out, size_t capacity);

/** Sends SIGTERM to the child (if running) and marks it as stopped by us. */
void tswarmd_child_stop(tswarmd_child *child);

#endif
