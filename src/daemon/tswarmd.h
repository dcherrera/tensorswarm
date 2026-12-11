/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarmd.h
 * @brief tswarmd's state (spec §14.1): downloads, settings and the seeder. The daemon supervises `tswarm` children: one
 *        per active download (resolve the manifest, then fetch with `--progress`) and one seeder serving every finished
 *        download on the listen port. A crash on hostile peer bytes ends one child, not the daemon.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSWARMD_H
#define TSWARMD_H

#include <stdint.h>
#include <sys/types.h>

#define TSWARMD_MAX_JOBS         64
#define TSWARMD_MAX_LINK         4096
#define TSWARMD_MAX_PATH         4096
#define TSWARMD_MAX_TEXT         256
#define TSWARMD_LINE_MAX         1024
#define TSWARMD_DEFAULT_PORT     6880
#define TSWARMD_DEFAULT_ACTIVE   2      /* downloads at once (the 2-core weak host) */
#define TSWARMD_MODE_SEED        0      /* privacy modes (spec §12), passed to children as tswarm --mode */
#define TSWARMD_MODE_LEECH       1
#define TSWARMD_MODE_WEB         2
#define TSWARMD_SEED_RESTART_MS  10000

typedef enum {
    TSWARMD_RESOLVING,          /* fetching the manifest (models) */
    TSWARMD_AWAITING_ACCEPT,    /* licence and files shown; waits for the user (spec §10) */
    TSWARMD_QUEUED,
    TSWARMD_DOWNLOADING,
    TSWARMD_PAUSED,
    TSWARMD_DONE,
    TSWARMD_FAILED,
} tswarmd_job_state;

/** A child process and its merged stdout/stderr, read line by line. */
typedef struct {
    pid_t  pid;                 /* > 0 while running */
    int    output_fd;           /* -1 when closed */
    char   line[TSWARMD_LINE_MAX];
    size_t line_length;
    int    line_overflow;       /* the current line was too long; dropped */
    int    stop_requested;      /* we sent SIGTERM (pause, remove, restart) */
} tswarmd_child;

typedef struct {
    uint32_t          id;
    tswarmd_job_state state;
    int               is_model;              /* manifest or publisher link: resolve first */
    int               removed;               /* waiting for its child to exit before the slot is freed */
    char              link[TSWARMD_MAX_LINK + 1];
    char              name[TSWARMD_MAX_TEXT];
    char              licence[TSWARMD_MAX_TEXT];
    char              error[TSWARMD_MAX_TEXT];
    char              output[TSWARMD_MAX_PATH];        /* file (single file) or directory (model) */
    char              manifest_path[TSWARMD_MAX_PATH]; /* saved by the resolve step */
    int               file_count;
    uint64_t          total;
    uint64_t          done;
    uint64_t          rate;                  /* bytes/s, smoothed */
    int64_t           rate_time_ms;
    uint64_t          rate_bytes;
    tswarmd_child     child;
} tswarmd_job;

typedef struct {
    int      seeding;                /* serve finished downloads (spec §9: on by default) */
    uint64_t upload_rate;            /* bytes/s, 0: unlimited */
    uint64_t download_rate;
    uint64_t monthly_upload;         /* bytes, 0: unlimited */
    int      listen_port;
    int      dht;
    int      lsd;
    int      map_port;               /* PCP / NAT-PMP / UPnP (opt-in) */
    int      public_bootstrap;       /* contact the public DHT routers */
    int      max_active;
    int      notice_acknowledged;    /* first-use notice (spec §12) */
    int      mode;                   /* TSWARMD_MODE_*: leech and web never seed */
} tswarmd_settings;

typedef struct {
    tswarmd_child child;
    int           dirty;             /* the served set or the settings changed: restart */
    int           files;             /* files the running seeder serves */
    int           port;
    int64_t       last_start_ms;     /* restarts after an unexpected exit wait TSWARMD_SEED_RESTART_MS */
    char          error[TSWARMD_MAX_TEXT];
} tswarmd_seeding;

/** Starts argv[0] with stdout and stderr on a pipe. @return the pid (> 0) and *output_fd, or -1. */
typedef pid_t (*tswarmd_spawn_function)(void *context, char *const argv[], int *output_fd);

typedef struct {
    char              state_dir[TSWARMD_MAX_PATH];
    char              downloads_dir[TSWARMD_MAX_PATH];
    char              tswarm_path[TSWARMD_MAX_PATH];
    char              ui_dir[TSWARMD_MAX_PATH];
    tswarmd_settings  settings;
    tswarmd_job      *jobs;              /* TSWARMD_MAX_JOBS slots; id 0 = free */
    uint32_t          next_id;
    tswarmd_seeding   seeding;
    tswarmd_spawn_function spawn;
    void             *spawn_context;
    int               persist;           /* write jobs and settings to the state dir (off in the fuzzer) */
} tswarmd;

const char *tswarmd_job_state_name(tswarmd_job_state state);

#endif
