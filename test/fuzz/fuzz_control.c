/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file fuzz_control.c
 * @brief Fuzz target for the control API (spec §18.1, Phase 6): request parser, browser and token checks, and the
 *        routes with their JSON bodies, against an in-memory daemon whose children never start.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/control/tsw_control_auth.h"
#include "../../src/control/tsw_control_request.h"
#include "../../src/daemon/tswarmd_api.h"
#include "../../src/daemon/tswarmd_store.h"

#include <stdio.h>
#include <string.h>

#define TOKEN "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
#define AUTH  "Host: 127.0.0.1:6880\r\nAuthorization: Bearer " TOKEN "\r\n"
#define POST(path, body) "POST " path " HTTP/1.1\r\n" AUTH "Content-Type: application/json\r\nContent-Length: " \
                         body "\r\n\r\n"
#define ADD   POST("/api/downloads", "100") "{\"link\":\"tswarm:m/0000000000000000000000000000000000000000000000000000000000000007?p=10.0.0.1:6881\"}"
#define FILE_ADD POST("/api/downloads", "93") "{\"link\":\"tswarm:f/0000000000000000000000000000000000000000000000000000000000000001?s=10\"}"
#define SET   POST("/api/settings", "40") "{\"seeding\":false,\"max_active\":3,\"dht\":1}"
#define ACT   POST("/api/downloads/1/accept", "2") "{}"
#define GETS  "GET /api/downloads HTTP/1.1\r\n" AUTH "Origin: http://localhost:6880\r\nSec-Fetch-Site: same-origin\r\n\r\n"
#define BAD   "GET / HTTP/1.1\r\nHost: evil:6880\r\nHost: x\r\nTransfer-Encoding: chunked\r\n x\r\n\r\n"

#define A64   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define LONG  "GET /api/" A64 A64 A64 A64 A64 A64 A64 A64 A64 A64 A64 A64 A64 A64 A64 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\n" AUTH "Origin: http://" A64 A64 A64 A64 A64 A64 A64 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n\r\n"

const char *const tsw_fuzz_seeds[] = { ADD, FILE_ADD, SET, ACT, GETS, BAD, LONG };
const size_t tsw_fuzz_seed_lengths[] = { sizeof ADD - 1, sizeof FILE_ADD - 1, sizeof SET - 1, sizeof ACT - 1,
                                         sizeof GETS - 1, sizeof BAD - 1, sizeof LONG - 1 };
const size_t tsw_fuzz_seed_count = 7;

static pid_t no_spawn(void *context, char *const argv[], int *output_fd) {
    (void)context;
    (void)argv;
    *output_fd = -1;
    return -1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static tswarmd_job jobs[TSWARMD_MAX_JOBS];
    static tswarmd daemon;
    memset(jobs, 0, sizeof jobs);
    memset(&daemon, 0, sizeof daemon);
    daemon.jobs = jobs;
    daemon.spawn = no_spawn;
    snprintf(daemon.state_dir, sizeof daemon.state_dir, "/nonexistent-tswarm-fuzz");
    snprintf(daemon.downloads_dir, sizeof daemon.downloads_dir, "/nonexistent-tswarm-fuzz/dl");
    tswarmd_settings_default(&daemon.settings);
    tsw_control_policy policy = { 6880, NULL, TOKEN };
    /* Two passes over one buffer: a request that adds a job, then the same bytes acting on it. */
    for (int pass = 0; pass < 2; pass++) {
        tsw_control_request request;
        if (tsw_control_request_parse(data, size, &request) != 1) return 0;
        tsw_control_check_static(&policy, &request, 1);
        if (tsw_control_check_api(&policy, &request, pass) != TSW_CONTROL_ALLOWED) continue;
        tsw_byte_buffer body;
        tsw_byte_buffer_init(&body);
        tswarmd_api_handle(&daemon, &request, &body);
        tsw_byte_buffer_free(&body);
    }
    return 0;
}
