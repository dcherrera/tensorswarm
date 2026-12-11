/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarmd_api.c
 * @brief Implementation of the control API routes.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tswarmd_api.h"
#include "tswarmd_jobs.h"
#include "tswarmd_magnets.h"
#include "tswarmd_store.h"
#include "../json/tsw_json.h"
#include "../json/tsw_json_writer.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define API_MAX_NODES 256

static int reply_error(tsw_byte_buffer *body, int status, const char *reason) {
    tsw_json_writer writer;
    body->length = 0;
    tsw_json_writer_init(&writer, body);
    tsw_json_begin_object(&writer);
    tsw_json_key(&writer, "error");
    tsw_json_string(&writer, reason);
    tsw_json_end(&writer);
    return status;
}

static void write_job(const tswarmd_job *job, tsw_json_writer *writer) {
    tsw_json_begin_object(writer);
    tsw_json_key(writer, "id");      tsw_json_uint(writer, job->id);
    tsw_json_key(writer, "state");   tsw_json_string(writer, tswarmd_job_state_name(job->state));
    tsw_json_key(writer, "model");   tsw_json_bool(writer, job->is_model);
    tsw_json_key(writer, "name");    tsw_json_string(writer, job->name);
    tsw_json_key(writer, "link");    tsw_json_string(writer, job->link);
    tsw_json_key(writer, "licence"); tsw_json_string(writer, job->licence);
    tsw_json_key(writer, "files");   tsw_json_uint(writer, (uint64_t)job->file_count);
    tsw_json_key(writer, "total");   tsw_json_uint(writer, job->total);
    tsw_json_key(writer, "done");    tsw_json_uint(writer, job->done);
    tsw_json_key(writer, "rate");    tsw_json_uint(writer, job->rate);
    tsw_json_key(writer, "output");  tsw_json_string(writer, job->output);
    tsw_json_key(writer, "error");   tsw_json_string(writer, job->error);
    tsw_json_end(writer);
}

static int get_status(tswarmd *daemon, tsw_json_writer *writer) {
    int downloads = 0, active = 0;
    for (int i = 0; i < TSWARMD_MAX_JOBS; i++) {
        if (!daemon->jobs[i].id || daemon->jobs[i].removed) continue;
        downloads++;
        active += daemon->jobs[i].state == TSWARMD_DOWNLOADING;
    }
    tsw_json_begin_object(writer);
    tsw_json_key(writer, "version");   tsw_json_string(writer, TSWARMD_API_VERSION);
    tsw_json_key(writer, "downloads"); tsw_json_uint(writer, (uint64_t)downloads);
    tsw_json_key(writer, "active");    tsw_json_uint(writer, (uint64_t)active);
    tsw_json_key(writer, "downloads_dir"); tsw_json_string(writer, daemon->downloads_dir);
    tsw_json_key(writer, "seeding");
    tsw_json_begin_object(writer);
    tsw_json_key(writer, "enabled"); tsw_json_bool(writer, daemon->settings.seeding && daemon->settings.mode == TSWARMD_MODE_SEED);
    tsw_json_key(writer, "running"); tsw_json_bool(writer, daemon->seeding.child.pid > 0);
    tsw_json_key(writer, "files");   tsw_json_uint(writer, (uint64_t)daemon->seeding.files);
    tsw_json_key(writer, "port");    tsw_json_uint(writer, (uint64_t)daemon->seeding.port);
    tsw_json_key(writer, "error");   tsw_json_string(writer, daemon->seeding.error);
    tsw_json_end(writer);
    tsw_json_key(writer, "notice_acknowledged"); tsw_json_bool(writer, daemon->settings.notice_acknowledged);
    tsw_json_end(writer);
    return 200;
}

static int get_downloads(tswarmd *daemon, tsw_json_writer *writer) {
    tsw_json_begin_object(writer);
    tsw_json_key(writer, "downloads");
    tsw_json_begin_array(writer);
    for (int i = 0; i < TSWARMD_MAX_JOBS; i++)
        if (daemon->jobs[i].id && !daemon->jobs[i].removed) write_job(&daemon->jobs[i], writer);
    tsw_json_end(writer);
    tsw_json_end(writer);
    return 200;
}

/* Parses the request body as one JSON object. @return 0, or -1. */
static int parse_body(const tsw_control_request *request, tsw_json_document *document) {
    return tsw_json_parse(request->body, (size_t)request->content_length, document) == 0 &&
           document->nodes[0].type == TSW_JSON_OBJECT ? 0 : -1;
}

static int post_download(tswarmd *daemon, const tsw_control_request *request, tsw_json_document *document,
                         tsw_byte_buffer *body, tsw_json_writer *writer) {
    char link[TSWARMD_MAX_LINK + 1], error[TSWARMD_MAX_TEXT];
    long node = tsw_json_object_find(document, 0, "link");
    (void)request;
    if (node < 0 || tsw_json_string_copy(document, node, link, sizeof link) < 0) return reply_error(body, 400, "a \"link\" string is required");
    tswarmd_job *job = tswarmd_job_add(daemon, link, error, sizeof error);
    if (!job) return reply_error(body, 400, error);
    write_job(job, writer);
    return 201;
}

/* "/api/downloads/<id>/<action>" → id and action. @return 0, or -1. */
static int parse_job_target(const char *target, uint32_t *id, const char **action) {
    static const char prefix[] = "/api/downloads/";
    if (strncmp(target, prefix, sizeof prefix - 1) != 0) return -1;
    const char *digits = target + sizeof prefix - 1;
    uint64_t value = 0;
    const char *c = digits;
    for (; *c >= '0' && *c <= '9' && c - digits < 10; c++) value = value * 10 + (uint64_t)(*c - '0');
    if (c == digits || *c != '/' || value == 0 || value > UINT32_MAX) return -1;
    *id = (uint32_t)value;
    *action = c + 1;
    return 0;
}

static int post_job_action(tswarmd *daemon, const char *target, tsw_byte_buffer *body, tsw_json_writer *writer) {
    uint32_t id;
    const char *action;
    if (parse_job_target(target, &id, &action) != 0) return reply_error(body, 404, "no such route");
    tswarmd_job *job = tswarmd_job_find(daemon, id);
    if (!job) return reply_error(body, 404, "no such download");
    int result;
    if (strcmp(action, "accept") == 0) result = tswarmd_job_accept(daemon, job);
    else if (strcmp(action, "pause") == 0) result = tswarmd_job_pause(daemon, job);
    else if (strcmp(action, "resume") == 0) result = tswarmd_job_resume(daemon, job);
    else if (strcmp(action, "remove") == 0) {
        tswarmd_job_remove(daemon, job);
        tsw_json_begin_object(writer);
        tsw_json_key(writer, "removed");
        tsw_json_uint(writer, id);
        tsw_json_end(writer);
        return 200;
    } else return reply_error(body, 404, "no such action");
    if (result != 0) return reply_error(body, 409, "not possible in this state");
    write_job(job, writer);
    return 200;
}

static int get_magnets(tswarmd *daemon, const char *target, tsw_byte_buffer *body, tsw_json_writer *writer) {
    uint32_t id;
    const char *action, *reason = "";
    if (parse_job_target(target, &id, &action) != 0 || strcmp(action, "magnets") != 0) return reply_error(body, 404, "no such route");
    tswarmd_job *job = tswarmd_job_find(daemon, id);
    if (!job || job->removed) return reply_error(body, 404, "no such download");
    int status = tswarmd_magnets_write(daemon, job, writer, &reason);
    return status == 200 ? 200 : reply_error(body, status, reason);
}

static int post_settings(tswarmd *daemon, tsw_json_document *document, tsw_byte_buffer *body, tsw_json_writer *writer) {
    char error[128];
    tswarmd_settings before = daemon->settings;
    if (tswarmd_settings_apply(&daemon->settings, document, 0, error, sizeof error) != 0) return reply_error(body, 400, error);
    tswarmd_settings *now = &daemon->settings;
    if (now->seeding != before.seeding || now->upload_rate != before.upload_rate || now->monthly_upload != before.monthly_upload ||
        now->listen_port != before.listen_port || now->dht != before.dht || now->lsd != before.lsd || now->map_port != before.map_port ||
        now->public_bootstrap != before.public_bootstrap)
        daemon->seeding.dirty = 1;
    tswarmd_store_save_settings(daemon);
    tswarmd_settings_write(&daemon->settings, writer);
    return 200;
}

static int route(tswarmd *daemon, const tsw_control_request *request, tsw_json_document *document, tsw_byte_buffer *body,
                 tsw_json_writer *writer) {
    const char *target = request->target;
    if (request->method == TSW_CONTROL_GET) {
        if (strcmp(target, "/api/status") == 0) return get_status(daemon, writer);
        if (strcmp(target, "/api/downloads") == 0) return get_downloads(daemon, writer);
        if (strcmp(target, "/api/settings") == 0) {
            tswarmd_settings_write(&daemon->settings, writer);
            return 200;
        }
        return get_magnets(daemon, target, body, writer);
    }
    if (request->method != TSW_CONTROL_POST) return reply_error(body, 405, "method not allowed");
    if (parse_body(request, document) != 0) return reply_error(body, 400, "the body must be a JSON object");
    if (strcmp(target, "/api/downloads") == 0) return post_download(daemon, request, document, body, writer);
    if (strcmp(target, "/api/settings") == 0) return post_settings(daemon, document, body, writer);
    return post_job_action(daemon, target, body, writer);
}

int tswarmd_api_handle(tswarmd *daemon, const tsw_control_request *request, tsw_byte_buffer *body) {
    tsw_json_node *nodes = malloc(API_MAX_NODES * sizeof *nodes);
    if (!nodes) return reply_error(body, 500, "out of memory");
    tsw_json_document document = { nodes, API_MAX_NODES, 0 };
    tsw_json_writer writer;
    tsw_json_writer_init(&writer, body);
    int status = route(daemon, request, &document, body, &writer);
    free(nodes);
    if (status < 300 && tsw_json_writer_status(&writer) != 0) return reply_error(body, 500, "reply too large");
    return status;
}
