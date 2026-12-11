/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarmd_store.c
 * @brief Implementation of tswarmd's settings and jobs files.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tswarmd_store.h"
#include "tswarmd_jobs.h"
#include "../manifest/tsw_link.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define STORE_MAX_NODES (TSWARMD_MAX_JOBS * 40 + 64)

static const char *const mode_names[] = { "seed", "leech", "web" };

const char *tswarmd_mode_name(int mode) {
    return mode_names[mode >= TSWARMD_MODE_SEED && mode <= TSWARMD_MODE_WEB ? mode : TSWARMD_MODE_SEED];
}

void tswarmd_settings_default(tswarmd_settings *settings) {
    memset(settings, 0, sizeof *settings);
    settings->seeding = 1;
    settings->listen_port = 6881;
    settings->dht = 1;
    settings->lsd = 1;
    settings->public_bootstrap = 1;
    settings->max_active = TSWARMD_DEFAULT_ACTIVE;
}

void tswarmd_settings_write(const tswarmd_settings *settings, tsw_json_writer *writer) {
    tsw_json_begin_object(writer);
    tsw_json_key(writer, "seeding");             tsw_json_bool(writer, settings->seeding);
    tsw_json_key(writer, "upload_rate");         tsw_json_uint(writer, settings->upload_rate);
    tsw_json_key(writer, "download_rate");       tsw_json_uint(writer, settings->download_rate);
    tsw_json_key(writer, "monthly_upload");      tsw_json_uint(writer, settings->monthly_upload);
    tsw_json_key(writer, "listen_port");         tsw_json_uint(writer, (uint64_t)settings->listen_port);
    tsw_json_key(writer, "dht");                 tsw_json_bool(writer, settings->dht);
    tsw_json_key(writer, "lsd");                 tsw_json_bool(writer, settings->lsd);
    tsw_json_key(writer, "map_port");            tsw_json_bool(writer, settings->map_port);
    tsw_json_key(writer, "public_bootstrap");    tsw_json_bool(writer, settings->public_bootstrap);
    tsw_json_key(writer, "max_active");          tsw_json_uint(writer, (uint64_t)settings->max_active);
    tsw_json_key(writer, "notice_acknowledged"); tsw_json_bool(writer, settings->notice_acknowledged);
    tsw_json_key(writer, "mode");                tsw_json_string(writer, tswarmd_mode_name(settings->mode));
    tsw_json_end(writer);
}

static int read_bool(const tsw_json_document *document, long node, int *out) {
    tsw_json_type type = document->nodes[node].type;
    if (type != TSW_JSON_TRUE && type != TSW_JSON_FALSE) return -1;
    *out = type == TSW_JSON_TRUE;
    return 0;
}

static int read_bounded(const tsw_json_document *document, long node, uint64_t low, uint64_t high, uint64_t *out) {
    uint64_t value;
    if (tsw_json_unsigned(document, node, &value) != 0 || value < low || value > high) return -1;
    *out = value;
    return 0;
}

/* One key of a settings object. @return 0, or -1 (unknown key or bad value). */
static int apply_setting(tswarmd_settings *settings, const tsw_json_document *document, const char *key, long value) {
    static const char *const flags[] = { "seeding", "dht", "lsd", "map_port", "public_bootstrap", "notice_acknowledged" };
    int *flag_fields[] = { &settings->seeding, &settings->dht, &settings->lsd, &settings->map_port,
                           &settings->public_bootstrap, &settings->notice_acknowledged };
    for (size_t i = 0; i < sizeof flags / sizeof flags[0]; i++)
        if (strcmp(key, flags[i]) == 0) return read_bool(document, value, flag_fields[i]);
    static const char *const rates[] = { "upload_rate", "download_rate", "monthly_upload" };
    uint64_t *rate_fields[] = { &settings->upload_rate, &settings->download_rate, &settings->monthly_upload };
    for (size_t i = 0; i < sizeof rates / sizeof rates[0]; i++)
        if (strcmp(key, rates[i]) == 0) return read_bounded(document, value, 0, UINT64_C(1) << 50, rate_fields[i]);
    uint64_t number;
    if (strcmp(key, "listen_port") == 0 && read_bounded(document, value, 1024, 65535, &number) == 0) {
        settings->listen_port = (int)number;
        return 0;
    }
    if (strcmp(key, "max_active") == 0 && read_bounded(document, value, 1, 8, &number) == 0) {
        settings->max_active = (int)number;
        return 0;
    }
    char text[8];
    if (strcmp(key, "mode") == 0 && tsw_json_string_copy(document, value, text, sizeof text) >= 0)
        for (int mode = TSWARMD_MODE_SEED; mode <= TSWARMD_MODE_WEB; mode++)
            if (strcmp(text, mode_names[mode]) == 0) {
                settings->mode = mode;
                return 0;
            }
    return -1;
}

int tswarmd_settings_apply(tswarmd_settings *settings, const tsw_json_document *document, size_t node, char *error, size_t capacity) {
    if (document->nodes[node].type != TSW_JSON_OBJECT) {
        snprintf(error, capacity, "settings must be a JSON object");
        return -1;
    }
    tswarmd_settings updated = *settings;
    for (size_t position = 0; position < document->nodes[node].child_count; position += 2) {
        long key_node = tsw_json_child(document, node, position);
        long value_node = tsw_json_child(document, node, position + 1);
        char key[64];
        if (key_node < 0 || value_node < 0 || tsw_json_string_copy(document, key_node, key, sizeof key) < 0 ||
            apply_setting(&updated, document, key, value_node) != 0) {
            snprintf(error, capacity, "bad or unknown setting");
            return -1;
        }
    }
    *settings = updated;
    return 0;
}

/* Writes bytes to <state>/<name> through a temporary file and a rename. */
static void write_state_file(const tswarmd *daemon, const char *name, const tsw_byte_buffer *bytes) {
    char path[TSWARMD_MAX_PATH + 64], temporary[TSWARMD_MAX_PATH + 72];
    snprintf(path, sizeof path, "%s/%s", daemon->state_dir, name);
    snprintf(temporary, sizeof temporary, "%s.tmp", path);
    int fd = open(temporary, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    int ok = fd >= 0 && !bytes->out_of_memory && write(fd, bytes->bytes, bytes->length) == (ssize_t)bytes->length;
    if (fd >= 0 && close(fd) != 0) ok = 0;
    if (ok && rename(temporary, path) != 0) ok = 0;
    if (!ok) {
        if (fd >= 0) unlink(temporary);
        fprintf(stderr, "tswarmd: cannot write %s\n", path);
    }
}

void tswarmd_store_save_settings(const tswarmd *daemon) {
    if (!daemon->persist) return;
    tsw_byte_buffer bytes;
    tsw_byte_buffer_init(&bytes);
    tsw_json_writer writer;
    tsw_json_writer_init(&writer, &bytes);
    tswarmd_settings_write(&daemon->settings, &writer);
    write_state_file(daemon, "daemon_settings.json", &bytes);
    tsw_byte_buffer_free(&bytes);
}

static void write_job(const tswarmd_job *job, tsw_json_writer *writer) {
    tswarmd_job_state state = job->state;
    if (state == TSWARMD_DOWNLOADING) state = TSWARMD_QUEUED;
    tsw_json_begin_object(writer);
    tsw_json_key(writer, "id");            tsw_json_uint(writer, job->id);
    tsw_json_key(writer, "state");         tsw_json_uint(writer, (uint64_t)state);
    tsw_json_key(writer, "model");         tsw_json_bool(writer, job->is_model);
    tsw_json_key(writer, "link");          tsw_json_string(writer, job->link);
    tsw_json_key(writer, "name");          tsw_json_string(writer, job->name);
    tsw_json_key(writer, "licence");       tsw_json_string(writer, job->licence);
    tsw_json_key(writer, "error");         tsw_json_string(writer, job->error);
    tsw_json_key(writer, "output");        tsw_json_string(writer, job->output);
    tsw_json_key(writer, "manifest");      tsw_json_string(writer, job->manifest_path);
    tsw_json_key(writer, "files");         tsw_json_uint(writer, (uint64_t)job->file_count);
    tsw_json_key(writer, "total");         tsw_json_uint(writer, job->total);
    tsw_json_key(writer, "done");          tsw_json_uint(writer, job->done);
    tsw_json_end(writer);
}

void tswarmd_store_save_jobs(const tswarmd *daemon) {
    if (!daemon->persist) return;
    tsw_byte_buffer bytes;
    tsw_byte_buffer_init(&bytes);
    tsw_json_writer writer;
    tsw_json_writer_init(&writer, &bytes);
    tsw_json_begin_object(&writer);
    tsw_json_key(&writer, "v");       tsw_json_uint(&writer, 1);
    tsw_json_key(&writer, "next_id"); tsw_json_uint(&writer, daemon->next_id);
    tsw_json_key(&writer, "jobs");
    tsw_json_begin_array(&writer);
    for (int i = 0; i < TSWARMD_MAX_JOBS; i++)
        if (daemon->jobs[i].id && !daemon->jobs[i].removed) write_job(&daemon->jobs[i], &writer);
    tsw_json_end(&writer);
    tsw_json_end(&writer);
    write_state_file(daemon, "daemon_jobs.json", &bytes);
    tsw_byte_buffer_free(&bytes);
}

/* Reads <state>/<name> whole (≤ TSWARMD_STORE_MAX_BYTES). @return 1 read, 0 absent, -1 unreadable or too large. */
static int read_state_file(const tswarmd *daemon, const char *name, tsw_byte_buffer *bytes) {
    char path[TSWARMD_MAX_PATH + 64];
    snprintf(path, sizeof path, "%s/%s", daemon->state_dir, name);
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return access(path, F_OK) == 0 ? -1 : 0;
    struct stat status;
    int ok = fstat(fd, &status) == 0 && S_ISREG(status.st_mode) && status.st_size <= TSWARMD_STORE_MAX_BYTES;
    uint8_t chunk[16384];
    for (ssize_t got; ok && (got = read(fd, chunk, sizeof chunk)) > 0;) tsw_byte_buffer_append(bytes, chunk, (size_t)got);
    close(fd);
    if (!ok || bytes->out_of_memory || bytes->length > TSWARMD_STORE_MAX_BYTES) {
        fprintf(stderr, "tswarmd: cannot read %s\n", path);
        return -1;
    }
    return 1;
}

static int copy_text(const tsw_json_document *document, size_t object, const char *key, char *out, size_t capacity) {
    long node = tsw_json_object_find(document, object, key);
    return node >= 0 && tsw_json_string_copy(document, node, out, capacity) >= 0 ? 0 : -1;
}

static int copy_number(const tsw_json_document *document, size_t object, const char *key, uint64_t *out) {
    long node = tsw_json_object_find(document, object, key);
    return node >= 0 && tsw_json_unsigned(document, node, out) == 0 ? 0 : -1;
}

/* One saved job into a free slot. @return 0, or -1 when the entry is malformed. */
static int load_job(tswarmd *daemon, const tsw_json_document *document, size_t object, tswarmd_job *job) {
    uint64_t id, state, files, total, done;
    long model = tsw_json_object_find(document, object, "model");
    memset(job, 0, sizeof *job);
    job->child.output_fd = -1;
    int is_model = 0;
    if (copy_number(document, object, "id", &id) != 0 || id == 0 || id > UINT32_MAX || tswarmd_job_find(daemon, (uint32_t)id) ||
        copy_number(document, object, "state", &state) != 0 || state > TSWARMD_FAILED || model < 0 ||
        read_bool(document, model, &is_model) != 0 || copy_number(document, object, "files", &files) != 0 ||
        copy_number(document, object, "total", &total) != 0 || copy_number(document, object, "done", &done) != 0 ||
        copy_text(document, object, "link", job->link, sizeof job->link) != 0 ||
        copy_text(document, object, "name", job->name, sizeof job->name) != 0 ||
        copy_text(document, object, "licence", job->licence, sizeof job->licence) != 0 ||
        copy_text(document, object, "error", job->error, sizeof job->error) != 0 ||
        copy_text(document, object, "output", job->output, sizeof job->output) != 0 ||
        copy_text(document, object, "manifest", job->manifest_path, sizeof job->manifest_path) != 0) {
        memset(job, 0, sizeof *job);
        job->child.output_fd = -1;
        return -1;
    }
    job->id = (uint32_t)id;
    job->state = (tswarmd_job_state)state;
    job->is_model = is_model;
    job->file_count = files > 1000000 ? 1000000 : (int)files;
    job->total = total;
    job->done = done <= total ? done : total;
    if (job->state == TSWARMD_DOWNLOADING) job->state = TSWARMD_QUEUED;
    if (job->is_model && job->state == TSWARMD_QUEUED && !job->manifest_path[0]) job->state = TSWARMD_RESOLVING;
    return 0;
}

static void load_jobs(tswarmd *daemon, const tsw_json_document *document) {
    uint64_t next_id = 0;
    long jobs = tsw_json_object_find(document, 0, "jobs");
    if (copy_number(document, 0, "next_id", &next_id) == 0 && next_id <= UINT32_MAX) daemon->next_id = (uint32_t)next_id;
    if (jobs < 0 || document->nodes[jobs].type != TSW_JSON_ARRAY) return;
    int slot = 0;
    for (size_t position = 0; position < document->nodes[jobs].child_count && slot < TSWARMD_MAX_JOBS; position++) {
        long object = tsw_json_child(document, (size_t)jobs, position);
        if (object < 0 || document->nodes[object].type != TSW_JSON_OBJECT) continue;
        if (load_job(daemon, document, (size_t)object, &daemon->jobs[slot]) != 0) {
            fprintf(stderr, "tswarmd: a saved download is malformed; skipped\n");
            continue;
        }
        if (daemon->jobs[slot].id > daemon->next_id) daemon->next_id = daemon->jobs[slot].id;
        slot++;
    }
}

int tswarmd_store_load(tswarmd *daemon) {
    tsw_json_node *nodes = malloc(STORE_MAX_NODES * sizeof *nodes);
    if (!nodes) return -1;
    static const char *const names[] = { "daemon_settings.json", "daemon_jobs.json" };
    int result = 0;
    for (int file = 0; file < 2; file++) {
        tsw_byte_buffer bytes;
        tsw_byte_buffer_init(&bytes);
        tsw_json_document document = { nodes, STORE_MAX_NODES, 0 };
        int read = read_state_file(daemon, names[file], &bytes);
        char error[128];
        if (read == 1 && (tsw_json_parse(bytes.bytes, bytes.length, &document) != 0 || nodes[0].type != TSW_JSON_OBJECT)) read = -1;
        if (read == 1 && file == 0 && tswarmd_settings_apply(&daemon->settings, &document, 0, error, sizeof error) != 0) read = -1;
        if (read == 1 && file == 1) load_jobs(daemon, &document);
        if (read < 0) {
            fprintf(stderr, "tswarmd: %s/%s is malformed; not loaded\n", daemon->state_dir, names[file]);
            result = -1;
        }
        tsw_byte_buffer_free(&bytes);
    }
    free(nodes);
    return result;
}
