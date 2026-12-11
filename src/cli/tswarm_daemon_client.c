/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_daemon_client.c
 * @brief Implementation of the CLI's tswarmd commands.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tswarm_daemon_client.h"
#include "../buffer/tsw_byte_buffer.h"
#include "../control/tsw_control_auth.h"
#include "../json/tsw_json.h"
#include "../json/tsw_json_writer.h"
#include "../net/tsw_clock.h"
#include "../net/tsw_http_client.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CLIENT_TIMEOUT_MS 5000
#define CLIENT_MAX_NODES  4096
#define FOLLOW_POLL_MS    500

typedef struct {
    uint16_t port;
    char     token[TSW_CONTROL_TOKEN_HEX + 1];
    char     state_dir[4096];
} daemon_link;

/* Reads tswarmd.port and the token. @return 0, or -1 when no daemon has run with this state dir. */
static int find_daemon(const char *state_dir, daemon_link *daemon) {
    const char *home = getenv("HOME");
    if (state_dir) snprintf(daemon->state_dir, sizeof daemon->state_dir, "%s", state_dir);
    else snprintf(daemon->state_dir, sizeof daemon->state_dir, "%s/.tensorswarm", home ? home : ".");
    char path[4200], text[16] = { 0 };
    snprintf(path, sizeof path, "%s/tswarmd.port", daemon->state_dir);
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    ssize_t got = fd >= 0 ? read(fd, text, sizeof text - 1) : -1;
    if (fd >= 0) close(fd);
    long port = got > 0 ? strtol(text, NULL, 10) : 0;
    if (port <= 0 || port > 65535) return -1;
    daemon->port = (uint16_t)port;
    snprintf(path, sizeof path, "%s/token", daemon->state_dir);
    return tsw_control_token_load_or_create(path, daemon->token);
}

/* One API call. @return the HTTP status (0 when the daemon is unreachable); response holds the body. */
static int call(const daemon_link *daemon, const char *method, const char *path, const char *body, tsw_byte_buffer *response) {
    char headers[256];
    snprintf(headers, sizeof headers, "Authorization: Bearer %s\r\n%s", daemon->token,
             body ? "Content-Type: application/json\r\n" : "");
    int status = 0;
    response->length = 0;
    if (tsw_http_request("127.0.0.1", daemon->port, method, path, headers, body, CLIENT_TIMEOUT_MS, &status, response) != 0) return 0;
    return status;
}

static int parse(const tsw_byte_buffer *bytes, tsw_json_document *document) {
    return tsw_json_parse(bytes->bytes, bytes->length, document) == 0 && document->nodes[0].type == TSW_JSON_OBJECT ? 0 : -1;
}

static void text_field(const tsw_json_document *document, long object, const char *key, char *out, size_t capacity) {
    long node = object >= 0 ? tsw_json_object_find(document, (size_t)object, key) : -1;
    if (node < 0 || tsw_json_string_copy(document, node, out, capacity) < 0) snprintf(out, capacity, "%s", "");
}

static uint64_t number_field(const tsw_json_document *document, long object, const char *key) {
    uint64_t value = 0;
    long node = object >= 0 ? tsw_json_object_find(document, (size_t)object, key) : -1;
    if (node >= 0) tsw_json_unsigned(document, node, &value);
    return value;
}

static void print_job(const tsw_json_document *document, long job) {
    char state[32], name[256], licence[256], error[256];
    text_field(document, job, "state", state, sizeof state);
    text_field(document, job, "name", name, sizeof name);
    text_field(document, job, "licence", licence, sizeof licence);
    text_field(document, job, "error", error, sizeof error);
    printf("%llu %s %s %llu/%llu bytes%s%s%s%s\n", (unsigned long long)number_field(document, job, "id"), state, name,
           (unsigned long long)number_field(document, job, "done"), (unsigned long long)number_field(document, job, "total"),
           licence[0] ? " licence " : "", licence, error[0] ? " error: " : "", error);
}

static int print_reply(int status, const tsw_byte_buffer *response) {
    if (status == 0) {
        fprintf(stderr, "tswarm: tswarmd is not answering\n");
        return 1;
    }
    fwrite(response->bytes, 1, response->length, stdout);
    printf("\n");
    return status < 300 ? 0 : 1;
}

static int list_downloads(const daemon_link *daemon, tsw_byte_buffer *response, tsw_json_document *document) {
    int status = call(daemon, "GET", "/api/downloads", NULL, response);
    if (status != 200 || parse(response, document) != 0) return print_reply(status, response);
    long list = tsw_json_object_find(document, 0, "downloads");
    for (size_t i = 0; list >= 0 && i < document->nodes[list].child_count; i++) print_job(document, tsw_json_child(document, (size_t)list, i));
    return 0;
}

/* {"link": "<link>"} with the link escaped. */
static int add_body(const char *link, tsw_byte_buffer *body) {
    tsw_json_writer writer;
    tsw_json_writer_init(&writer, body);
    tsw_json_begin_object(&writer);
    tsw_json_key(&writer, "link");
    tsw_json_string(&writer, link);
    tsw_json_end(&writer);
    tsw_byte_buffer_append(body, "", 1);
    return tsw_json_writer_status(&writer);
}

static int run_daemon_subcommand(const daemon_link *daemon, int argc, char **argv, tsw_byte_buffer *response, tsw_json_document *document) {
    const char *verb = argv[2];
    char path[128];
    if (strcmp(verb, "url") == 0) {
        printf("http://127.0.0.1:%u/#token=%s\n", daemon->port, daemon->token);
        return 0;
    }
    if (strcmp(verb, "status") == 0) return print_reply(call(daemon, "GET", "/api/status", NULL, response), response);
    if (strcmp(verb, "ls") == 0) return list_downloads(daemon, response, document);
    if (argc < 4) return 2;
    if (strcmp(verb, "add") == 0) {
        tsw_byte_buffer body;
        tsw_byte_buffer_init(&body);
        int status = add_body(argv[3], &body) == 0 ? call(daemon, "POST", "/api/downloads", (const char *)body.bytes, response) : 400;
        tsw_byte_buffer_free(&body);
        return print_reply(status, response);
    }
    static const char *const actions[] = { "accept", "pause", "resume", "remove" };
    for (size_t i = 0; i < sizeof actions / sizeof actions[0]; i++) {
        if (strcmp(verb, actions[i]) != 0) continue;
        char *end = NULL;
        unsigned long id = strtoul(argv[3], &end, 10);
        if (!end || *end || id == 0 || id > UINT32_MAX) return 2;
        snprintf(path, sizeof path, "/api/downloads/%lu/%s", id, actions[i]);
        return print_reply(call(daemon, "POST", path, "{}", response), response);
    }
    return 2;
}

static const char *state_dir_option(int argc, char **argv) {
    for (int i = 2; i + 1 < argc; i++)
        if (strcmp(argv[i], "--state-dir") == 0) return argv[i + 1];
    return NULL;
}

int tswarm_daemon_command(int argc, char **argv) {
    daemon_link daemon;
    if (argc < 3) {
        fprintf(stderr, "usage: tswarm daemon url | status | ls | add <link> | accept | pause | resume | remove <id> [--state-dir DIR]\n");
        return 2;
    }
    if (find_daemon(state_dir_option(argc, argv), &daemon) != 0) {
        fprintf(stderr, "tswarm: no tswarmd for this state dir (start tswarmd)\n");
        return 1;
    }
    tsw_byte_buffer response;
    tsw_byte_buffer_init(&response);
    tsw_json_node *nodes = malloc(CLIENT_MAX_NODES * sizeof *nodes);
    tsw_json_document document = { nodes, CLIENT_MAX_NODES, 0 };
    int result = nodes ? run_daemon_subcommand(&daemon, argc, argv, &response, &document) : 1;
    if (result == 2) fprintf(stderr, "usage: tswarm daemon url | status | ls | add <link> | accept | pause | resume | remove <id>\n");
    free(nodes);
    tsw_byte_buffer_free(&response);
    return result;
}

/* The job with id in a /api/downloads reply, or -1. */
static long find_job(const tsw_json_document *document, uint64_t id) {
    long list = tsw_json_object_find(document, 0, "downloads");
    for (size_t i = 0; list >= 0 && i < document->nodes[list].child_count; i++) {
        long job = tsw_json_child(document, (size_t)list, i);
        if (number_field(document, job, "id") == id) return job;
    }
    return -1;
}

/* Polls until done or failed; accepts after printing the licence (the user asked for this download). */
static int follow(const daemon_link *daemon, uint64_t id, tsw_byte_buffer *response, tsw_json_document *document) {
    char last_state[32] = "", path[128];
    for (uint64_t last_done = UINT64_MAX;; tsw_clock_sleep_ms(FOLLOW_POLL_MS)) {
        if (call(daemon, "GET", "/api/downloads", NULL, response) != 200 || parse(response, document) != 0) {
            fprintf(stderr, "tswarm: lost tswarmd\n");
            return 1;
        }
        long job = find_job(document, id);
        if (job < 0) {
            fprintf(stderr, "tswarm: the download was removed\n");
            return 1;
        }
        char state[32], licence[256], output[4096], error[256];
        text_field(document, job, "state", state, sizeof state);
        uint64_t done = number_field(document, job, "done"), total = number_field(document, job, "total");
        if (strcmp(state, last_state) != 0 || done != last_done) print_job(document, job);
        snprintf(last_state, sizeof last_state, "%s", state);
        last_done = done;
        if (strcmp(state, "awaiting-accept") == 0) {
            text_field(document, job, "licence", licence, sizeof licence);
            printf("licence %s; %llu files, %llu bytes\n", licence, (unsigned long long)number_field(document, job, "files"),
                   (unsigned long long)total);
            snprintf(path, sizeof path, "/api/downloads/%llu/accept", (unsigned long long)id);
            if (call(daemon, "POST", path, "{}", response) != 200) return print_reply(409, response);
        }
        if (strcmp(state, "done") == 0) {
            text_field(document, job, "output", output, sizeof output);
            printf("verified: in %s\n", output);
            return 0;
        }
        if (strcmp(state, "failed") == 0) {
            text_field(document, job, "error", error, sizeof error);
            fprintf(stderr, "tswarm: %s\n", error[0] ? error : "download failed");
            return 1;
        }
        fflush(stdout);
    }
}

int tswarm_daemon_get_command(int argc, char **argv) {
    daemon_link daemon;
    for (int i = 3; i < argc; i++)
        if (strcmp(argv[i], "--state-dir") == 0 && i + 1 < argc) i++;
        else {
            fprintf(stderr, "tswarm: with tswarmd, get takes only <link> [--state-dir DIR]; use -o PATH to download without it\n");
            return 2;
        }
    if (find_daemon(state_dir_option(argc, argv), &daemon) != 0) {
        fprintf(stderr, "tswarm: no -o given and no tswarmd running (start tswarmd, or give -o PATH)\n");
        return 2;
    }
    tsw_byte_buffer response, body;
    tsw_byte_buffer_init(&response);
    tsw_byte_buffer_init(&body);
    tsw_json_node *nodes = malloc(CLIENT_MAX_NODES * sizeof *nodes);
    tsw_json_document document = { nodes, CLIENT_MAX_NODES, 0 };
    int result = 1;
    int status = nodes && add_body(argv[2], &body) == 0 ? call(&daemon, "POST", "/api/downloads", (const char *)body.bytes, &response) : 0;
    if (status == 201 && parse(&response, &document) == 0) {
        uint64_t id = number_field(&document, 0, "id");
        printf("tswarmd: download %llu added\n", (unsigned long long)id);
        result = follow(&daemon, id, &response, &document);
    } else {
        print_reply(status, &response);
    }
    free(nodes);
    tsw_byte_buffer_free(&body);
    tsw_byte_buffer_free(&response);
    return result;
}
