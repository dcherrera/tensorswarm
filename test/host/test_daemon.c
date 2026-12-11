/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file test_daemon.c
 * @brief Unit tests of tswarmd without a server: the download state machine driven by stand-in children (forked by the
 *        test, fed lines through a pipe), the API routes and their refusals, settings validation, safe output names,
 *        and the jobs / settings files surviving a reload.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_test_check.h"
#include "../../src/daemon/tswarmd_api.h"
#include "../../src/daemon/tswarmd_jobs.h"
#include "../../src/daemon/tswarmd_seeding.h"
#include "../../src/daemon/tswarmd_store.h"
#include "../../src/hash/tsw_hex.h"
#include "../../src/record/tsw_record_cache.h"

#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define SHA_LINK  "tswarm:f/00000000000000000000000000000000000000000000000000000000000000aa?s=100"
#define MODEL_LINK "tswarm:m/00000000000000000000000000000000000000000000000000000000000000bb?p=10.0.0.1:6881"

/* Stand-in children: each spawn forks a child that waits to be signalled; the test writes its "output". */
typedef struct {
    pid_t pids[8];
    int   writers[8];      /* write ends: what the "child" prints */
    char  argv[8][512];    /* the arguments each spawn was given, space-joined */
    int   count;
} fake_children;

static pid_t fake_spawn(void *context, char *const argv[], int *output_fd) {
    fake_children *children = context;
    if (children->count >= 8) return -1;
    int pipe_fds[2];
    if (pipe(pipe_fds) != 0) return -1;
    pid_t pid = fork();
    if (pid == 0) {
        close(pipe_fds[0]);
        pause();               /* until the test or the daemon (SIGTERM) ends it */
        _exit(0);
    }
    fcntl(pipe_fds[0], F_SETFL, O_NONBLOCK);
    int slot = children->count++;
    children->pids[slot] = pid;
    children->writers[slot] = pipe_fds[1];
    children->argv[slot][0] = '\0';
    for (int i = 0; argv[i]; i++) {
        strncat(children->argv[slot], argv[i], sizeof children->argv[slot] - strlen(children->argv[slot]) - 2);
        strcat(children->argv[slot], " ");
    }
    *output_fd = pipe_fds[0];
    return pid;
}

static void say(fake_children *children, int slot, const char *lines) {
    TSW_CHECK(write(children->writers[slot], lines, strlen(lines)) == (ssize_t)strlen(lines));
}

/* Ends a stand-in with an exit status (or by the signal the daemon sent) and hands the status to the daemon. */
static void finish(tswarmd *daemon, fake_children *children, int slot, int exit_code) {
    pid_t pid = children->pids[slot];
    tswarmd_child *child = NULL;
    for (int i = 0; i < TSWARMD_MAX_JOBS; i++)
        if (daemon->jobs[i].id && daemon->jobs[i].child.pid == pid) child = &daemon->jobs[i].child;
    if (daemon->seeding.child.pid == pid) child = &daemon->seeding.child;
    while (child && child->output_fd >= 0 && tswarmd_child_read(daemon, child) == 1) {}
    if (pid > 0) kill(pid, SIGKILL);   /* our own stand-in */
    int status;
    waitpid(pid, &status, 0);
    close(children->writers[slot]);
    if (child && child->output_fd >= 0) {
        close(child->output_fd);
        child->output_fd = -1;
    }
    tswarmd_child_exited(daemon, pid, exit_code >= 0 ? exit_code << 8 : status);
}

static void setup(tswarmd *daemon, tswarmd_job *jobs, fake_children *children, const char *work) {
    memset(daemon, 0, sizeof *daemon);
    memset(jobs, 0, TSWARMD_MAX_JOBS * sizeof *jobs);
    memset(children, 0, sizeof *children);
    for (int i = 0; i < TSWARMD_MAX_JOBS; i++) jobs[i].child.output_fd = -1;
    daemon->jobs = jobs;
    daemon->seeding.child.output_fd = -1;
    daemon->spawn = fake_spawn;
    daemon->spawn_context = children;
    tswarmd_settings_default(&daemon->settings);
    snprintf(daemon->state_dir, sizeof daemon->state_dir, "%s/test_daemon_work", work);
    snprintf(daemon->downloads_dir, sizeof daemon->downloads_dir, "%s/test_daemon_work/dl", work);
    snprintf(daemon->tswarm_path, sizeof daemon->tswarm_path, "/bin/false");
    mkdir(daemon->state_dir, 0700);
}

static void test_file_job(const char *work) {
    static tswarmd_job jobs[TSWARMD_MAX_JOBS];
    tswarmd daemon;
    fake_children children;
    setup(&daemon, jobs, &children, work);
    char error[256];
    tswarmd_job *job = tswarmd_job_add(&daemon, SHA_LINK, error, sizeof error);
    TSW_CHECK(job && job->state == TSWARMD_QUEUED && job->total == 100 && !job->is_model);
    TSW_CHECK(job && strstr(job->output, "/dl/0000000000000000") != NULL);
    tswarmd_jobs_start_work(&daemon, 1000);
    TSW_CHECK(job->state == TSWARMD_DOWNLOADING && children.count == 1);
    TSW_CHECK(strstr(children.argv[0], " get " SHA_LINK " -o ") && strstr(children.argv[0], " --progress --no-seed "));
    say(&children, 0, "progress 40 100\nprogress 70 1");     /* the second line is incomplete (and invalid) */
    TSW_CHECK(tswarmd_child_read(&daemon, &job->child) == 1 && job->done == 40);
    say(&children, 0, "00\ntswarm: peer x dropped\n");
    tswarmd_child_read(&daemon, &job->child);
    TSW_CHECK(job->done == 70 && strcmp(job->error, "peer x dropped") == 0);
    finish(&daemon, &children, 0, 0);
    TSW_CHECK(job->state == TSWARMD_DONE && job->done == 100 && job->error[0] == '\0' && daemon.seeding.dirty);
    tswarmd_seeding_update(&daemon, 2000);
    TSW_CHECK(children.count == 2 && daemon.seeding.child.pid > 0);
    TSW_CHECK(strstr(children.argv[1], " seed ") && strstr(children.argv[1], " --file ") && strstr(children.argv[1], " --listen 6881 "));
    tswarmd_seeding_line(&daemon, "seeding 1 files on port 6881");
    TSW_CHECK(daemon.seeding.files == 1 && daemon.seeding.port == 6881);
    TSW_CHECK(tswarmd_job_remove(&daemon, job) == 0 && daemon.seeding.dirty);
    tswarmd_seeding_update(&daemon, 3000);                   /* the served set changed: the seeder is stopped */
    TSW_CHECK(daemon.seeding.child.stop_requested);
    finish(&daemon, &children, 1, -1);
    tswarmd_seeding_update(&daemon, 4000);                   /* nothing left to serve: not restarted */
    TSW_CHECK(daemon.seeding.child.pid == 0 && children.count == 2);
}

static void test_model_job(const char *work) {
    static tswarmd_job jobs[TSWARMD_MAX_JOBS];
    tswarmd daemon;
    fake_children children;
    setup(&daemon, jobs, &children, work);
    char error[256];
    tswarmd_job *job = tswarmd_job_add(&daemon, MODEL_LINK, error, sizeof error);
    TSW_CHECK(job && job->is_model && job->state == TSWARMD_RESOLVING);
    TSW_CHECK(tswarmd_job_accept(&daemon, job) == -1);       /* nothing to accept yet */
    tswarmd_jobs_start_work(&daemon, 1000);
    TSW_CHECK(children.count == 1 && strstr(children.argv[0], " --resolve-only --save-manifest "));
    say(&children, 0, "manifest bb\nname org/Model 1\nlicence Apache-2.0 (file LICENSE)\nfile a 10\nfile b 20\ntotal 30\n");
    FILE *manifest = fopen(job->manifest_path, "w");        /* what --save-manifest leaves */
    TSW_CHECK(manifest != NULL);
    if (manifest) fclose(manifest);
    finish(&daemon, &children, 0, 0);
    TSW_CHECK(job->state == TSWARMD_AWAITING_ACCEPT && job->file_count == 2 && job->total == 30);
    TSW_CHECK(strcmp(job->licence, "Apache-2.0 (file LICENSE)") == 0 && strcmp(job->name, "org/Model 1") == 0);
    TSW_CHECK(strstr(job->output, "/dl/org_Model_1") != NULL);
    tswarmd_jobs_start_work(&daemon, 1500);
    TSW_CHECK(children.count == 1);                          /* no download before the licence is accepted */
    TSW_CHECK(tswarmd_job_accept(&daemon, job) == 0 && job->state == TSWARMD_QUEUED);
    tswarmd_jobs_start_work(&daemon, 2000);
    TSW_CHECK(job->state == TSWARMD_DOWNLOADING && strstr(children.argv[1], " --manifest-file "));
    TSW_CHECK(tswarmd_job_pause(&daemon, job) == 0 && job->child.stop_requested);
    finish(&daemon, &children, 1, -1);                       /* ended by the daemon's SIGTERM */
    TSW_CHECK(job->state == TSWARMD_PAUSED);
    TSW_CHECK(tswarmd_job_pause(&daemon, job) == -1);
    TSW_CHECK(tswarmd_job_resume(&daemon, job) == 0 && job->state == TSWARMD_QUEUED);
    tswarmd_jobs_start_work(&daemon, 3000);
    finish(&daemon, &children, 2, 1);                        /* the download fails */
    TSW_CHECK(job->state == TSWARMD_FAILED && strcmp(job->error, "download failed") == 0);

    tswarmd_job *unlicensed = tswarmd_job_add(&daemon, MODEL_LINK, error, sizeof error);
    tswarmd_jobs_start_work(&daemon, 4000);
    say(&children, 3, "name x\nfile a 1\ntotal 1\n");
    manifest = fopen(unlicensed->manifest_path, "w");        /* the manifest is there; only the licence is missing */
    if (manifest) fclose(manifest);
    finish(&daemon, &children, 3, 0);
    TSW_CHECK(unlicensed->state == TSWARMD_FAILED && strstr(unlicensed->error, "no licence"));
}

static void test_add_refusals(const char *work) {
    static tswarmd_job jobs[TSWARMD_MAX_JOBS];
    tswarmd daemon;
    fake_children children;
    setup(&daemon, jobs, &children, work);
    char error[256];
    TSW_CHECK(tswarmd_job_add(&daemon, "http://example.com/x", error, sizeof error) == NULL);
    TSW_CHECK(tswarmd_job_add(&daemon, "tswarm:f/00000000000000000000000000000000000000000000000000000000000000aa", error, sizeof error) == NULL);
    TSW_CHECK(strstr(error, "size") != NULL);
    for (int i = 0; i < TSWARMD_MAX_JOBS; i++) TSW_CHECK(tswarmd_job_add(&daemon, SHA_LINK, error, sizeof error) != NULL);
    TSW_CHECK(tswarmd_job_add(&daemon, SHA_LINK, error, sizeof error) == NULL && strstr(error, "too many"));
    TSW_CHECK(strcmp(jobs[0].output, jobs[1].output) != 0);   /* same name, distinct outputs */
}

static void test_safe_name(void) {
    char out[128];
    tswarmd_safe_name("../../etc/passwd", out, sizeof out);
    TSW_CHECK(strchr(out, '/') == NULL && out[0] != '.');
    TSW_CHECK(tswarmd_safe_name("Qwen/Qwen3 0.6B", out, sizeof out) > 0 && strcmp(out, "Qwen_Qwen3_0.6B") == 0);
    TSW_CHECK(tswarmd_safe_name("...", out, sizeof out) == 0);
    TSW_CHECK(tswarmd_safe_name("$(rm -rf)`x`;|&", out, sizeof out) > 0 && strcmp(out, "rm_-rfx") == 0);
}

static int api(tswarmd *daemon, const char *method, const char *target, const char *body, tsw_byte_buffer *reply) {
    tsw_control_request request;
    memset(&request, 0, sizeof request);
    request.method = strcmp(method, "GET") == 0 ? TSW_CONTROL_GET : strcmp(method, "POST") == 0 ? TSW_CONTROL_POST : TSW_CONTROL_OPTIONS;
    snprintf(request.target, sizeof request.target, "%s", target);
    request.body = (const uint8_t *)body;
    request.content_length = body ? strlen(body) : 0;
    reply->length = 0;
    int status = tswarmd_api_handle(daemon, &request, reply);
    tsw_byte_buffer_append(reply, "", 1);
    return status;
}

static void test_api(const char *work) {
    static tswarmd_job jobs[TSWARMD_MAX_JOBS];
    tswarmd daemon;
    fake_children children;
    setup(&daemon, jobs, &children, work);
    tsw_byte_buffer reply;
    tsw_byte_buffer_init(&reply);
    TSW_CHECK(api(&daemon, "GET", "/api/status", NULL, &reply) == 200 && strstr((char *)reply.bytes, "\"version\":\"0.7\""));
    TSW_CHECK(api(&daemon, "POST", "/api/downloads", "{\"link\":\"" SHA_LINK "\"}", &reply) == 201);
    TSW_CHECK(strstr((char *)reply.bytes, "{\"id\":1,\"state\":\"queued\"") != NULL);
    TSW_CHECK(api(&daemon, "GET", "/api/downloads", NULL, &reply) == 200 && strstr((char *)reply.bytes, "\"total\":100"));
    TSW_CHECK(api(&daemon, "POST", "/api/downloads", "{\"link\":5}", &reply) == 400);
    TSW_CHECK(api(&daemon, "POST", "/api/downloads", "[1]", &reply) == 400);
    TSW_CHECK(api(&daemon, "POST", "/api/downloads", "{\"link\":\"" SHA_LINK, &reply) == 400);   /* truncated */
    TSW_CHECK(api(&daemon, "POST", "/api/downloads/1/accept", "{}", &reply) == 409);
    TSW_CHECK(api(&daemon, "POST", "/api/downloads/1/explode", "{}", &reply) == 404);
    TSW_CHECK(api(&daemon, "POST", "/api/downloads/99/pause", "{}", &reply) == 404);
    TSW_CHECK(api(&daemon, "POST", "/api/downloads/1x/pause", "{}", &reply) == 404);
    TSW_CHECK(api(&daemon, "POST", "/api/downloads/99999999999/pause", "{}", &reply) == 404);
    TSW_CHECK(api(&daemon, "POST", "/api/downloads/1/pause", "{}", &reply) == 200 && strstr((char *)reply.bytes, "\"paused\""));
    TSW_CHECK(api(&daemon, "GET", "/api/nope", NULL, &reply) == 404);
    TSW_CHECK(api(&daemon, "OPTIONS", "/api/status", NULL, &reply) == 405);
    TSW_CHECK(api(&daemon, "POST", "/api/settings", "{\"max_active\":3,\"seeding\":false}", &reply) == 200);
    TSW_CHECK(daemon.settings.max_active == 3 && !daemon.settings.seeding && daemon.seeding.dirty);
    TSW_CHECK(api(&daemon, "POST", "/api/settings", "{\"max_active\":4,\"listen_port\":80}", &reply) == 400);
    TSW_CHECK(daemon.settings.max_active == 3);                /* all or nothing */
    TSW_CHECK(api(&daemon, "POST", "/api/settings", "{\"max_active\":\"4\"}", &reply) == 400);
    TSW_CHECK(api(&daemon, "POST", "/api/settings", "{\"seeding\":1}", &reply) == 400);
    TSW_CHECK(api(&daemon, "POST", "/api/settings", "{\"exec\":true}", &reply) == 400);
    TSW_CHECK(api(&daemon, "POST", "/api/downloads/1/remove", "{}", &reply) == 200);
    TSW_CHECK(api(&daemon, "GET", "/api/downloads", NULL, &reply) == 200 && strcmp((char *)reply.bytes, "{\"downloads\":[]}") == 0);
    tsw_byte_buffer_free(&reply);
}

/* Privacy modes (spec §12): leech / web never start the seeder; children are told the mode. */
#define HELLO_SHA "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"   /* sha256("hello") */

/* GET /api/downloads/<id>/magnets: root from the link, else the seeder's record cache (only when it names the
 * download's sha256), magnet links as given; refused before the download is done. */
static void test_magnets(const char *work) {
    static tswarmd_job jobs[TSWARMD_MAX_JOBS];
    tswarmd daemon;
    fake_children children;
    setup(&daemon, jobs, &children, work);
    tsw_byte_buffer reply;
    tsw_byte_buffer_init(&reply);
    char error[256], expected[200], infohash_hex[65];
    tsw_file_record record;
    TSW_CHECK(tsw_hex_decode(HELLO_SHA, record.sha256, 32) == 0);
    memcpy(record.pieces_root, record.sha256, 32);   /* ≤ 16 KiB: root = sha256 */
    record.size = 5;
    uint8_t infohash[32];
    tsw_file_record_infohash_v2(&record, infohash);
    tsw_hex_encode(infohash, 32, infohash_hex);

    tswarmd_job *rooted = tswarmd_job_add(&daemon, "tswarm:f/" HELLO_SHA "?s=5&r=" HELLO_SHA, error, sizeof error);
    TSW_CHECK(rooted && api(&daemon, "GET", "/api/downloads/1/magnets", NULL, &reply) == 409);   /* not done yet */
    if (!rooted) return;
    rooted->state = TSWARMD_DONE;
    snprintf(expected, sizeof expected, "\"magnet:?xt=urn:btmh:1220%s&dn=%s&xl=5\"", infohash_hex, strrchr(rooted->output, '/') + 1);
    TSW_CHECK(api(&daemon, "GET", "/api/downloads/1/magnets", NULL, &reply) == 200 && strstr((char *)reply.bytes, expected));
    TSW_CHECK(strstr((char *)reply.bytes, "\"missing\":0") != NULL);

    tswarmd_job *bare = tswarmd_job_add(&daemon, "tswarm:f/" HELLO_SHA "?s=5", error, sizeof error);   /* no root */
    if (!bare) return;
    bare->state = TSWARMD_DONE;
    TSW_CHECK(api(&daemon, "GET", "/api/downloads/2/magnets", NULL, &reply) == 200 &&
              strcmp((char *)reply.bytes, "{\"magnets\":[],\"missing\":1}") == 0);
    char records[TSWARMD_MAX_PATH + 16];
    struct stat status;
    snprintf(records, sizeof records, "%s/records", daemon.state_dir);
    mkdir(daemon.downloads_dir, 0700);
    mkdir(records, 0700);
    FILE *file = fopen(bare->output, "w");
    TSW_CHECK(file && fputs("hello", file) >= 0 && fclose(file) == 0 && stat(bare->output, &status) == 0);
    tsw_file_record other = record;
    other.sha256[0] ^= 1;                                     /* a cached record of other bytes is not used */
    TSW_CHECK(tsw_record_cache_store(records, &status, &other, NULL, 0) == 0);
    TSW_CHECK(api(&daemon, "GET", "/api/downloads/2/magnets", NULL, &reply) == 200 && strstr((char *)reply.bytes, "\"missing\":1"));
    TSW_CHECK(tsw_record_cache_store(records, &status, &record, NULL, 0) == 0);
    TSW_CHECK(api(&daemon, "GET", "/api/downloads/2/magnets", NULL, &reply) == 200 && strstr((char *)reply.bytes, infohash_hex));

    char magnet_link[200];
    snprintf(magnet_link, sizeof magnet_link, "magnet:?xt=urn:btmh:1220%s&xl=5", infohash_hex);
    tswarmd_job *magnet = tswarmd_job_add(&daemon, magnet_link, error, sizeof error);
    if (!magnet) return;
    magnet->state = TSWARMD_DONE;
    TSW_CHECK(api(&daemon, "GET", "/api/downloads/3/magnets", NULL, &reply) == 200 && strstr((char *)reply.bytes, infohash_hex));
    TSW_CHECK(api(&daemon, "GET", "/api/downloads/3/other", NULL, &reply) == 404);
    TSW_CHECK(api(&daemon, "GET", "/api/downloads/77/magnets", NULL, &reply) == 404);
    unlink(bare->output);
    tsw_byte_buffer_free(&reply);
}

static void test_privacy_modes(const char *work) {
    static tswarmd_job jobs[TSWARMD_MAX_JOBS];
    tswarmd daemon;
    fake_children children;
    setup(&daemon, jobs, &children, work);
    tsw_byte_buffer reply;
    tsw_byte_buffer_init(&reply);
    TSW_CHECK(api(&daemon, "GET", "/api/settings", NULL, &reply) == 200 && strstr((char *)reply.bytes, "\"mode\":\"seed\""));
    TSW_CHECK(api(&daemon, "POST", "/api/settings", "{\"mode\":\"tor\"}", &reply) == 400);
    TSW_CHECK(api(&daemon, "POST", "/api/settings", "{\"mode\":2}", &reply) == 400);
    TSW_CHECK(api(&daemon, "POST", "/api/settings", "{\"mode\":\"leech\"}", &reply) == 200);
    TSW_CHECK(daemon.settings.mode == TSWARMD_MODE_LEECH);
    TSW_CHECK(api(&daemon, "GET", "/api/status", NULL, &reply) == 200 && strstr((char *)reply.bytes, "\"enabled\":false"));
    char error[256];
    tswarmd_job *job = tswarmd_job_add(&daemon, SHA_LINK, error, sizeof error);
    tswarmd_jobs_start_work(&daemon, 1000);
    TSW_CHECK(children.count == 1 && strstr(children.argv[0], " --mode leech"));
    finish(&daemon, &children, 0, 0);
    TSW_CHECK(job->state == TSWARMD_DONE);
    tswarmd_seeding_update(&daemon, 2000);
    TSW_CHECK(children.count == 1 && daemon.seeding.child.pid == 0);   /* leech: never seeds */
    TSW_CHECK(api(&daemon, "POST", "/api/settings", "{\"mode\":\"web\"}", &reply) == 200);
    tswarmd_job_add(&daemon, MODEL_LINK, error, sizeof error);
    tswarmd_jobs_start_work(&daemon, 3000);
    TSW_CHECK(children.count == 2 && strstr(children.argv[1], " --mode web"));
    tswarmd_seeding_update(&daemon, 4000);
    TSW_CHECK(daemon.seeding.child.pid == 0);
    finish(&daemon, &children, 1, 1);
    TSW_CHECK(api(&daemon, "POST", "/api/settings", "{\"mode\":\"seed\"}", &reply) == 200);
    daemon.seeding.dirty = 1;
    tswarmd_seeding_update(&daemon, 5000);
    TSW_CHECK(children.count == 3 && daemon.seeding.child.pid > 0 && !strstr(children.argv[2], "--mode"));
    finish(&daemon, &children, 2, -1);
    tsw_byte_buffer_free(&reply);
}

static void test_store(const char *work) {
    static tswarmd_job jobs[TSWARMD_MAX_JOBS];
    tswarmd daemon;
    fake_children children;
    setup(&daemon, jobs, &children, work);
    daemon.persist = 1;
    char error[256];
    tswarmd_job *job = tswarmd_job_add(&daemon, SHA_LINK, error, sizeof error);
    snprintf(job->name, sizeof job->name, "with \"quotes\" and \\");
    job->state = TSWARMD_DOWNLOADING;
    job->done = 50;
    daemon.settings.upload_rate = 123456;
    daemon.settings.notice_acknowledged = 1;
    daemon.settings.mode = TSWARMD_MODE_WEB;
    tswarmd_store_save_jobs(&daemon);
    tswarmd_store_save_settings(&daemon);
    char path[TSWARMD_MAX_PATH + 32];
    snprintf(path, sizeof path, "%s/daemon_jobs.json", daemon.state_dir);
    struct stat status;
    TSW_CHECK(stat(path, &status) == 0 && (status.st_mode & 0777) == 0600);

    static tswarmd_job loaded_jobs[TSWARMD_MAX_JOBS];
    tswarmd loaded;
    setup(&loaded, loaded_jobs, &children, work);
    TSW_CHECK(tswarmd_store_load(&loaded) == 0);
    TSW_CHECK(loaded_jobs[0].id == 1 && loaded_jobs[0].state == TSWARMD_QUEUED && loaded_jobs[0].done == 50);
    TSW_CHECK(strcmp(loaded_jobs[0].name, "with \"quotes\" and \\") == 0 && strcmp(loaded_jobs[0].link, SHA_LINK) == 0);
    TSW_CHECK(loaded.settings.upload_rate == 123456 && loaded.settings.notice_acknowledged && loaded.next_id == 1);
    TSW_CHECK(loaded.settings.mode == TSWARMD_MODE_WEB);

    FILE *file = fopen(path, "w");                             /* a corrupted file is refused, not half-loaded */
    fputs("{\"v\":1,\"jobs\":[{\"id\":1,\"state\":99}]", file);
    fclose(file);
    setup(&loaded, loaded_jobs, &children, work);
    TSW_CHECK(tswarmd_store_load(&loaded) != 0 && loaded_jobs[0].id == 0);
    file = fopen(path, "w");
    fputs("{\"v\":1,\"jobs\":[{\"id\":1,\"state\":99}]}", file);
    fclose(file);
    setup(&loaded, loaded_jobs, &children, work);
    tswarmd_store_load(&loaded);
    TSW_CHECK(loaded_jobs[0].id == 0);                         /* bad entry skipped */
    unlink(path);
}

int main(int argc, char **argv) {
    const char *work = argc > 1 ? argv[1] : "build";
    signal(SIGPIPE, SIG_IGN);
    test_file_job(work);
    test_model_job(work);
    test_privacy_modes(work);
    test_add_refusals(work);
    test_safe_name();
    test_api(work);
    test_magnets(work);
    test_store(work);
    return TSW_TEST_REPORT("test_daemon");
}
