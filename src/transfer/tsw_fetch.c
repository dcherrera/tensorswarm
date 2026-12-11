/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_fetch.c
 * @brief Implementation of a verified single-file fetch from peers and web seeds (spec §6, Phase 1).
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_fetch.h"
#include "tsw_fetch_resume.h"
#include "tsw_peer_source.h"
#include "tsw_root_blacklist.h"
#include "tsw_webseed_source.h"
#include "../hash/tsw_merkle.h"
#include "../hash/tsw_sha256.h"
#include "../record/tsw_file_record.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define FETCH_WINDOW_PIECES 64u
#define FETCH_MAX_SOURCES   32
#define FETCH_CHOKED_MAX_MS (10 * 60 * 1000)   /* a peer that keeps us choked this long is dropped */
#define PIECE_TODO          0
#define PIECE_IN_FLIGHT     1
#define PIECE_DONE          2

typedef struct {
    const tsw_fetch_request *request;
    tsw_fetch_report        *report;
    int                      part_fd;
    uint64_t                 piece_count;
    int                      verify_pieces;     /* piece layer (or, for one piece, the root) is trusted */
    uint8_t                  root[32];
    uint8_t                 *piece_layer;       /* NULL for a file of one piece */
    uint8_t                 *piece_state;
    uint8_t                 *resume_done;
    uint64_t                 hash_cursor;
    int                      live_workers;
    int                      disk_error;
    char                     part_path[4096];
    char                     state_path[4096];
    tsw_rate_limiter         download_limiter;
    tsw_peer_pool            pex_pool;
    tsw_peer_source_options  peer_options;
    uint8_t                  key[20];
    tsw_peer_source         *peers;             /* FETCH_MAX_SOURCES slots; peer_count used */
    int                      peer_count;
    struct fetch_worker     *workers;           /* 3 * FETCH_MAX_SOURCES slots */
    pthread_t               *threads;
    int                      threads_started;
    pthread_mutex_t          lock;
    pthread_cond_t           changed;
} fetch_job;

typedef struct fetch_worker {
    fetch_job       *job;
    tsw_peer_source *peer;     /* NULL for a web seed */
    const char      *url;
    const char      *label;
} fetch_worker;

static size_t piece_bytes(const fetch_job *job, uint64_t piece) {
    uint64_t offset = piece * TSW_CANONICAL_PIECE_LENGTH;
    uint64_t left = job->request->size - offset;
    return (size_t)(left < TSW_CANONICAL_PIECE_LENGTH ? left : TSW_CANONICAL_PIECE_LENGTH);
}

static int piece_is_valid(const fetch_job *job, uint64_t piece, const uint8_t *data, size_t length) {
    uint8_t hash[32];
    if (!job->verify_pieces) return 1;
    if (job->piece_count == 1) return tsw_merkle_root_of_small_file(data, length, hash) == 0 && memcmp(hash, job->root, 32) == 0;
    return tsw_merkle_piece_hash(data, length, TSW_CANONICAL_PIECE_LENGTH, hash) == 0 &&
           memcmp(hash, job->piece_layer + piece * 32, 32) == 0;
}

static int source_has_piece(const fetch_worker *worker, uint64_t piece) {
    if (!worker->peer) return 1;
    return (worker->peer->bitfield[piece / 8] & (0x80 >> (piece % 8))) != 0;
}

/* Under the lock: claims the lowest wanted piece in the window. Returns the piece, -1 to wait, -2 nothing left. */
static long claim_piece(fetch_job *job, const fetch_worker *worker) {
    uint64_t window_end = job->hash_cursor + FETCH_WINDOW_PIECES;
    int any_left = 0;
    for (uint64_t piece = job->hash_cursor; piece < job->piece_count; piece++) {
        if (job->piece_state[piece] == PIECE_IN_FLIGHT) any_left = 1;   /* may come back if its source fails */
        if (job->piece_state[piece] != PIECE_TODO || !source_has_piece(worker, piece)) continue;
        any_left = 1;
        if (piece >= window_end) break;
        job->piece_state[piece] = PIECE_IN_FLIGHT;
        return (long)piece;
    }
    return any_left ? -1 : -2;
}

static void worker_leave(fetch_job *job, long piece, int dropped) {
    pthread_mutex_lock(&job->lock);
    if (piece >= 0) job->piece_state[piece] = PIECE_TODO;
    if (dropped) job->report->sources_dropped++;
    job->live_workers--;
    pthread_cond_broadcast(&job->changed);
    pthread_mutex_unlock(&job->lock);
}

/* @return 0, -1 failed, -3 the peer choked us (the piece goes back to the queue). */
static int fetch_from_source(const fetch_worker *worker, uint64_t piece, uint8_t *buffer, size_t length) {
    if (worker->peer) {
        int result = tsw_peer_source_fetch_piece(worker->peer, (uint32_t)piece, buffer, length);
        return result == 0 || result == -3 ? result : -1;
    }
    const char *protocols = worker->job->request->web_protocols ? worker->job->request->web_protocols
                                                               : TSW_WEBSEED_DEFAULT_PROTOCOLS;
    int result = tsw_webseed_fetch_range(worker->url, protocols, piece * TSW_CANONICAL_PIECE_LENGTH, length, buffer);
    if (result == 0) tsw_rate_limiter_take(&worker->job->download_limiter, length);
    return result;
}

static void return_piece(fetch_job *job, long piece) {
    pthread_mutex_lock(&job->lock);
    job->piece_state[piece] = PIECE_TODO;
    pthread_cond_broadcast(&job->changed);
    pthread_mutex_unlock(&job->lock);
}

/* A choked peer's worker waits here for an unchoke. @return 0 unchoked, -1 give up (error, timeout, job over). */
static int wait_while_choked(const fetch_worker *worker) {
    fetch_job *job = worker->job;
    for (int64_t waited = 0; waited < FETCH_CHOKED_MAX_MS; waited += 1000) {
        pthread_mutex_lock(&job->lock);
        int over = job->disk_error || job->hash_cursor >= job->piece_count;
        pthread_mutex_unlock(&job->lock);
        if (over) return -1;
        int state = tsw_peer_source_wait_unchoked(worker->peer, 1000);
        if (state <= 0) return state;
    }
    fprintf(stderr, "tswarm: peer %s kept us choked; dropped\n", worker->label);
    return -1;
}

static void record_piece_done(fetch_job *job, const fetch_worker *worker, uint64_t piece, size_t length) {
    pthread_mutex_lock(&job->lock);
    job->piece_state[piece] = PIECE_DONE;
    job->resume_done[piece] = 1;
    if (worker->peer) job->report->bytes_from_peers += length;
    else job->report->bytes_from_web += length;
    if (job->verify_pieces)
        tsw_fetch_resume_save(job->state_path, job->request->sha256, job->request->size, job->resume_done, job->piece_count);
    pthread_cond_broadcast(&job->changed);
    pthread_mutex_unlock(&job->lock);
}

static void *worker_thread(void *argument) {
    fetch_worker *worker = argument;
    fetch_job *job = worker->job;
    uint8_t *buffer = malloc(TSW_CANONICAL_PIECE_LENGTH);
    for (long piece = -1; buffer;) {
        if (worker->peer && !worker->peer->unchoked && wait_while_choked(worker) != 0) {
            worker_leave(job, -1, 0);
            free(buffer);
            return NULL;
        }
        pthread_mutex_lock(&job->lock);
        while ((piece = claim_piece(job, worker)) == -1 && !job->disk_error) pthread_cond_wait(&job->changed, &job->lock);
        pthread_mutex_unlock(&job->lock);
        if (piece < 0 || job->disk_error) {
            worker_leave(job, piece, 0);
            free(buffer);
            return NULL;
        }
        size_t length = piece_bytes(job, (uint64_t)piece);
        int dropped = 0, fetched = fetch_from_source(worker, (uint64_t)piece, buffer, length);
        if (fetched == -3) {
            return_piece(job, piece);
            continue;
        }
        if (fetched != 0) {
            fprintf(stderr, "tswarm: source %s stopped responding; dropped\n", worker->label);
        } else if (!piece_is_valid(job, (uint64_t)piece, buffer, length)) {
            fprintf(stderr, "tswarm: piece %ld from %s failed verification; source dropped, nothing written\n",
                    piece, worker->label);
            dropped = 1;
        } else if (pwrite(job->part_fd, buffer, length, (off_t)((uint64_t)piece * TSW_CANONICAL_PIECE_LENGTH)) != (ssize_t)length) {
            fprintf(stderr, "tswarm: cannot write %s\n", job->part_path);
            job->disk_error = 1;
        } else {
            record_piece_done(job, worker, (uint64_t)piece, length);
            continue;
        }
        worker_leave(job, piece, dropped);
        free(buffer);
        return NULL;
    }
    worker_leave(job, -1, 0);
    return NULL;
}

/* Main thread: hashes the contiguous verified prefix while workers fill the window. @return 0, or -1. */
static int hash_pieces_in_order(fetch_job *job, tsw_sha256_context *sha) {
    uint8_t *buffer = malloc(TSW_CANONICAL_PIECE_LENGTH);
    if (!buffer) return -1;
    while (job->hash_cursor < job->piece_count) {
        uint64_t piece = job->hash_cursor;
        pthread_mutex_lock(&job->lock);
        while (job->piece_state[piece] != PIECE_DONE && job->live_workers > 0 && !job->disk_error)
            pthread_cond_wait(&job->changed, &job->lock);
        int ready = job->piece_state[piece] == PIECE_DONE;
        pthread_mutex_unlock(&job->lock);
        if (!ready) {
            fprintf(stderr, "tswarm: no source left for piece %llu\n", (unsigned long long)piece);
            free(buffer);
            return -1;
        }
        size_t length = piece_bytes(job, piece);
        if (pread(job->part_fd, buffer, length, (off_t)(piece * TSW_CANONICAL_PIECE_LENGTH)) != (ssize_t)length) {
            free(buffer);
            return -1;
        }
        tsw_sha256_update(sha, buffer, length);
        if (job->request->verified_prefix &&
            job->request->verified_prefix(job->request->verified_prefix_context, buffer, length) != 0) {
            free(buffer);
            return -1;
        }
        pthread_mutex_lock(&job->lock);
        job->hash_cursor++;
        pthread_cond_broadcast(&job->changed);
        pthread_mutex_unlock(&job->lock);
        if (job->request->progress) {
            uint64_t verified = job->hash_cursor * TSW_CANONICAL_PIECE_LENGTH;
            job->request->progress(job->request->progress_context, verified < job->request->size ? verified : job->request->size,
                                   job->request->size);
        }
    }
    free(buffer);
    return 0;
}

typedef struct {
    tsw_peer_source                source;
    const char                    *endpoint;
    const uint8_t                 *key;
    uint64_t                       piece_count;
    const tsw_peer_source_options *options;
    int                            opened;
    int                            thread_started;
} peer_open_job;

static void *open_peer_thread(void *argument) {
    peer_open_job *job = argument;
    job->opened = tsw_peer_source_open(&job->source, job->endpoint, job->key, job->piece_count, job->options) == 0;
    if (!job->opened) tsw_peer_source_close(&job->source);
    return NULL;
}

/* Network of a peer for counting distinct holders: /24 (IPv4), /48 (IPv6), else the host name. */
static void peer_network(const char *endpoint, char *network, size_t capacity) {
    char host[256];
    uint16_t port;
    uint8_t ip[16];
    network[0] = 0;
    if (tsw_tcp_parse_endpoint(endpoint, host, sizeof host, &port) != 0) return;
    if (inet_pton(AF_INET, host, ip) == 1) snprintf(network, capacity, "%u.%u.%u", ip[0], ip[1], ip[2]);
    else if (inet_pton(AF_INET6, host, ip) == 1) snprintf(network, capacity, "%02x%02x:%02x%02x:%02x%02x", ip[0], ip[1], ip[2], ip[3], ip[4], ip[5]);
    else snprintf(network, capacity, "%s", host);
}

/* Distinct networks among opened peers that claim `root`. */
static int networks_claiming(const peer_open_job *jobs, int count, const uint8_t root[32]) {
    char seen[FETCH_MAX_SOURCES][256];
    int distinct = 0;
    for (int i = 0; i < count; i++) {
        if (!jobs[i].opened || memcmp(jobs[i].source.remote.record.pieces_root, root, 32) != 0) continue;
        char network[256];
        peer_network(jobs[i].endpoint, network, sizeof network);
        int known = 0;
        for (int s = 0; s < distinct && !known; s++) known = strcmp(seen[s], network) == 0;
        if (!known) snprintf(seen[distinct++], sizeof seen[0], "%s", network);
    }
    return distinct;
}

/* Claimed root (spec §6.2): skip blacklisted roots; the root held by the most distinct networks wins. */
static int choose_claimed_root(fetch_job *job, const peer_open_job *jobs, int count) {
    int best = -1, best_networks = 0;
    for (int i = 0; i < count; i++) {
        if (!jobs[i].opened) continue;
        const uint8_t *root = jobs[i].source.remote.record.pieces_root;
        if (job->request->bad_roots_path && tsw_root_blacklist_contains(job->request->bad_roots_path, root)) continue;
        int networks = networks_claiming(jobs, count, root);
        if (networks > best_networks) best = i, best_networks = networks;
    }
    if (best < 0) return -1;
    memcpy(job->root, jobs[best].source.remote.record.pieces_root, 32);
    job->report->root_was_claimed = 1;
    return 0;
}

/* Opens all peers at once (dead DHT peers cost one connect timeout, not one each); keeps those that agree. */
static int open_peers(fetch_job *job, tsw_peer_source *peers, int *peer_count) {
    const tsw_fetch_request *request = job->request;
    const uint8_t *key = job->key;
    int count = request->peer_count < FETCH_MAX_SOURCES ? request->peer_count : FETCH_MAX_SOURCES;
    peer_open_job *jobs = calloc((size_t)(count ? count : 1), sizeof *jobs);
    pthread_t *threads = calloc((size_t)(count ? count : 1), sizeof *threads);
    if (!jobs || !threads) {
        free(jobs);
        free(threads);
        return -1;
    }
    for (int i = 0; i < count; i++) {
        jobs[i] = (peer_open_job){ .endpoint = request->peer_endpoints[i], .key = key, .piece_count = job->piece_count,
                                   .options = &job->peer_options };
        tsw_peer_pool_add(&job->pex_pool, request->peer_endpoints[i], 1);
        jobs[i].thread_started = pthread_create(&threads[i], NULL, open_peer_thread, &jobs[i]) == 0;
        if (!jobs[i].thread_started) open_peer_thread(&jobs[i]);
    }
    for (int i = 0; i < count; i++) if (jobs[i].thread_started) pthread_join(threads[i], NULL);
    for (int i = 0; i < count; i++) {
        const tsw_file_record *remote = &jobs[i].source.remote.record;
        if (jobs[i].opened && !(jobs[i].source.remote.has_record && memcmp(remote->sha256, request->sha256, 32) == 0 &&
                                remote->size == request->size)) {
            fprintf(stderr, "tswarm: peer %s describes a different file; dropped\n", jobs[i].endpoint);
            tsw_peer_source_close(&jobs[i].source);
            jobs[i].opened = 0;
        }
    }
    if (!request->have_root) choose_claimed_root(job, jobs, count);
    *peer_count = 0;
    for (int i = 0; i < count; i++) {
        if (!jobs[i].opened) continue;
        if ((!request->have_root && !job->report->root_was_claimed) ||
            memcmp(jobs[i].source.remote.record.pieces_root, job->root, 32) != 0) {
            fprintf(stderr, "tswarm: peer %s describes a different file; dropped\n", jobs[i].endpoint);
            tsw_peer_source_close(&jobs[i].source);
            continue;
        }
        peers[(*peer_count)++] = jobs[i].source;
    }
    free(jobs);
    free(threads);
    return 0;
}

/* Gets the piece layer from a peer and checks it against the root. @return 0, or -1. */
static int load_piece_layer(fetch_job *job, tsw_peer_source *peers, int peer_count) {
    job->piece_layer = malloc((size_t)job->piece_count * 32);
    if (!job->piece_layer) return -1;
    for (int i = 0; i < peer_count; i++) {
        if (tsw_peer_source_fetch_piece_layer(&peers[i], job->root, job->piece_count, job->piece_layer) == 0 &&
            tsw_merkle_piece_layer_matches_root(job->piece_layer, job->piece_count, job->request->size,
                                                TSW_CANONICAL_PIECE_LENGTH, job->root)) return 0;
        fprintf(stderr, "tswarm: peer %s sent no valid piece layer\n", peers[i].endpoint);
    }
    return -1;
}

/* Claimed root: one piece from a web seed must match it before peers are trusted (spec §6.2).
 * @return 0 passed or not needed, -1 mismatch (root blacklisted), -2 the web seed could not be read. */
static int spot_check_claimed_root(fetch_job *job) {
    const tsw_fetch_request *request = job->request;
    if (!job->report->root_was_claimed || request->web_count == 0) return 0;
    uint64_t piece = job->piece_count > 1 ? job->piece_count / 2 : 0;
    size_t length = piece_bytes(job, piece);
    uint8_t *buffer = malloc(length);
    if (!buffer) return -2;
    const char *protocols = request->web_protocols ? request->web_protocols : TSW_WEBSEED_DEFAULT_PROTOCOLS;
    if (tsw_webseed_fetch_range(request->web_urls[0], protocols, piece * TSW_CANONICAL_PIECE_LENGTH, length, buffer) != 0) {
        free(buffer);
        fprintf(stderr, "tswarm: web seed unreadable; the peers' root is used without a spot check\n");
        return -2;
    }
    int ok = piece_is_valid(job, piece, buffer, length);
    free(buffer);
    if (!ok) {
        fprintf(stderr, "tswarm: the peers' root does not match the web seed (spot check); refusing it\n");
        if (request->bad_roots_path) tsw_root_blacklist_add(request->bad_roots_path, job->root);
    }
    return ok ? 0 : -1;
}

/* Re-verifies pieces an earlier run recorded. */
static void resume_earlier_pieces(fetch_job *job) {
    if (!job->verify_pieces) return;
    if (tsw_fetch_resume_load(job->state_path, job->request->sha256, job->request->size, job->resume_done, job->piece_count) <= 0) return;
    uint8_t *buffer = malloc(TSW_CANONICAL_PIECE_LENGTH);
    for (uint64_t piece = 0; buffer && piece < job->piece_count; piece++) {
        if (!job->resume_done[piece]) continue;
        size_t length = piece_bytes(job, piece);
        int valid = pread(job->part_fd, buffer, length, (off_t)(piece * TSW_CANONICAL_PIECE_LENGTH)) == (ssize_t)length &&
                    piece_is_valid(job, piece, buffer, length);
        job->resume_done[piece] = (uint8_t)valid;
        if (valid) {
            job->piece_state[piece] = PIECE_DONE;
            job->report->pieces_reused++;
        }
    }
    free(buffer);
}

/* Under no lock: starts one worker thread; the worker slot must already be filled. */
static void start_worker(fetch_job *job, fetch_worker *worker) {
    pthread_mutex_lock(&job->lock);
    job->live_workers++;
    pthread_mutex_unlock(&job->lock);
    if (pthread_create(&job->threads[job->threads_started], NULL, worker_thread, worker) == 0) job->threads_started++;
    else worker_leave(job, -1, 0);
}

static int start_workers(fetch_job *job) {
    int count = 0;
    for (int i = 0; i < job->peer_count; i++) {
        job->peers[i].download_limiter = &job->download_limiter;
        job->workers[count++] = (fetch_worker){ job, &job->peers[i], NULL, job->peers[i].endpoint };
    }
    int streams = job->request->web_streams > 0 ? job->request->web_streams : TSW_FETCH_DEFAULT_WEB_STREAMS;
    if (streams > TSW_FETCH_MAX_WEB_STREAMS) streams = TSW_FETCH_MAX_WEB_STREAMS;
    for (int i = 0; i < job->request->web_count; i++)
        for (int stream = 0; stream < streams && count < 2 * FETCH_MAX_SOURCES + job->peer_count; stream++)
            job->workers[count++] = (fetch_worker){ job, NULL, job->request->web_urls[i], job->request->web_urls[i] };
    for (int i = 0; i < count; i++) start_worker(job, &job->workers[i]);
    return count;
}

static int job_over(fetch_job *job) {
    pthread_mutex_lock(&job->lock);
    int over = job->disk_error || job->hash_cursor >= job->piece_count;
    pthread_mutex_unlock(&job->lock);
    return over;
}

/* Opens one peer learned by PEX (through relay, BEP 55, when it cannot be reached directly); keeps it only if it
 * describes this file with this root. @return 0 kept, -1. */
static int recruit_peer(fetch_job *job, const char *endpoint, const char *relay, int *worker_count) {
    tsw_peer_source *source = &job->peers[job->peer_count];
    if (tsw_peer_source_open_via(source, endpoint, relay[0] ? relay : NULL, job->key, job->piece_count, &job->peer_options) != 0) {
        tsw_peer_source_close(source);
        return -1;
    }
    const tsw_file_record *remote = &source->remote.record;
    if (!source->remote.has_record || remote->size != job->request->size || memcmp(remote->sha256, job->request->sha256, 32) != 0 ||
        memcmp(remote->pieces_root, job->root, 32) != 0) {
        fprintf(stderr, "tswarm: peer %s (from PEX) describes a different file; dropped\n", endpoint);
        tsw_peer_source_close(source);
        return -1;
    }
    if (source->through_relay) fprintf(stderr, "tswarm: peer %s from PEX added as a source (holepunch via %s)\n", endpoint, relay);
    else fprintf(stderr, "tswarm: peer %s from PEX added as a source\n", endpoint);
    source->download_limiter = &job->download_limiter;
    job->peer_count++;
    job->report->peers_from_pex++;
    fetch_worker *worker = &job->workers[(*worker_count)++];
    *worker = (fetch_worker){ job, source, NULL, source->endpoint };
    start_worker(job, worker);
    return 0;
}

typedef struct {
    fetch_job *job;
    int        worker_count;   /* worker slots in use */
} recruiter;

/* Sleeps until the job changes (a piece, the end) or milliseconds pass. */
static void wait_for_change(fetch_job *job, int milliseconds) {
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_nsec += (long)milliseconds * 1000000L;
    until.tv_sec += until.tv_nsec / 1000000000L;
    until.tv_nsec %= 1000000000L;
    pthread_mutex_lock(&job->lock);
    if (!job->disk_error && job->hash_cursor < job->piece_count) pthread_cond_timedwait(&job->changed, &job->lock, &until);
    pthread_mutex_unlock(&job->lock);
}

/* Opens peers that other peers told us about (BEP 11) while the download runs. */
static void *recruiter_thread(void *argument) {
    recruiter *state = argument;
    fetch_job *job = state->job;
    while (!job_over(job)) {
        char endpoint[128], relay[128];
        int took = 0;
        while (job->peer_count < FETCH_MAX_SOURCES && state->worker_count < 3 * FETCH_MAX_SOURCES && !job_over(job) &&
               tsw_peer_pool_take(&job->pex_pool, endpoint, relay)) {
            recruit_peer(job, endpoint, relay, &state->worker_count);
            took = 1;
        }
        if (!took) wait_for_change(job, 500);
    }
    return NULL;
}

/* Decides how pieces are verified; opens peers, gets the piece layer. @return 0, or -1. */
static int prepare_verification(fetch_job *job) {
    tsw_peer_source *peers = job->peers;
    int *peer_count = &job->peer_count;
    const tsw_fetch_request *request = job->request;
    if (request->have_root) memcpy(job->root, request->root, 32);
    open_peers(job, peers, peer_count);
    int have_root = request->have_root || job->report->root_was_claimed;
    if (have_root && job->piece_count == 1) job->verify_pieces = 1;
    if (have_root && job->piece_count > 1 && *peer_count > 0) {
        if (load_piece_layer(job, peers, *peer_count) != 0) return -1;
        job->verify_pieces = 1;
    }
    if (*peer_count > 0 && !job->verify_pieces) return -1;
    if (*peer_count == 0 && request->web_count == 0) {
        fprintf(stderr, "tswarm: no usable source\n");
        return -1;
    }
    if (spot_check_claimed_root(job) != -1) return 0;
    for (int i = 0; i < *peer_count; i++) tsw_peer_source_close(&peers[i]);   /* the root was false: web seeds only */
    *peer_count = 0;
    job->verify_pieces = 0;
    job->report->root_was_claimed = 0;
    free(job->piece_layer);
    job->piece_layer = NULL;
    fprintf(stderr, "tswarm: continuing from web seeds only\n");
    return 0;
}

static int finish_file(fetch_job *job, tsw_sha256_context *sha) {
    uint8_t digest[32];
    tsw_sha256_final(sha, digest);
    if (memcmp(digest, job->request->sha256, 32) != 0) {
        fprintf(stderr, "tswarm: the downloaded file does not match the publisher's sha256; deleted\n");
        if (job->report->root_was_claimed && job->request->bad_roots_path) tsw_root_blacklist_add(job->request->bad_roots_path, job->root);
        unlink(job->part_path);
        unlink(job->state_path);
        return -1;
    }
    if (fsync(job->part_fd) != 0 || rename(job->part_path, job->request->output_path) != 0) {
        fprintf(stderr, "tswarm: cannot move %s into place\n", job->part_path);
        return -1;
    }
    unlink(job->state_path);
    return 0;
}

static int run_job(fetch_job *job) {
    tsw_peer_source peers[FETCH_MAX_SOURCES];
    fetch_worker workers[3 * FETCH_MAX_SOURCES];
    pthread_t threads[3 * FETCH_MAX_SOURCES];
    job->peers = peers;
    job->workers = workers;
    job->threads = threads;
    int result = -1;
    if (prepare_verification(job) == 0) {
        resume_earlier_pieces(job);
        tsw_sha256_context sha;
        tsw_sha256_init(&sha);
        recruiter state = { job, start_workers(job) };
        pthread_t recruiter_id;
        int recruiting = !job->request->no_pex && job->verify_pieces && job->peer_count > 0 &&
                         pthread_create(&recruiter_id, NULL, recruiter_thread, &state) == 0;
        result = hash_pieces_in_order(job, &sha);
        pthread_mutex_lock(&job->lock);
        if (result != 0) job->disk_error = 1;   /* tells waiting workers to stop */
        pthread_cond_broadcast(&job->changed);
        pthread_mutex_unlock(&job->lock);
        if (recruiting) pthread_join(recruiter_id, NULL);
        for (int i = 0; i < job->threads_started; i++) pthread_join(threads[i], NULL);
        if (result == 0) result = finish_file(job, &sha);
    }
    for (int i = 0; i < job->peer_count; i++) tsw_peer_source_close(&peers[i]);
    return result;
}

int tsw_fetch_run(const tsw_fetch_request *request, tsw_fetch_report *report) {
    memset(report, 0, sizeof *report);
    if (request->size == 0) return -1;
    fetch_job job;
    memset(&job, 0, sizeof job);
    job.request = request;
    job.report = report;
    job.piece_count = (request->size + TSW_CANONICAL_PIECE_LENGTH - 1) / TSW_CANONICAL_PIECE_LENGTH;
    snprintf(job.part_path, sizeof job.part_path, "%s.part", request->output_path);
    snprintf(job.state_path, sizeof job.state_path, "%s.part.state", request->output_path);
    job.piece_state = calloc((size_t)job.piece_count, 1);
    job.resume_done = calloc((size_t)job.piece_count, 1);
    job.part_fd = open(job.part_path, O_RDWR | O_CREAT | O_NOFOLLOW, 0644);
    if (!job.piece_state || !job.resume_done || job.part_fd < 0 || ftruncate(job.part_fd, (off_t)request->size) != 0) {
        fprintf(stderr, "tswarm: cannot create %s\n", job.part_path);
        if (job.part_fd >= 0) close(job.part_fd);
        free(job.piece_state);
        free(job.resume_done);
        return -1;
    }
    pthread_mutex_init(&job.lock, NULL);
    pthread_cond_init(&job.changed, NULL);
    tsw_rate_limiter_init(&job.download_limiter, request->download_rate);
    tsw_peer_pool_init(&job.pex_pool);
    tsw_file_record_lookup_key(request->sha256, job.key);
    job.peer_options = (tsw_peer_source_options){ request->listen_port, request->no_pex ? NULL : &job.pex_pool, request->utp,
                                                  request->utp_only };
    int result = run_job(&job);
    tsw_peer_pool_destroy(&job.pex_pool);
    tsw_rate_limiter_destroy(&job.download_limiter);
    pthread_cond_destroy(&job.changed);
    pthread_mutex_destroy(&job.lock);
    close(job.part_fd);
    free(job.piece_state);
    free(job.resume_done);
    free(job.piece_layer);
    return result;
}
