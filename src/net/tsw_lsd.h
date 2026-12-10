/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_lsd.h
 * @brief Local Service Discovery node (BEP 14) on its own thread: multicast UDP on the LAN (239.192.152.143 and
 *        ff15::efc0:988f, port 6771, TTL 1). Held keys are announced every 5 minutes and when another node searches
 *        for one (at most once per key per 10 s); wanted keys are searched for at once, and every announce heard for
 *        a wanted key adds its sender as a peer. Our own announces are skipped by cookie.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_LSD_H
#define TSW_LSD_H

#include <stdint.h>

#define TSW_LSD_DEFAULT_PORT     6771
#define TSW_LSD_GROUP_V4         "239.192.152.143"
#define TSW_LSD_GROUP_V6         "ff15::efc0:988f"
#define TSW_LSD_ANNOUNCE_MS      (5 * 60 * 1000)
#define TSW_LSD_ANSWER_MS        10000
#define TSW_LSD_MAX_HELD         8256
#define TSW_LSD_MAX_WANTED       256
#define TSW_LSD_MAX_FOUND        512

typedef struct {
    uint16_t announce_port;   /* the TCP port we accept peers on (BEP 14 needs one in every announce, searches too) */
    uint16_t group_port;      /* 0: TSW_LSD_DEFAULT_PORT (tests use another port to stay apart from real LSD) */
} tsw_lsd_config;

typedef struct tsw_lsd tsw_lsd;

/** Joins the groups and starts the thread. @return the node, or NULL (no multicast here; message on stderr). */
tsw_lsd *tsw_lsd_start(const tsw_lsd_config *config);

/** Holds key: announced now and every 5 minutes, and answered when searched for. */
void tsw_lsd_hold(tsw_lsd *lsd, const uint8_t key[20]);

/** Wants key: searched for now; senders of announces for it are kept as peers. */
void tsw_lsd_want(tsw_lsd *lsd, const uint8_t key[20]);

/** Appends peers heard for key ("host:port", not already in endpoints) up to max. @return endpoints now held. */
int tsw_lsd_peers(tsw_lsd *lsd, const uint8_t key[20], char (*endpoints)[128], int count, int max);

/** Stops the thread, closes sockets, frees. NULL is a no-op. */
void tsw_lsd_stop(tsw_lsd *lsd);

#endif
