/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_dht_commands.h
 * @brief DHT parts of the `tswarm` CLI: shared options, peer discovery for `get`, the 30-minute announcer for
 *        `seed`, and the `tswarm dht lookup | node` commands.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSWARM_DHT_COMMANDS_H
#define TSWARM_DHT_COMMANDS_H

#include <stdint.h>

#include "../dht/tsw_dht_runner.h"
#include "../record/tsw_file_record.h"
#include "../utp/tsw_utp.h"

#define TSWARM_DHT_MAX_NODES 16
#define TSWARM_DEFAULT_LISTEN_PORT 6881

typedef struct {
    int         enabled;                         /* --no-dht clears */
    int         use_public_routers;              /* --no-public-bootstrap clears */
    const char *state_dir;                       /* --state-dir (default ~/.tensorswarm) */
    const char *nodes[TSWARM_DHT_MAX_NODES];     /* --dht-node HOST:PORT */
    int         node_count;
    int         lsd_enabled;                     /* --no-lsd clears (BEP 14 on the LAN) */
    uint16_t    lsd_port;                        /* --lsd-port (tests; default 6771) */
    int         pex_enabled;                     /* --no-pex clears (BEP 11) */
    int         utp_enabled;                     /* --no-utp clears (BEP 29: uTP when TCP fails, and on the listen port) */
    int         utp_only;                        /* --utp-only: connect to peers over uTP only */
    int         map_port;                        /* --map-port: PCP / NAT-PMP / UPnP mapping of the listen port */
    const char *nat_gateway;                     /* --nat-gateway IP[:PORT] (default: the default gateway) */
    const char *upnp_target;                     /* --upnp-ssdp IP:PORT (tests; default: the SSDP group) */
    const char *relays[TSWARM_DHT_MAX_NODES];    /* --relay HOST:PORT: holders that introduce peers to us (BEP 55) */
    int         relay_count;
    int         relay_links;                     /* --no-relay-links clears: link to DHT holders as relays */
    int         test_unreachable;                /* --test-unreachable: no TCP listener, uTP drops unsolicited SYNs */
    void      (*holders_found)(void *context, const char *endpoint);   /* other holders the announcer finds */
    void       *holders_context;
    uint16_t    listen_port;                     /* the port put in LSD announces and handshakes (set by the caller) */
    char        state_dir_buffer[4096];
} tswarm_dht_options;

void tswarm_dht_options_init(tswarm_dht_options *options);

/** Consumes a discovery option (DHT, LSD, PEX) at argv[*index]. @return 1 consumed, 0 not one, -1 bad value. */
int tswarm_dht_parse_option(int argc, char **argv, int *index, tswarm_dht_options *options);

/** Path of a file in the state directory (created 0700 when missing). @return 0, or -1. */
int tswarm_dht_state_file(tswarm_dht_options *options, const char *name, char *path, size_t capacity);

/**
 * Finds holders of the file through the DHT (K_file, and K_v2 when the root is known); appends "host:port"
 * strings to endpoints (skipping ones already there) up to max. @return endpoints now held.
 */
int tswarm_dht_find_peers(tswarm_dht_options *options, const tsw_file_record *record, int have_root,
                          char (*endpoints)[128], int count, int max);

/** @return 1 when the DHT or LSD is on. */
int tswarm_discovery_enabled(const tswarm_dht_options *options);

/** A read-only DHT node and an LSD node kept open for many lookups (one model's files); either may be off. */
typedef struct tswarm_dht_session tswarm_dht_session;

/** Starts the nodes (DHT: waits for a routing table). @return the session, or NULL (DHT and LSD both unavailable). */
tswarm_dht_session *tswarm_dht_session_open(tswarm_dht_options *options);

/** Looks up one 20-byte key on the DHT and the LAN (LSD: waits briefly when nothing else was found); appends new
 *  "host:port" holders up to max. @return endpoints now held. */
int tswarm_dht_session_find(tswarm_dht_session *session, const uint8_t key[20], const char *label, char (*endpoints)[128],
                            int count, int max);

/** Prints the traffic, saves `dht.dat`, stops. NULL is a no-op. */
void tswarm_dht_session_close(tswarm_dht_session *session);

#define TSWARM_DHT_MAX_ANNOUNCE (2 * 4096 + 64)

/** Keys a seeder announces: K_file + K_v2 per file, K_man per manifest. */
typedef struct {
    uint8_t keys[TSWARM_DHT_MAX_ANNOUNCE][20];
    char    labels[TSWARM_DHT_MAX_ANNOUNCE][8];
    int     count;
} tswarm_dht_announce_list;

/** Adds K_file and K_v2 of a record (ignored when the list is full). */
void tswarm_dht_add_file_keys(tswarm_dht_announce_list *list, const tsw_file_record *record);

/** Starts a full DHT node on UDP `port` that announces every key of the list, with announce_port (the port peers
 *  reach us on: a mapped one may differ), every 30 minutes for the life of the process.
 *  @return the node (its UDP port can carry uTP), or NULL. */
tsw_dht_runner *tswarm_dht_start_announcer(tswarm_dht_options *options, const tswarm_dht_announce_list *list, uint16_t port,
                                           uint16_t announce_port);

/** uTP for outgoing connections on a free UDP port. @return the engine, or NULL (off, or it could not start). */
tsw_utp *tswarm_utp_open_client(const tswarm_dht_options *options);

/** uTP that accepts connections on `port`: through runner's socket when given, else on its own. @return NULL when off. */
tsw_utp *tswarm_utp_open_listener(const tswarm_dht_options *options, tsw_dht_runner *runner, uint16_t port);

/** Starts an LSD node that holds every key of the list for the life of the process. @return 0, or -1. */
int tswarm_lsd_start_holder(tswarm_dht_options *options, const tswarm_dht_announce_list *list, uint16_t port);

/** `tswarm dht lookup <sha256> [--size N --root HEX]` and `tswarm dht node --listen PORT`. */
int tswarm_dht_command(int argc, char **argv);

#endif
