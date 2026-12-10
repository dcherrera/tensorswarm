/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file test_dht_network.c
 * @brief Simulated DHT in memory (deterministic randomness, virtual clock): 150 honest nodes with BEP 42 ids, a
 *        seeder that announces a key, and a read-only downloader that looks it up. Hostile scenarios (spec §18.4):
 *        Sybil nodes with ids next to the key that answer only with each other, hand out tokens, swallow announces
 *        and return fake peers, from one /24 or from many. The undefended run must lose the key, which shows the
 *        hostile nodes are strong enough for the defended runs to mean something.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_test_check.h"
#include "../../src/dht/tsw_dht.h"

#include <stdlib.h>
#include <string.h>

#define HONEST        150
#define HOSTILE_MAX   64
#define QUEUE_SIZE    16384
#define STEP_MS       50
#define SEEDER_PORT   7777

typedef struct {
    tsw_dht_address to, from;
    size_t          length;
    uint8_t         bytes[TSW_DHT_MAX_SEND];
} queued_packet;

typedef struct {
    tsw_dht        *dht;
    tsw_dht_address address;
} honest_node;

typedef struct {
    uint8_t         id[TSW_DHT_ID_SIZE];
    tsw_dht_address address;
} hostile_node;

typedef struct {
    honest_node   honest[HONEST + 1];      /* the last one is the downloader */
    int           honest_count;
    hostile_node  hostile[HOSTILE_MAX];
    int           hostile_count;
    queued_packet *queue;
    int           queue_head, queue_tail;
    uint64_t      random_state;
    int64_t       now_ms;
    uint8_t       key[TSW_DHT_ID_SIZE];
    int           hostile_announces;
} network;

static network sim;

static int sim_random(void *context, void *bytes, size_t length) {
    (void)context;
    for (size_t i = 0; i < length; i++) {
        sim.random_state ^= sim.random_state << 13;
        sim.random_state ^= sim.random_state >> 7;
        sim.random_state ^= sim.random_state << 17;
        ((uint8_t *)bytes)[i] = (uint8_t)(sim.random_state >> 24);
    }
    return 0;
}

static void enqueue(const tsw_dht_address *from, const tsw_dht_address *to, const uint8_t *packet, size_t length) {
    int next = (sim.queue_tail + 1) % QUEUE_SIZE;
    if (next == sim.queue_head || length > TSW_DHT_MAX_SEND) return;   /* a full queue drops, like a network */
    queued_packet *slot = &sim.queue[sim.queue_tail];
    slot->from = *from;
    slot->to = *to;
    slot->length = length;
    memcpy(slot->bytes, packet, length);
    sim.queue_tail = next;
}

static int honest_send(void *context, const tsw_dht_address *to, const uint8_t *packet, size_t length) {
    enqueue(&((honest_node *)context)->address, to, packet, length);
    return 0;
}

/* Hostile reply: tokens for everyone, only other hostile nodes as "closer" nodes, fake peers, announces swallowed. */
static void hostile_receive(const hostile_node *self, const queued_packet *packet) {
    tsw_dht_message query;
    if (tsw_dht_message_parse(packet->bytes, packet->length, &query) != 0 || query.kind != TSW_DHT_QUERY) return;
    if (query.method == TSW_DHT_ANNOUNCE_PEER) sim.hostile_announces++;
    uint8_t nodes[8 * TSW_DHT_COMPACT_NODE_V4];
    size_t nodes_length = 0;
    for (int i = 0; i < sim.hostile_count && nodes_length < sizeof nodes; i++) {
        if (&sim.hostile[i] == self) continue;
        memcpy(nodes + nodes_length, sim.hostile[i].id, TSW_DHT_ID_SIZE);
        nodes_length += TSW_DHT_ID_SIZE + tsw_dht_address_to_compact(&sim.hostile[i].address, nodes + nodes_length + TSW_DHT_ID_SIZE);
    }
    tsw_dht_address fakes[48];
    for (int i = 0; i < 48; i++) fakes[i] = (tsw_dht_address){ 4, { 66, 66, (uint8_t)(self - sim.hostile), (uint8_t)i }, 1 };
    tsw_dht_response response = { .transaction = query.transaction, .transaction_length = query.transaction_length,
                                  .own_id = self->id, .requester = &packet->from, .nodes = nodes, .nodes_length = nodes_length,
                                  .token = (const uint8_t *)"evil", .token_length = 4,
                                  .values = fakes, .value_count = query.method == TSW_DHT_GET_PEERS ? 48 : 0 };
    tsw_byte_buffer out;
    tsw_byte_buffer_init(&out);
    if (tsw_dht_encode_response(&response, &out) == 0) enqueue(&self->address, &packet->from, out.bytes, out.length);
    tsw_byte_buffer_free(&out);
}

static void deliver(const queued_packet *packet) {
    for (int i = 0; i < sim.honest_count; i++)
        if (tsw_dht_address_equal(&sim.honest[i].address, &packet->to)) {
            tsw_dht_receive(sim.honest[i].dht, packet->bytes, packet->length, &packet->from, sim.now_ms);
            return;
        }
    for (int i = 0; i < sim.hostile_count; i++)
        if (tsw_dht_address_equal(&sim.hostile[i].address, &packet->to)) {
            hostile_receive(&sim.hostile[i], packet);
            return;
        }
}

static void run_for(int64_t duration_ms) {
    for (int64_t end = sim.now_ms + duration_ms; sim.now_ms < end; sim.now_ms += STEP_MS) {
        int budget = QUEUE_SIZE;   /* packets sent while delivering wait for the next step */
        while (sim.queue_head != sim.queue_tail && budget-- > 0) {
            queued_packet *packet = &sim.queue[sim.queue_head];
            sim.queue_head = (sim.queue_head + 1) % QUEUE_SIZE;
            deliver(packet);
        }
        for (int i = 0; i < sim.honest_count; i++) tsw_dht_tick(sim.honest[i].dht, sim.now_ms);
    }
}

static tsw_dht *new_node(honest_node *node, int read_only, int enforce) {
    uint8_t random[TSW_DHT_ID_SIZE], id[TSW_DHT_ID_SIZE];
    sim_random(NULL, random, sizeof random);
    tsw_dht_node_id_for_ip(&node->address, random, id);
    tsw_dht_config config = { .families = TSW_DHT_FAMILY_V4, .read_only = read_only, .enforce_bep42 = enforce,
                              .send = honest_send, .send_context = node, .random = sim_random };
    node->dht = tsw_dht_new(&config, id, sim.now_ms);
    return node->dht;
}

/* Hostile ids share the key's first 4 bytes (closer than any honest node); addresses in one /24 or one per /24. */
static void add_hostile(int count, int one_network) {
    for (int i = 0; i < count && sim.hostile_count < HOSTILE_MAX; i++) {
        hostile_node *node = &sim.hostile[sim.hostile_count++];
        sim_random(NULL, node->id, TSW_DHT_ID_SIZE);
        memcpy(node->id, sim.key, 4);
        node->address = (tsw_dht_address){ 4, { 77, (uint8_t)(one_network ? 7 : i), 7, (uint8_t)(i + 1) }, 6881 };
    }
}

static void build(int hostile_count, int one_network, int enforce) {
    queued_packet *queue = sim.queue;
    memset(&sim, 0, sizeof sim);
    sim.queue = queue;
    sim.random_state = 0x9E3779B97F4A7C15ull;
    sim.now_ms = 1000000;
    sim_random(NULL, sim.key, sizeof sim.key);
    for (int i = 0; i < HONEST; i++) {
        honest_node *node = &sim.honest[sim.honest_count++];
        node->address = (tsw_dht_address){ 4, { 20, (uint8_t)(i / 200), (uint8_t)(i % 200), 9 }, 6881 };
        new_node(node, 0, enforce);
    }
    add_hostile(hostile_count, one_network);
    for (int i = 1; i < HONEST; i++) {
        tsw_dht_ping(sim.honest[i].dht, &sim.honest[0].address, sim.now_ms);
        tsw_dht_ping(sim.honest[i].dht, &sim.honest[i - 1].address, sim.now_ms);
        for (int h = 0; h < sim.hostile_count; h++) tsw_dht_ping(sim.honest[i].dht, &sim.hostile[h].address, sim.now_ms);
    }
    run_for(60000);
}

typedef struct {
    int found_seeder;
    int seeder_rank;      /* position in the returned list (fetch tries the first ones) */
    int peers;
    int fake_peers;
    int queries;
    int announces_acknowledged;
} outcome;

static outcome announce_and_look_up(int enforce) {
    outcome result = { 0 };
    tsw_dht *seeder = sim.honest[1].dht;
    int handle = tsw_dht_lookup_start(seeder, sim.key, SEEDER_PORT, sim.now_ms);
    while (!tsw_dht_lookup_done(seeder, handle)) run_for(STEP_MS);
    tsw_dht_stats stats;
    tsw_dht_get_stats(seeder, &stats);
    result.announces_acknowledged = stats.announces_acknowledged;
    tsw_dht_lookup_release(seeder, handle);

    honest_node *downloader = &sim.honest[sim.honest_count];
    downloader->address = (tsw_dht_address){ 4, { 30, 3, 3, 3 }, 6881 };
    new_node(downloader, 1, enforce);
    sim.honest_count++;
    for (int i = 2; i < 6; i++) tsw_dht_ping(downloader->dht, &sim.honest[i * 20].address, sim.now_ms);
    run_for(5000);
    handle = tsw_dht_lookup_start(downloader->dht, sim.key, 0, sim.now_ms);
    while (!tsw_dht_lookup_done(downloader->dht, handle)) run_for(STEP_MS);
    tsw_dht_found_peer peers[TSW_DHT_LOOKUP_MAX_PEERS * 2];
    result.peers = tsw_dht_lookup_peers(downloader->dht, handle, peers, TSW_DHT_LOOKUP_MAX_PEERS * 2);
    for (int i = 0; i < result.peers; i++) {
        tsw_dht_address expected = sim.honest[1].address;
        expected.port = SEEDER_PORT;
        if (tsw_dht_address_equal(&peers[i].address, &expected)) result.found_seeder = 1, result.seeder_rank = i;
        if (peers[i].address.ip[0] == 66) result.fake_peers++;
    }
    int responses, checked, announces;
    tsw_dht_lookup_counts(downloader->dht, handle, &result.queries, &responses, &checked, &announces);
    for (int i = 0; i < sim.honest_count; i++) tsw_dht_free(sim.honest[i].dht);
    return result;
}

static void report(const char *name, const outcome *result) {
    printf("  %-34s found=%d rank=%d peers=%d fake=%d queries=%d announces_acked=%d hostile_announces=%d\n", name,
           result->found_seeder, result->seeder_rank, result->peers, result->fake_peers, result->queries, result->announces_acknowledged,
           sim.hostile_announces);
}

int main(void) {
    sim.queue = malloc(sizeof(queued_packet) * QUEUE_SIZE);
    if (!sim.queue) return 1;

    build(0, 0, 1);
    outcome clean = announce_and_look_up(1);
    report("no hostile nodes", &clean);
    TSW_CHECK(clean.found_seeder && clean.fake_peers == 0 && clean.queries <= TSW_DHT_LOOKUP_MAX_QUERIES);

    build(60, 1, 1);
    outcome one_network = announce_and_look_up(1);
    report("60 Sybils in one /24, defended", &one_network);
    TSW_CHECK(one_network.found_seeder && one_network.seeder_rank == 0);
    TSW_CHECK(one_network.fake_peers <= TSW_DHT_LOOKUP_MAX_PER_NETWORK * TSW_DHT_LOOKUP_PEERS_PER_REPLY);

    build(60, 0, 1);
    outcome many_networks = announce_and_look_up(1);
    report("60 Sybils in 60 /24s, defended", &many_networks);
    TSW_CHECK(many_networks.found_seeder && many_networks.seeder_rank == 0 && sim.hostile_announces == 0);
    TSW_CHECK(many_networks.peers <= TSW_DHT_LOOKUP_MAX_PEERS && many_networks.queries <= TSW_DHT_LOOKUP_MAX_QUERIES);

    build(60, 0, 0);
    outcome undefended = announce_and_look_up(0);
    report("60 Sybils in 60 /24s, no BEP 42", &undefended);
    TSW_CHECK(!undefended.found_seeder && sim.hostile_announces > 0);   /* the attack works when the defence is off */

    free(sim.queue);
    return TSW_TEST_REPORT("test_dht_network");
}
