/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file test_dht.c
 * @brief Unit tests of the DHT pieces: BEP 42 ids (the BEP's test vectors), KRPC encode/parse and malformed
 *        packets, routing table rules, lookup caps and end condition, announce store and tokens; the runner saves
 *        `dht.dat` to its own copy of the path (the caller's buffer may be gone by then).
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_test_check.h"
#include "../../src/dht/tsw_dht_lookup.h"
#include "../../src/dht/tsw_dht_message.h"
#include "../../src/dht/tsw_dht_peer_store.h"
#include "../../src/dht/tsw_dht_routing_table.h"
#include "../../src/dht/tsw_dht_runner.h"
#include "../../src/dht/tsw_dht_state_file.h"

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static tsw_dht_address v4(uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint16_t port) {
    tsw_dht_address address = { 4, { a, b, c, d }, port };
    return address;
}

static void test_bep42_vectors(void) {
    static const struct { uint8_t ip[4]; uint8_t rand; uint8_t prefix[3]; } vectors[] = {
        { { 124, 31, 75, 21 }, 1, { 0x5f, 0xbf, 0xbf } },  { { 21, 75, 31, 124 }, 86, { 0x5a, 0x3c, 0xe9 } },
        { { 65, 23, 51, 170 }, 22, { 0xa5, 0xd4, 0x32 } }, { { 84, 124, 73, 14 }, 65, { 0x1b, 0x03, 0x21 } },
        { { 43, 213, 53, 83 }, 90, { 0xe5, 0x6f, 0x6c } },
    };
    for (size_t i = 0; i < sizeof vectors / sizeof vectors[0]; i++) {
        tsw_dht_address address = v4(vectors[i].ip[0], vectors[i].ip[1], vectors[i].ip[2], vectors[i].ip[3], 6881);
        uint8_t random[20], id[20];
        memset(random, 0xa7, sizeof random);
        random[2] = vectors[i].prefix[2] & 0x07;
        random[19] = vectors[i].rand;
        tsw_dht_node_id_for_ip(&address, random, id);
        TSW_CHECK(id[0] == vectors[i].prefix[0] && id[1] == vectors[i].prefix[1] && (id[2] & 0xf8) == (vectors[i].prefix[2] & 0xf8));
        TSW_CHECK(id[19] == vectors[i].rand);
        TSW_CHECK(tsw_dht_node_id_matches_ip(id, &address));
        id[1] ^= 0x10;
        TSW_CHECK(!tsw_dht_node_id_matches_ip(id, &address));
    }
    uint8_t any[20] = { 0 };
    tsw_dht_address lan = v4(192, 168, 1, 20, 6881);
    TSW_CHECK(tsw_dht_node_id_matches_ip(any, &lan));   /* local addresses are exempt */
}

static int parse_text(const char *packet, tsw_dht_message *message) {
    return tsw_dht_message_parse((const uint8_t *)packet, strlen(packet), message);
}

static void test_message_round_trip(void) {
    uint8_t own[20], target[20], token[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    memset(own, 0x11, 20);
    memset(target, 0x22, 20);
    tsw_dht_query query = { .method = TSW_DHT_ANNOUNCE_PEER, .transaction = (const uint8_t *)"ab", .transaction_length = 2,
                            .own_id = own, .target = target, .token = token, .token_length = 8, .port = 6881, .read_only = 1 };
    tsw_byte_buffer out;
    tsw_byte_buffer_init(&out);
    TSW_CHECK(tsw_dht_encode_query(&query, &out) == 0);
    tsw_dht_message message;
    TSW_CHECK(tsw_dht_message_parse(out.bytes, out.length, &message) == 0);
    TSW_CHECK(message.kind == TSW_DHT_QUERY && message.method == TSW_DHT_ANNOUNCE_PEER && message.port == 6881);
    TSW_CHECK(message.read_only && message.token_length == 8 && memcmp(message.target, target, 20) == 0);
    TSW_CHECK(message.transaction_length == 2 && memcmp(message.id, own, 20) == 0);

    tsw_dht_address requester = v4(1, 2, 3, 4, 5000), values[3] = { v4(9, 9, 9, 1, 1), v4(9, 9, 9, 2, 2), v4(9, 9, 9, 3, 3) };
    uint8_t nodes[26];
    memset(nodes, 0x33, 20);
    tsw_dht_address node_address = v4(8, 8, 4, 4, 7000);
    tsw_dht_address_to_compact(&node_address, nodes + 20);
    tsw_dht_response response = { .transaction = (const uint8_t *)"zz", .transaction_length = 2, .own_id = own, .requester = &requester,
                                  .nodes = nodes, .nodes_length = 26, .token = token, .token_length = 8, .values = values, .value_count = 3 };
    out.length = 0;
    TSW_CHECK(tsw_dht_encode_response(&response, &out) == 0);
    TSW_CHECK(tsw_dht_message_parse(out.bytes, out.length, &message) == 0);
    TSW_CHECK(message.kind == TSW_DHT_RESPONSE && message.value_count == 3 && message.nodes_length == 26);
    TSW_CHECK(message.has_external && tsw_dht_address_equal(&message.external, &requester));
    TSW_CHECK(tsw_dht_address_equal(&message.values[2], &values[2]));

    out.length = 0;
    TSW_CHECK(tsw_dht_encode_error((const uint8_t *)"aa", 2, 203, "bad token", &out) == 0);
    TSW_CHECK(tsw_dht_message_parse(out.bytes, out.length, &message) == 0 && message.kind == TSW_DHT_ERROR && message.error_code == 203);
    tsw_byte_buffer_free(&out);
}

static void test_message_malformed(void) {
    tsw_dht_message message;
    /* A ping as stock clients send it, then the same keys out of order (accepted), then broken variants. */
    TSW_CHECK(parse_text("d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe", &message) == 0 && message.method == TSW_DHT_PING);
    TSW_CHECK(parse_text("d1:t2:aa1:y1:q1:q4:ping1:ad2:id20:abcdefghij0123456789ee", &message) == 0);
    TSW_CHECK(parse_text("d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:t2:bb1:y1:qe", &message) != 0);   /* duplicate key */
    TSW_CHECK(parse_text("d1:ad2:id19:abcdefghij012345678e1:q4:ping1:t2:aa1:y1:qe", &message) != 0);          /* short id */
    TSW_CHECK(parse_text("d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:y1:qe", &message) != 0);                 /* no t */
    TSW_CHECK(parse_text("d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:xe", &message) != 0);          /* bad y */
    TSW_CHECK(parse_text("d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t17:aaaaaaaaaaaaaaaaa1:y1:qe", &message) != 0);
    TSW_CHECK(parse_text("d1:ad2:id20:abcdefghij01234567899:info_hash20:abcdefghij01234567894:porti1e5:token0:e"
                         "1:q13:announce_peer1:t2:aa1:y1:qe", &message) != 0);                                 /* empty token */
    TSW_CHECK(parse_text("d1:ad2:id20:abcdefghij01234567899:info_hash20:abcdefghij0123456789e"
                         "1:q13:announce_peer1:t2:aa1:y1:qe", &message) != 0);                                 /* no token, no port */
    TSW_CHECK(parse_text("d1:rd2:id20:abcdefghij01234567895:nodes5:abcdee1:t2:aa1:y1:re", &message) == 0 &&
              message.nodes_length == 0);                                                                      /* bad nodes ignored */
    TSW_CHECK(parse_text("d1:rd2:id20:abcdefghij01234567896:valuesl6:abcdef3:xyz6:ABCDEFee1:t2:aa1:y1:re", &message) == 0 &&
              message.value_count == 2);
    TSW_CHECK(parse_text("d1:ad2:id20:abcdefghij0123456789e1:q7:unknown1:t2:aa1:y1:qe", &message) == 0 &&
              message.method == TSW_DHT_METHOD_UNKNOWN);
    uint8_t big[TSW_DHT_MAX_PACKET + 1];
    memset(big, 'x', sizeof big);
    TSW_CHECK(tsw_dht_message_parse(big, sizeof big, &message) != 0);
}

static void make_id(uint8_t id[20], uint8_t first, uint8_t rest) {
    memset(id, rest, 20);
    id[0] = first;
}

static void test_routing_table(void) {
    uint8_t own[20], id[20];
    make_id(own, 0x00, 0x00);
    tsw_dht_routing_table table;
    tsw_dht_table_init(&table, own, 4, 0);
    for (int i = 0; i < 8; i++) {   /* first bit differs from ours: all land in bucket 0 */
        make_id(id, (uint8_t)(0x80 | i), 0x01);
        tsw_dht_address address = v4(30, (uint8_t)i, 0, 1, 6881);
        TSW_CHECK(tsw_dht_table_heard(&table, id, &address, 0) == 1);
    }
    make_id(id, 0x90, 0x01);
    tsw_dht_address ninth = v4(31, 0, 0, 1, 6881);
    TSW_CHECK(tsw_dht_table_heard(&table, id, &ninth, 0) == 0);                      /* full of good nodes */
    uint8_t first[20];
    make_id(first, 0x80, 0x01);
    tsw_dht_address first_address = v4(30, 0, 0, 1, 6881), moved = v4(30, 0, 0, 2, 6881);
    TSW_CHECK(tsw_dht_table_heard(&table, first, &moved, 0) == 0);                   /* an id never moves */
    tsw_dht_table_failed(&table, first, &first_address);
    tsw_dht_table_failed(&table, first, &first_address);
    TSW_CHECK(tsw_dht_table_heard(&table, id, &ninth, 0) == 1);                      /* replaced the bad node */
    make_id(id, 0x40, 0x02);
    tsw_dht_address same_ip = v4(31, 0, 0, 1, 7000);
    TSW_CHECK(tsw_dht_table_heard(&table, id, &same_ip, 0) == 0);                    /* one node per public IP */
    tsw_dht_address compliant_address = v4(32, 1, 2, 3, 6881);
    uint8_t random[20], compliant[20];
    memset(random, 0x99, 20);
    memset(compliant, 0, 20);
    for (int r = 0; r < 256 && !(compliant[0] & 0x80); r++) {   /* a compliant id in bucket 0 (first bit set) */
        compliant_address.ip[3] = (uint8_t)r;
        tsw_dht_node_id_for_ip(&compliant_address, random, compliant);
    }
    TSW_CHECK(compliant[0] & 0x80);
    TSW_CHECK(tsw_dht_table_heard(&table, compliant, &compliant_address, 0) == 1);   /* evicts a non-compliant */
    tsw_dht_node closest[3];
    uint8_t target[20];
    make_id(target, 0x83, 0x01);
    TSW_CHECK(tsw_dht_table_closest(&table, target, closest, 3) == 3 && memcmp(closest[0].id, target, 20) == 0);
}

static void test_lookup(void) {
    uint8_t target[20], id[20];
    make_id(target, 0x55, 0x55);
    tsw_dht_lookup lookup;
    tsw_dht_lookup_init(&lookup, target, 4, TSW_DHT_GET_PEERS, 1);
    for (int i = 0; i < 5; i++) {   /* one /24: only TSW_DHT_LOOKUP_MAX_PER_NETWORK get in */
        make_id(id, 0x55, (uint8_t)(0x50 + i));
        tsw_dht_address address = v4(40, 1, 1, (uint8_t)(10 + i), 6881);
        tsw_dht_lookup_add(&lookup, id, &address);
    }
    TSW_CHECK(lookup.candidate_count == TSW_DHT_LOOKUP_MAX_PER_NETWORK && lookup.candidates_refused == 3);
    int index = tsw_dht_lookup_next(&lookup);
    TSW_CHECK(index >= 0 && lookup.in_flight == 1);
    tsw_dht_message reply;
    memset(&reply, 0, sizeof reply);
    reply.value_count = TSW_DHT_MAX_VALUES;
    for (int i = 0; i < reply.value_count; i++) reply.values[i] = v4(50, 0, (uint8_t)i, 1, 1000);
    reply.token_length = 4;
    tsw_dht_lookup_response(&lookup, index, &reply);
    TSW_CHECK(lookup.peer_count == TSW_DHT_LOOKUP_UNCHECKED_PEERS);      /* per-reply cap for an unchecked id */
    int store[8];
    TSW_CHECK(tsw_dht_lookup_store_set(&lookup, store, 8) == 0);         /* non-compliant ids never get announces */
    while ((index = tsw_dht_lookup_next(&lookup)) >= 0) tsw_dht_lookup_timeout(&lookup, index);
    TSW_CHECK(tsw_dht_lookup_finished(&lookup));
}

static void test_peer_store(void) {
    uint8_t secret[32], fresh[32], key[20], token[TSW_DHT_TOKEN_SIZE];
    memset(secret, 1, 32);
    memset(fresh, 2, 32);
    memset(key, 7, 20);
    tsw_dht_peer_store store;
    tsw_dht_store_init(&store, secret, 0);
    tsw_dht_address requester = v4(60, 1, 2, 3, 4000), other = v4(60, 1, 2, 4, 4000);
    tsw_dht_store_token(&store, &requester, token);
    TSW_CHECK(tsw_dht_store_token_valid(&store, &requester, token, sizeof token));
    TSW_CHECK(!tsw_dht_store_token_valid(&store, &other, token, sizeof token));
    tsw_dht_store_maintain(&store, fresh, TSW_DHT_TOKEN_ROTATE_MS);
    TSW_CHECK(tsw_dht_store_token_valid(&store, &requester, token, sizeof token));   /* previous secret */
    memset(fresh, 3, 32);
    tsw_dht_store_maintain(&store, fresh, 2 * TSW_DHT_TOKEN_ROTATE_MS);
    TSW_CHECK(!tsw_dht_store_token_valid(&store, &requester, token, sizeof token));
    for (int i = 0; i < TSW_DHT_STORE_PEERS_PER_KEY + 10; i++) {
        tsw_dht_address peer = v4(70, 0, (uint8_t)i, 1, 5000);
        tsw_dht_store_add(&store, key, &peer, 2 * TSW_DHT_TOKEN_ROTATE_MS + i);
    }
    tsw_dht_address got[64];
    TSW_CHECK(tsw_dht_store_get(&store, key, 4, got, 64) == TSW_DHT_STORE_PEERS_PER_KEY);
    tsw_dht_store_maintain(&store, fresh, 2 * TSW_DHT_TOKEN_ROTATE_MS + TSW_DHT_STORE_TTL_MS + 100);
    TSW_CHECK(tsw_dht_store_get(&store, key, 4, got, 64) == 0);                      /* expired */
}

/* The runner keeps its own copy of state_path: the caller's buffer is scribbled after start, and dht.dat must still
 * land at the path given (a dangling pointer once wrote node caches to files named by stack garbage). */
static void test_runner_state_path(const char *work) {
    char dir[1024], path[1100], scribble_path[1100];
    snprintf(dir, sizeof dir, "%s/test_dht_runner", work);
    mkdir(dir, 0700);
    uint16_t base = (uint16_t)(30000 + getpid() % 20000);
    char seed_endpoint[64];
    snprintf(seed_endpoint, sizeof seed_endpoint, "127.0.0.1:%u", base);
    const char *bootstrap[1] = { seed_endpoint };
    tsw_dht_runner_config seed_config = { .port = base, .families = TSW_DHT_FAMILY_V4 };
    tsw_dht_runner *seed = tsw_dht_runner_start(&seed_config);
    TSW_CHECK(seed != NULL);
    if (!seed) return;

    char caller_buffer[1100];
    snprintf(path, sizeof path, "%s/dht.dat", dir);
    snprintf(caller_buffer, sizeof caller_buffer, "%s", path);
    unlink(path);
    tsw_dht_runner_config config = { .port = (uint16_t)(base + 1), .families = TSW_DHT_FAMILY_V4, .state_path = caller_buffer,
                                     .bootstrap_endpoints = bootstrap, .bootstrap_count = 1 };
    tsw_dht_runner *runner = tsw_dht_runner_start(&config);
    TSW_CHECK(runner != NULL);
    if (runner) {
        TSW_CHECK(tsw_dht_runner_wait_ready(runner, 1, 5000) >= 1);
        memset(caller_buffer, 0, sizeof caller_buffer);
        snprintf(caller_buffer, sizeof caller_buffer, "%s/scribbled", dir);
        snprintf(scribble_path, sizeof scribble_path, "%s", caller_buffer);
        tsw_dht_runner_stop(runner);
        struct stat info;
        TSW_CHECK(stat(path, &info) == 0 && info.st_size > 0);
        TSW_CHECK(stat(scribble_path, &info) != 0);
        tsw_dht_state state;
        TSW_CHECK(tsw_dht_state_load(path, &state) == 0 && state.node_count >= 1);
    }
    tsw_dht_runner_stop(seed);
}

int main(int argc, char **argv) {
    test_bep42_vectors();
    test_message_round_trip();
    test_message_malformed();
    test_routing_table();
    test_lookup();
    test_peer_store();
    test_runner_state_path(argc > 1 ? argv[1] : "build");
    return TSW_TEST_REPORT("test_dht");
}
