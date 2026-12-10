/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file fuzz_dht.c
 * @brief Fuzz target: DHT packets into the KRPC parser and into a live node, and the same bytes as a `dht.dat` (queries are answered, replies match an
 *        outstanding transaction: randomness is all zeros here, so the fuzzer can hit transaction id 0 0 0 0).
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/dht/tsw_dht.h"
#include "../../src/dht/tsw_dht_state_file.h"

#include <string.h>

#define Q_PING   "d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe"
#define Q_FIND   "d1:ad2:id20:abcdefghij01234567896:target20:mnopqrstuvwxyz123456e1:q9:find_node1:t2:aa1:y1:qe"
#define Q_GET    "d1:ad2:id20:abcdefghij01234567899:info_hash20:mnopqrstuvwxyz1234564:wantl2:n42:n6ee1:q9:get_peers1:t2:aa1:y1:qe"
#define Q_ANN    "d1:ad2:id20:abcdefghij012345678912:implied_porti1e9:info_hash20:mnopqrstuvwxyz1234564:porti6881e5:token8:12345678e1:q13:announce_peer1:t2:aa2:roi1e1:y1:qe"
#define R_NODES  "d2:ip6:\x01\x02\x03\x04\x1a\xe1" "1:rd2:id20:abcdefghij01234567895:nodes26:ABCDEFGHIJKLMNOPQRST\x05\x06\x07\x08\x1a\xe1" "5:token4:abcd6:valuesl6:\x09\x09\x09\x09\x1a\xe1" "ee1:t4:\x00\x00\x00\x00" "1:y1:re"
#define E_ERROR  "d1:eli201e5:errore1:t4:\x00\x00\x00\x00" "1:y1:ee"

#define STATE    "d2:id20:abcdefghij01234567895:nodes26:ABCDEFGHIJKLMNOPQRST\x05\x06\x07\x08\x1a\xe1" "6:nodes60:1:vi1ee"

const char *const tsw_fuzz_seeds[] = { Q_PING, Q_FIND, Q_GET, Q_ANN, R_NODES, E_ERROR, STATE };
const size_t tsw_fuzz_seed_lengths[] = { sizeof Q_PING - 1, sizeof Q_FIND - 1, sizeof Q_GET - 1, sizeof Q_ANN - 1,
                                         sizeof R_NODES - 1, sizeof E_ERROR - 1, sizeof STATE - 1 };
const size_t tsw_fuzz_seed_count = 7;

static int zero_random(void *context, void *bytes, size_t length) {
    (void)context;
    memset(bytes, 0, length);
    return 0;
}

static int discard_send(void *context, const tsw_dht_address *to, const uint8_t *packet, size_t length) {
    (void)context;
    (void)to;
    tsw_dht_message reply;   /* everything we send must parse back */
    if (tsw_dht_message_parse(packet, length, &reply) != 0) __builtin_trap();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static tsw_dht *dht;
    static int64_t now_ms = 1000000;
    static const tsw_dht_address router = { 4, { 1, 2, 3, 4 }, 6881 };
    if (!dht) {
        tsw_dht_config config = { .families = TSW_DHT_FAMILY_V4 | TSW_DHT_FAMILY_V6, .enforce_bep42 = 1,
                                  .send = discard_send, .random = zero_random };
        dht = tsw_dht_new(&config, NULL, now_ms);
        if (!dht) return 0;
    }
    tsw_dht_message message;
    tsw_dht_message_parse(data, size, &message);
    static tsw_dht_state state;
    tsw_dht_state_parse(data, size, &state);
    now_ms += TSW_DHT_QUERY_TIMEOUT_MS + 1;
    tsw_dht_tick(dht, now_ms);
    tsw_dht_bootstrap(dht, &router, now_ms);   /* transaction slot 0, id 00 00 00 00 */
    tsw_dht_receive(dht, data, size, &router, now_ms);
    tsw_dht_tick(dht, now_ms);
    return 0;
}
