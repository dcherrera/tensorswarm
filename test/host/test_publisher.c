/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file test_publisher.c
 * @brief Tests for Phase 5: the vendored Ed25519 and ML-DSA-65 against known answers, key sets, signature objects,
 *        release records, key files and the release store, incl. the threat rows of spec §18.4 (one signature
 *        dropped, algorithm list edited, wrong domain tag, old record replayed, world-readable key refused).
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/crypto/tsw_hybrid_signature.h"
#include "../../src/hash/tsw_hex.h"
#include "../../src/publisher/tsw_key_file.h"
#include "../../src/publisher/tsw_key_set.h"
#include "../../src/publisher/tsw_release_record.h"
#include "../../src/publisher/tsw_release_store.h"
#include "../../src/publisher/tsw_signature_object.h"
#include "mldsa_native.h"
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-const-variable"   /* the vectors file carries other modes too */
#include "../reference/mldsa-native/expected_test_vectors.h"
#pragma GCC diagnostic pop
#include "tsw_test_check.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* RFC 8032 §7.1, TEST 1 (empty message). */
/* memmem is not POSIX. */
static uint8_t *find_bytes(const uint8_t *haystack, size_t length, const char *needle, size_t needle_length) {
    for (size_t i = 0; i + needle_length <= length; i++)
        if (memcmp(haystack + i, needle, needle_length) == 0) return (uint8_t *)(haystack + i);
    return NULL;
}

static const char *RFC8032_SECRET = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
static const char *RFC8032_PUBLIC = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
static const char *RFC8032_SIGNATURE = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

static void test_ed25519_known_answer(void) {
    tsw_hybrid_secret secret;
    tsw_hybrid_public keys;
    tsw_hybrid_signature signature;
    uint8_t expected_public[32], expected_signature[64];
    memset(&secret, 0, sizeof secret);
    TSW_CHECK(tsw_hex_decode(RFC8032_SECRET, secret.ed25519_seed, 32) == 0);
    TSW_CHECK(tsw_hex_decode(RFC8032_PUBLIC, expected_public, 32) == 0);
    TSW_CHECK(tsw_hex_decode(RFC8032_SIGNATURE, expected_signature, 64) == 0);
    TSW_CHECK(tsw_hybrid_public_derive(&secret, &keys) == 0);
    TSW_CHECK(memcmp(keys.ed25519, expected_public, 32) == 0);
    TSW_CHECK(tsw_hybrid_sign(&secret, (const uint8_t *)"", 0, &signature) == 0);
    TSW_CHECK(memcmp(signature.ed25519, expected_signature, 64) == 0);
    TSW_CHECK(tsw_ed25519_verify(expected_public, expected_signature, (const uint8_t *)"", 0) == 0);
    expected_signature[10] ^= 1;
    TSW_CHECK(tsw_ed25519_verify(expected_public, expected_signature, (const uint8_t *)"", 0) != 0);
}

/* mldsa-native's own deterministic ML-DSA-65 vectors (examples/basic_deterministic). */
static void test_mldsa65_known_answer(void) {
    static uint8_t public_key[MLDSA65_PUBLICKEYBYTES], secret_key[MLDSA65_SECRETKEYBYTES], signature[MLDSA65_BYTES];
    uint8_t prefix[TEST_VECTOR_CTX_LEN + 2];
    TSW_CHECK(tsw_mldsa_keypair_internal(public_key, secret_key, test_vector_rnd) == 0);
    TSW_CHECK(memcmp(public_key, test_vector_pk, sizeof public_key) == 0);
    TSW_CHECK(memcmp(secret_key, test_vector_sk, sizeof secret_key) == 0);
    prefix[0] = 0;
    prefix[1] = TEST_VECTOR_CTX_LEN;
    memcpy(prefix + 2, TEST_VECTOR_CTX, TEST_VECTOR_CTX_LEN);
    TSW_CHECK(tsw_mldsa_signature_internal(signature, (const uint8_t *)TEST_VECTOR_MSG, TEST_VECTOR_MSG_LEN, prefix, sizeof prefix,
                                           test_vector_rnd, secret_key, 0) == 0);
    TSW_CHECK(memcmp(signature, test_vector_sig, sizeof signature) == 0);
    TSW_CHECK(tsw_mldsa_verify(test_vector_sig, (const uint8_t *)TEST_VECTOR_MSG, TEST_VECTOR_MSG_LEN,
                               (const uint8_t *)TEST_VECTOR_CTX, TEST_VECTOR_CTX_LEN, test_vector_pk) == 0);
}

typedef struct {
    tsw_hybrid_secret secret;
    tsw_byte_buffer   key_set_bytes;
    tsw_key_set       key_set;
} publisher;

static void publisher_make(publisher *out) {
    tsw_hybrid_public keys;
    tsw_byte_buffer_init(&out->key_set_bytes);
    TSW_CHECK(tsw_hybrid_secret_generate(&out->secret) == 0);
    TSW_CHECK(tsw_hybrid_public_derive(&out->secret, &keys) == 0);
    TSW_CHECK(tsw_key_set_encode(&keys, &out->key_set_bytes) == 0);
    TSW_CHECK(tsw_key_set_parse(out->key_set_bytes.bytes, out->key_set_bytes.length, &out->key_set) == 0);
}

static tsw_release release_for(const publisher *signer, const char *name, int64_t seq, uint8_t manifest_byte) {
    tsw_release release;
    memset(&release, 0, sizeof release);
    memcpy(release.key_set_id, signer->key_set.id, 32);
    snprintf(release.name, sizeof release.name, "%s", name);
    release.seq = seq;
    memset(release.manifest_id, manifest_byte, 32);
    release.manifest_size = 1234;
    release.algorithms = TSW_ALGORITHMS_REQUIRED;
    return release;
}

/* The body encoding written out by hand, so a test can sign it under any rule. */
static void write_body(const tsw_release *release, tsw_byte_buffer *out) {
    tsw_bencode_writer writer;
    tsw_bencode_writer_init(&writer, out);
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "alg");
    tsw_algorithm_list_write(&writer, release->algorithms);
    tsw_bencode_write_key(&writer, "key");
    tsw_bencode_write_string(&writer, release->key_set_id, 32);
    tsw_bencode_write_key(&writer, "manifest");
    tsw_bencode_write_string(&writer, release->manifest_id, 32);
    tsw_bencode_write_key(&writer, "manifest size");
    tsw_bencode_write_integer(&writer, (int64_t)release->manifest_size);
    tsw_bencode_write_key(&writer, "name");
    tsw_bencode_write_text(&writer, release->name);
    tsw_bencode_write_key(&writer, "seq");
    tsw_bencode_write_integer(&writer, release->seq);
    tsw_bencode_write_key(&writer, "tensorswarm-release");
    tsw_bencode_write_integer(&writer, 1);
    tsw_bencode_end(&writer);
}

static void write_record(const tsw_byte_buffer *body, const tsw_signature_object *signature, tsw_byte_buffer *out) {
    tsw_bencode_writer writer;
    tsw_bencode_writer_init(&writer, out);
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "release");
    tsw_bencode_write_string(&writer, body->bytes, body->length);
    tsw_bencode_write_key(&writer, "sig");
    tsw_signature_object_write(&writer, signature);
    tsw_bencode_end(&writer);
}

/* A record whose body is signed as `type` and whose signature object then lists only `listed` algorithms. */
static int verify_tampered(const publisher *signer, const tsw_release *release, tsw_signed_type type, unsigned listed) {
    tsw_byte_buffer body, record;
    tsw_byte_buffer_init(&body);
    tsw_byte_buffer_init(&record);
    tsw_signature_object signature;
    tsw_release out;
    write_body(release, &body);
    int result = -2;
    if (tsw_signature_object_sign(type, body.bytes, body.length, &signer->secret, signer->key_set.id, &signature) == 0) {
        signature.algorithms = listed;
        write_record(&body, &signature, &record);
        result = tsw_release_verify(record.bytes, record.length, &signer->key_set, release->name, &out);
    }
    tsw_byte_buffer_free(&body);
    tsw_byte_buffer_free(&record);
    return result;
}

static void test_release_round_trip(const publisher *signer, const publisher *other) {
    tsw_byte_buffer record;
    tsw_byte_buffer_init(&record);
    tsw_release release = release_for(signer, "qwen3-0.6b", 7, 0xab), out;
    TSW_CHECK(tsw_release_sign(&release, &signer->secret, &record) == 0);
    TSW_CHECK(record.length <= TSW_RELEASE_MAX_SIZE);
    TSW_CHECK(tsw_release_verify(record.bytes, record.length, &signer->key_set, "qwen3-0.6b", &out) == 0);
    TSW_CHECK(out.seq == 7 && out.manifest_size == 1234 && out.manifest_id[0] == 0xab);
    TSW_CHECK(tsw_release_verify(record.bytes, record.length, &signer->key_set, "qwen3-0.6c", &out) != 0);   /* name */
    TSW_CHECK(tsw_release_verify(record.bytes, record.length, &other->key_set, "qwen3-0.6b", &out) != 0);    /* key set */
    /* Every single-byte flip in the record is refused (parse, binding or signature). */
    int accepted = 0;
    for (size_t i = 0; i < record.length; i += 7) {
        record.bytes[i] ^= 0x20;
        accepted += tsw_release_verify(record.bytes, record.length, &signer->key_set, "qwen3-0.6b", &out) == 0;
        record.bytes[i] ^= 0x20;
    }
    TSW_CHECK(accepted == 0);
    tsw_byte_buffer_free(&record);
}

static void test_downgrade_and_domain(const publisher *signer) {
    tsw_release release = release_for(signer, "model", 1, 0x11);
    TSW_CHECK(verify_tampered(signer, &release, TSW_SIGNED_RELEASE, TSW_ALGORITHMS_REQUIRED) == 0);   /* the control */
    TSW_CHECK(verify_tampered(signer, &release, TSW_SIGNED_MANIFEST, TSW_ALGORITHMS_REQUIRED) != 0);  /* wrong domain tag */
    TSW_CHECK(verify_tampered(signer, &release, TSW_SIGNED_KEY_SET, TSW_ALGORITHMS_REQUIRED) != 0);
    TSW_CHECK(verify_tampered(signer, &release, TSW_SIGNED_RELEASE, TSW_ALGORITHM_ED25519) != 0);     /* ML-DSA dropped */
    TSW_CHECK(verify_tampered(signer, &release, TSW_SIGNED_RELEASE, TSW_ALGORITHM_MLDSA65) != 0);     /* Ed25519 dropped */
    release.algorithms = TSW_ALGORITHM_ED25519;   /* body and signature both list Ed25519 only */
    TSW_CHECK(verify_tampered(signer, &release, TSW_SIGNED_RELEASE, TSW_ALGORITHM_ED25519) != 0);
    TSW_CHECK(verify_tampered(signer, &release, TSW_SIGNED_RELEASE, TSW_ALGORITHMS_REQUIRED) != 0);   /* body differs from sig */
    release.algorithms = TSW_ALGORITHMS_REQUIRED;
}

/* A valid signature object as bytes, then hand edits of its algorithm list. */
static void test_signature_object_edits(const publisher *signer) {
    tsw_signature_object signature, parsed;
    tsw_byte_buffer bytes;
    tsw_byte_buffer_init(&bytes);
    TSW_CHECK(tsw_signature_object_sign(TSW_SIGNED_MANIFEST, (const uint8_t *)"m", 1, &signer->secret, signer->key_set.id, &signature) == 0);
    tsw_bencode_writer writer;
    tsw_bencode_writer_init(&writer, &bytes);
    tsw_signature_object_write(&writer, &signature);
    TSW_CHECK(tsw_signature_object_parse(bytes.bytes, bytes.length, &parsed) == 0);
    TSW_CHECK(tsw_signature_object_verify(&parsed, &signer->key_set, TSW_SIGNED_MANIFEST, (const uint8_t *)"m", 1) == 0);
    TSW_CHECK(tsw_signature_object_verify(&parsed, &signer->key_set, TSW_SIGNED_MANIFEST, (const uint8_t *)"n", 1) != 0);
    /* Edits of "alg" (same lengths keep the rest of the encoding valid). */
    static const struct { const char *from, *to; } edits[] = {
        { "l7:ed255199:ml-dsa-65e", "l9:ml-dsa-657:ed25519e" },   /* reordered */
        { "l7:ed255199:ml-dsa-65e", "l7:ed255199:ml-dsa-66e" },   /* unknown id */
        { "l7:ed255199:ml-dsa-65e", "l7:ed255197:ed25519e  " },   /* repeated (and trailing junk) */
    };
    for (size_t e = 0; e < sizeof edits / sizeof edits[0]; e++) {
        uint8_t *copy = malloc(bytes.length);
        memcpy(copy, bytes.bytes, bytes.length);
        uint8_t *at = find_bytes(copy, bytes.length, edits[e].from, strlen(edits[e].from));
        TSW_CHECK(at != NULL);
        if (at) memcpy(at, edits[e].to, strlen(edits[e].to));
        TSW_CHECK(tsw_signature_object_parse(copy, bytes.length, &parsed) != 0);
        free(copy);
    }
    /* "alg" shortened to Ed25519 while the ML-DSA signature stays in "sig": refused at parse. */
    tsw_byte_buffer edited;
    tsw_byte_buffer_init(&edited);
    const uint8_t *at = find_bytes(bytes.bytes, bytes.length, "l7:ed255199:ml-dsa-65e", 22);
    TSW_CHECK(at != NULL);
    if (at) {
        tsw_byte_buffer_append(&edited, bytes.bytes, (size_t)(at - bytes.bytes));
        tsw_byte_buffer_append_text(&edited, "l7:ed25519e");
        tsw_byte_buffer_append(&edited, at + 22, bytes.length - (size_t)(at - bytes.bytes) - 22);
        TSW_CHECK(tsw_signature_object_parse(edited.bytes, edited.length, &parsed) != 0);
    }
    tsw_byte_buffer_free(&edited);
    tsw_byte_buffer_free(&bytes);
}

static void test_key_set_parse(const publisher *signer) {
    tsw_key_set parsed;
    const tsw_byte_buffer *bytes = &signer->key_set_bytes;
    TSW_CHECK(bytes->length < TSW_KEY_SET_MAX_SIZE);
    uint8_t *copy = malloc(bytes->length + 16);
    memcpy(copy, bytes->bytes, bytes->length);
    uint8_t *at = find_bytes(copy, bytes->length, "18:tensorswarm-keyseti1e", 24);
    TSW_CHECK(at != NULL);
    if (at) {
        at[22] = '2';   /* version 2 */
        TSW_CHECK(tsw_key_set_parse(copy, bytes->length, &parsed) != 0);
        at[22] = '1';
    }
    TSW_CHECK(tsw_key_set_parse(copy, bytes->length, &parsed) == 0);
    TSW_CHECK(tsw_key_set_parse(copy, bytes->length - 1, &parsed) != 0);
    at = find_bytes(copy, bytes->length, "7:ed2551932:", 12);   /* the key's length, edited */
    TSW_CHECK(at != NULL);
    if (at) {
        at[10] = '1';
        TSW_CHECK(tsw_key_set_parse(copy, bytes->length, &parsed) != 0);
    }
    free(copy);
}

static void test_names(void) {
    uint8_t id[32] = { 1 }, a[32], b[32];
    TSW_CHECK(tsw_release_name_valid("Qwen3.6-35B-A3B_q8"));
    TSW_CHECK(!tsw_release_name_valid(""));
    TSW_CHECK(!tsw_release_name_valid("."));
    TSW_CHECK(!tsw_release_name_valid(".."));
    TSW_CHECK(!tsw_release_name_valid("a/b"));
    TSW_CHECK(!tsw_release_name_valid("a b"));
    char long_name[TSW_RELEASE_NAME_MAX + 2];
    memset(long_name, 'x', sizeof long_name - 1);
    long_name[sizeof long_name - 1] = '\0';
    TSW_CHECK(!tsw_release_name_valid(long_name));
    long_name[TSW_RELEASE_NAME_MAX] = '\0';
    TSW_CHECK(tsw_release_name_valid(long_name));
    tsw_release_slot(id, "a", a);
    tsw_release_slot(id, "b", b);
    TSW_CHECK(memcmp(a, b, 32) != 0);
}

static void test_replay(const publisher *signer, const char *state_dir) {
    tsw_byte_buffer seq5, seq3, seq6, stored;
    tsw_byte_buffer_init(&seq5);
    tsw_byte_buffer_init(&seq3);
    tsw_byte_buffer_init(&seq6);
    tsw_byte_buffer_init(&stored);
    tsw_release release = release_for(signer, "replay", 5, 0x55), out;
    TSW_CHECK(tsw_release_sign(&release, &signer->secret, &seq5) == 0);
    release = release_for(signer, "replay", 3, 0x33);
    TSW_CHECK(tsw_release_sign(&release, &signer->secret, &seq3) == 0);
    release = release_for(signer, "replay", 6, 0x66);
    TSW_CHECK(tsw_release_sign(&release, &signer->secret, &seq6) == 0);
    TSW_CHECK(tsw_release_store_load(state_dir, &signer->key_set, "replay", &stored, &out) == 1);
    TSW_CHECK(tsw_release_store_offer(state_dir, &signer->key_set, "replay", seq5.bytes, seq5.length) == 1);
    TSW_CHECK(tsw_release_store_offer(state_dir, &signer->key_set, "replay", seq3.bytes, seq3.length) == 0);   /* old record */
    TSW_CHECK(tsw_release_store_offer(state_dir, &signer->key_set, "replay", seq5.bytes, seq5.length) == 0);   /* same seq */
    TSW_CHECK(tsw_release_store_load(state_dir, &signer->key_set, "replay", &stored, &out) == 0 && out.seq == 5);
    seq6.bytes[seq6.length - 10] ^= 1;   /* inside the ML-DSA signature */
    TSW_CHECK(tsw_release_store_offer(state_dir, &signer->key_set, "replay", seq6.bytes, seq6.length) == -1);
    seq6.bytes[seq6.length - 10] ^= 1;
    TSW_CHECK(tsw_release_store_offer(state_dir, &signer->key_set, "replay", seq6.bytes, seq6.length) == 1);
    TSW_CHECK(tsw_release_store_load(state_dir, &signer->key_set, "replay", &stored, &out) == 0 && out.seq == 6 &&
              out.manifest_id[0] == 0x66);
    TSW_CHECK(tsw_key_set_store_save(state_dir, signer->key_set_bytes.bytes, signer->key_set_bytes.length) == 0);
    tsw_key_set loaded;
    TSW_CHECK(tsw_key_set_store_load(state_dir, signer->key_set.id, &stored, &loaded) == 0 &&
              memcmp(loaded.keys.mldsa65, signer->key_set.keys.mldsa65, TSW_MLDSA65_PUBLIC_KEY_SIZE) == 0);
    tsw_byte_buffer_free(&seq5);
    tsw_byte_buffer_free(&seq3);
    tsw_byte_buffer_free(&seq6);
    tsw_byte_buffer_free(&stored);
}

static void test_key_file(const publisher *signer, const char *dir) {
    char path[4096], link_path[4096];
    tsw_hybrid_secret read_back;
    struct stat info;
    snprintf(path, sizeof path, "%s/publisher.key", dir);
    snprintf(link_path, sizeof link_path, "%s/link.key", dir);
    unlink(path);
    unlink(link_path);
    TSW_CHECK(tsw_key_file_write(path, &signer->secret) == 0);
    TSW_CHECK(stat(path, &info) == 0 && (info.st_mode & 0777) == 0600);
    TSW_CHECK(tsw_key_file_write(path, &signer->secret) != 0);   /* never over an existing file */
    TSW_CHECK(tsw_key_file_read(path, &read_back) == 0 && memcmp(&read_back, &signer->secret, sizeof read_back) == 0);
    TSW_CHECK(chmod(path, 0644) == 0 && tsw_key_file_read(path, &read_back) == -2);   /* world-readable */
    TSW_CHECK(chmod(path, 0640) == 0 && tsw_key_file_read(path, &read_back) == -2);   /* group-readable */
    TSW_CHECK(chmod(path, 0600) == 0 && symlink(path, link_path) == 0 && tsw_key_file_read(link_path, &read_back) == -1);
    unlink(link_path);
}

int main(int argc, char **argv) {
    const char *build = argc > 1 ? argv[1] : "build";
    char dir[4096];
    snprintf(dir, sizeof dir, "%s/test_publisher_state", build);
    char command[4200];
    snprintf(command, sizeof command, "rm -rf '%s' && mkdir -p '%s'", dir, dir);
    if (system(command) != 0) return 1;
    test_ed25519_known_answer();
    test_mldsa65_known_answer();
    publisher signer, other;
    publisher_make(&signer);
    publisher_make(&other);
    test_names();
    test_key_set_parse(&signer);
    test_release_round_trip(&signer, &other);
    test_downgrade_and_domain(&signer);
    test_signature_object_edits(&signer);
    test_replay(&signer, dir);
    test_key_file(&signer, dir);
    tsw_byte_buffer_free(&signer.key_set_bytes);
    tsw_byte_buffer_free(&other.key_set_bytes);
    return TSW_TEST_REPORT("test_publisher");
}
