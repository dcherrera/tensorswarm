/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file test_manifest.c
 * @brief Host tests for path rules, the file-type allow-list and manifests: round trip, canonical form, and every
 *        refusal rule (hostile paths, case and file/directory collisions, missing licence, unknown fields, sizes).
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/bencode/tsw_bencode.h"
#include "../../src/hash/tsw_sha256.h"
#include "../../src/manifest/tsw_manifest.h"
#include "tsw_test_check.h"

#include <stdlib.h>
#include <string.h>

static void test_paths(void) {
    static const char *const safe[] = { "model.safetensors", "a/b/c.json", "x-y_z.1.txt", "LICENSE", "a.b/c" };
    static const char *const unsafe[] = { "", "/etc/passwd", "../x.json", "a/../b.json", "a//b.json", "a/./b.json",
                                          "./a.json", "a/", "-rf.json", "a/-b.json", "a b.json", "a\\b.json",
                                          "a\x01.json", "..", ".", "é.json" };
    for (size_t i = 0; i < sizeof safe / sizeof safe[0]; i++) TSW_CHECK(tsw_path_is_safe(safe[i]));
    for (size_t i = 0; i < sizeof unsafe / sizeof unsafe[0]; i++) TSW_CHECK(!tsw_path_is_safe(unsafe[i]));
    char long_path[300];
    memset(long_path, 'a', sizeof long_path);
    long_path[255] = '\0';
    TSW_CHECK(tsw_path_is_safe(long_path));
    long_path[255] = 'a';
    long_path[256] = '\0';
    TSW_CHECK(!tsw_path_is_safe(long_path));
}

static void test_file_types(void) {
    static const char *const allowed[] = { "model-00001-of-00002.safetensors", "x.gguf", "x.ingot", "config.json",
                                           "merges.txt", "tokenizer.model", "cl100k.tiktoken", "chat_template.jinja",
                                           "README.md", "LICENSE", "LICENSE-MIT", "COPYING", "NOTICE", "a/B.SafeTensors" };
    static const char *const refused[] = { "pytorch_model.bin", "x.pt", "x.pth", "x.pkl", "x.ckpt", "modeling.py",
                                           "run.sh", ".gitattributes", "LICENSE.py", "x.exe", "noext", "x.so" };
    for (size_t i = 0; i < sizeof allowed / sizeof allowed[0]; i++) TSW_CHECK(tsw_file_type_is_allowed(allowed[i]));
    for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++) TSW_CHECK(!tsw_file_type_is_allowed(refused[i]));
    TSW_CHECK(tsw_file_type_guess_role("model.safetensors") == TSW_ROLE_WEIGHTS);
    TSW_CHECK(tsw_file_type_guess_role("tokenizer.json") == TSW_ROLE_TOKENIZER);
    TSW_CHECK(tsw_file_type_guess_role("vocab.json") == TSW_ROLE_TOKENIZER);
    TSW_CHECK(tsw_file_type_guess_role("config.json") == TSW_ROLE_CONFIG);
    TSW_CHECK(tsw_file_type_guess_role("LICENSE") == TSW_ROLE_LICENCE);
    TSW_CHECK(tsw_file_type_guess_role("README.md") == TSW_ROLE_OTHER);
}

static void set_file(tsw_manifest *manifest, const char *path, const char *content) {
    tsw_manifest_file *file = tsw_manifest_add_file(manifest, path);
    file->role = tsw_file_type_guess_role(path);
    tsw_file_record_compute_bytes((const uint8_t *)content, strlen(content), &file->record);
    file->has_root = 1;
}

static void sample_manifest(tsw_manifest *manifest) {
    tsw_manifest_init(manifest);
    snprintf(manifest->licence_spdx, sizeof manifest->licence_spdx, "Apache-2.0");
    snprintf(manifest->licence_file, sizeof manifest->licence_file, "LICENSE");
    snprintf(manifest->name, sizeof manifest->name, "test/tiny");
    set_file(manifest, "LICENSE", "licence text");
    set_file(manifest, "model.safetensors", "weights");
    set_file(manifest, "config.json", "{}");
    tsw_manifest_add_web(manifest->files[1].web, &manifest->files[1].web_count, "https://example.com/model.safetensors");
    tsw_manifest_sort_files(manifest);
}

/* Encode must refuse; returns 1 when it did. */
static int encode_refuses(const tsw_manifest *manifest) {
    char error[256];
    tsw_byte_buffer out;
    tsw_byte_buffer_init(&out);
    int refused = tsw_manifest_encode(manifest, &out, error, sizeof error) != 0;
    tsw_byte_buffer_free(&out);
    return refused;
}

static void test_round_trip(void) {
    tsw_manifest manifest, parsed;
    sample_manifest(&manifest);
    char error[256];
    tsw_byte_buffer first, second;
    tsw_byte_buffer_init(&first);
    tsw_byte_buffer_init(&second);
    TSW_CHECK(tsw_manifest_encode(&manifest, &first, error, sizeof error) == 0);
    TSW_CHECK(tsw_manifest_parse(first.bytes, first.length, &parsed, error, sizeof error) == 0);
    TSW_CHECK(parsed.file_count == 3 && strcmp(parsed.files[1].path, "config.json") == 0);
    TSW_CHECK(parsed.files[2].web_count == 1 && strcmp(parsed.files[2].web[0], "https://example.com/model.safetensors") == 0);
    TSW_CHECK(tsw_manifest_encode(&parsed, &second, error, sizeof error) == 0);
    TSW_CHECK(first.length == second.length && memcmp(first.bytes, second.bytes, first.length) == 0);
    /* every byte matters: flipping any one is refused or changes the id */
    uint8_t id[32], flipped_id[32];
    tsw_manifest_id(first.bytes, first.length, id);
    int changed_and_accepted = 0;
    for (size_t i = 0; i < first.length; i++) {
        first.bytes[i] ^= 0x01;
        tsw_manifest probe;
        if (tsw_manifest_parse(first.bytes, first.length, &probe, error, sizeof error) == 0) {
            tsw_manifest_id(first.bytes, first.length, flipped_id);
            changed_and_accepted += memcmp(id, flipped_id, 32) == 0;
            tsw_manifest_free(&probe);
        }
        first.bytes[i] ^= 0x01;
    }
    TSW_CHECK(changed_and_accepted == 0);
    tsw_byte_buffer_free(&first);
    tsw_byte_buffer_free(&second);
    tsw_manifest_free(&parsed);
    tsw_manifest_free(&manifest);
}

static void test_encode_refusals(void) {
    tsw_manifest manifest;
    sample_manifest(&manifest);
    manifest.licence_spdx[0] = '\0';
    TSW_CHECK(encode_refuses(&manifest));                      /* no licence */
    tsw_manifest_free(&manifest);

    sample_manifest(&manifest);
    snprintf(manifest.licence_file, sizeof manifest.licence_file, "config.json");
    TSW_CHECK(encode_refuses(&manifest));                      /* licence file is not a licence entry */
    tsw_manifest_free(&manifest);

    sample_manifest(&manifest);
    set_file(&manifest, "Config.json", "{}");
    tsw_manifest_sort_files(&manifest);
    TSW_CHECK(encode_refuses(&manifest));                      /* differs only in case */
    tsw_manifest_free(&manifest);

    sample_manifest(&manifest);
    set_file(&manifest, "config.json/x.json", "{}");
    tsw_manifest_sort_files(&manifest);
    TSW_CHECK(encode_refuses(&manifest));                      /* file and directory */
    tsw_manifest_free(&manifest);

    sample_manifest(&manifest);
    set_file(&manifest, "a.json", "{}");                       /* not sorted (added last) */
    TSW_CHECK(encode_refuses(&manifest));
    tsw_manifest_free(&manifest);

    sample_manifest(&manifest);
    manifest.files[2].record.pieces_root[0] ^= 1;              /* small file: root must equal sha256 */
    TSW_CHECK(encode_refuses(&manifest));
    tsw_manifest_free(&manifest);

    sample_manifest(&manifest);
    TSW_CHECK(tsw_manifest_add_web(manifest.files[0].web, &manifest.files[0].web_count, "http://example.com/x") != 0);
    TSW_CHECK(tsw_manifest_add_web(manifest.files[0].web, &manifest.files[0].web_count, "file:///etc/passwd") != 0);
    snprintf(manifest.name, sizeof manifest.name, "evil\x1b[2J");
    TSW_CHECK(encode_refuses(&manifest));                      /* terminal escape in the name */
    tsw_manifest_free(&manifest);

    sample_manifest(&manifest);
    manifest.files[1].ingot.present = 1;                       /* Ingot form without size or format */
    TSW_CHECK(encode_refuses(&manifest));
    tsw_manifest_free(&manifest);
}

/* Writes a one-file manifest straight through the bencode writer, bypassing validation (a hostile publisher). */
static void hostile_manifest(tsw_byte_buffer *out, const char *path, const char *extra_key) {
    uint8_t hash[32];
    tsw_sha256_digest("x", 1, hash);
    tsw_bencode_writer writer;
    tsw_bencode_writer_init(&writer, out);
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "alg");
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "hash"); tsw_bencode_write_text(&writer, "sha256");
    tsw_bencode_write_key(&writer, "tree"); tsw_bencode_write_text(&writer, "bep52");
    tsw_bencode_end(&writer);
    if (extra_key && strcmp(extra_key, "evil") < 0) { tsw_bencode_write_key(&writer, extra_key); tsw_bencode_write_integer(&writer, 1); }
    tsw_bencode_write_key(&writer, "files");
    tsw_bencode_begin_list(&writer);
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "path"); tsw_bencode_write_text(&writer, path);
    tsw_bencode_write_key(&writer, "role"); tsw_bencode_write_text(&writer, "weights");
    tsw_bencode_write_key(&writer, "root"); tsw_bencode_write_string(&writer, hash, 32);
    tsw_bencode_write_key(&writer, "sha256"); tsw_bencode_write_string(&writer, hash, 32);
    tsw_bencode_write_key(&writer, "size"); tsw_bencode_write_integer(&writer, 1);
    tsw_bencode_end(&writer);
    tsw_bencode_end(&writer);
    tsw_bencode_write_key(&writer, "licence");
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "spdx"); tsw_bencode_write_text(&writer, "MIT");
    tsw_bencode_end(&writer);
    if (extra_key && strcmp(extra_key, "licence") > 0) { tsw_bencode_write_key(&writer, extra_key); tsw_bencode_write_integer(&writer, 1); }
    tsw_bencode_write_key(&writer, "tensorswarm"); tsw_bencode_write_integer(&writer, 1);
    tsw_bencode_end(&writer);
}

static int parses(const char *path, const char *extra_key) {
    tsw_byte_buffer bytes;
    tsw_byte_buffer_init(&bytes);
    hostile_manifest(&bytes, path, extra_key);
    tsw_manifest manifest;
    char error[256];
    int ok = tsw_manifest_parse(bytes.bytes, bytes.length, &manifest, error, sizeof error) == 0;
    if (ok) tsw_manifest_free(&manifest);
    tsw_byte_buffer_free(&bytes);
    return ok;
}

static void test_hostile_bytes(void) {
    TSW_CHECK(parses("w.safetensors", NULL));                  /* the writer itself is fine */
    static const char *const hostile[] = { "../w.safetensors", "/w.safetensors", "a/../../w.safetensors",
                                           "a//w.safetensors", "w.bin", "evil.py", "a\\..\\w.gguf", "-w.gguf" };
    for (size_t i = 0; i < sizeof hostile / sizeof hostile[0]; i++) TSW_CHECK(!parses(hostile[i], NULL));
    TSW_CHECK(!parses("w.safetensors", "comment"));            /* unknown field */
    TSW_CHECK(!parses("w.safetensors", "nonce"));
    const uint8_t not_bencode[] = "d11:tensorswarmi1ee";
    tsw_manifest manifest;
    char error[256];
    TSW_CHECK(tsw_manifest_parse(not_bencode, sizeof not_bencode - 1, &manifest, error, sizeof error) != 0);
    uint8_t *huge = calloc(TSW_MANIFEST_MAX_BYTES + 1, 1);
    TSW_CHECK(huge && tsw_manifest_parse(huge, TSW_MANIFEST_MAX_BYTES + 1, &manifest, error, sizeof error) != 0);
    free(huge);
}

static void test_lookup_key(void) {
    uint8_t id[32], key[20], again[20], other[20];
    memset(id, 0xab, sizeof id);
    tsw_manifest_lookup_key(id, key);
    tsw_manifest_lookup_key(id, again);
    TSW_CHECK(memcmp(key, again, 20) == 0);
    tsw_file_record_lookup_key(id, other);                     /* K_file of the same 32 bytes: a different key */
    TSW_CHECK(memcmp(key, other, 20) != 0);
}

int main(void) {
    test_paths();
    test_file_types();
    test_round_trip();
    test_encode_refusals();
    test_hostile_bytes();
    test_lookup_key();
    return TSW_TEST_REPORT("test_manifest");
}
