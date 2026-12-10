/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_fuzz_publisher_seeds.c
 * @brief Writes fuzz_publisher_seed.h to stdout: a key set, a signed release record and a detached signature
 *        object made from fixed seeds (`make fuzz-publisher-seeds`; the header is committed).
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/publisher/tsw_key_set.h"
#include "../../src/publisher/tsw_release_record.h"
#include "../../src/publisher/tsw_signature_object.h"

#include <stdio.h>
#include <string.h>

static void print_array(const char *name, const uint8_t *bytes, size_t length) {
    printf("static const unsigned char %s[] = {", name);
    for (size_t i = 0; i < length; i++) printf("%s0x%02x,", i % 12 == 0 ? "\n  " : " ", bytes[i]);
    printf("\n};\n\n");
}

int main(void) {
    tsw_hybrid_secret secret;
    tsw_hybrid_public keys;
    tsw_key_set key_set;
    tsw_byte_buffer key_set_bytes, record, signature_bytes;
    tsw_byte_buffer_init(&key_set_bytes);
    tsw_byte_buffer_init(&record);
    tsw_byte_buffer_init(&signature_bytes);
    memset(secret.ed25519_seed, 0x11, sizeof secret.ed25519_seed);
    memset(secret.mldsa65_seed, 0x22, sizeof secret.mldsa65_seed);
    if (tsw_hybrid_public_derive(&secret, &keys) != 0 || tsw_key_set_encode(&keys, &key_set_bytes) != 0 ||
        tsw_key_set_parse(key_set_bytes.bytes, key_set_bytes.length, &key_set) != 0)
        return 1;
    tsw_release release;
    memset(&release, 0, sizeof release);
    memcpy(release.key_set_id, key_set.id, 32);
    snprintf(release.name, sizeof release.name, "fuzz-model");
    release.seq = 3;
    memset(release.manifest_id, 0x33, 32);
    release.manifest_size = 4096;
    release.algorithms = TSW_ALGORITHMS_REQUIRED;
    tsw_signature_object signature;
    if (tsw_release_sign(&release, &secret, &record) != 0 ||
        tsw_signature_object_sign(TSW_SIGNED_MANIFEST, (const uint8_t *)"manifest", 8, &secret, key_set.id, &signature) != 0)
        return 1;
    tsw_bencode_writer writer;
    tsw_bencode_writer_init(&writer, &signature_bytes);
    tsw_signature_object_write(&writer, &signature);
    printf("/* SPDX-License-Identifier: AGPL-3.0-or-later */\n/* Copyright (C) 2026 David (Corey) Herrera */\n/**\n"
           " * @file fuzz_publisher_seed.h\n"
           " * @brief Seeds for the Phase 5 fuzz targets, written by tsw_fuzz_publisher_seeds (fixed key seeds 0x11 / 0x22).\n"
           " *\n * @status None\n * @issues None\n * @todo None\n */\n\n");
    print_array("fuzz_seed_key_set", key_set_bytes.bytes, key_set_bytes.length);
    print_array("fuzz_seed_release", record.bytes, record.length);
    print_array("fuzz_seed_signature", signature_bytes.bytes, signature_bytes.length);
    printf("#define FUZZ_SEED_RELEASE_NAME \"fuzz-model\"\n");
    return 0;
}
