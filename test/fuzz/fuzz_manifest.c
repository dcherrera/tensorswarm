/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file fuzz_manifest.c
 * @brief Fuzz target: manifest parsing and validation. A manifest that parses must re-encode to the same bytes.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/manifest/tsw_manifest.h"

#include <stdlib.h>
#include <string.h>

#define SEED_FULL "d3:algd4:hash6:sha2564:tree5:bep52e5:filesld4:path11:config.json4:role6:config4:root32:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA6:sha25632:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA4:sizei2eed5:ingotd6:formati3e4:root32:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB6:sha25632:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC4:sizei100000e3:webl20:https://example.com/ee4:path17:model.safetensors4:role7:weights6:sha25632:DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD4:sizei50000e3:webl21:https://example.com/xeee7:licenced4:spdx3:MITe4:name3:t/m4:prev32:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA6:sourced7:hf_repo3:a/b8:revision40:0123456789abcdef0123456789abcdef01234567e11:tensorswarmi1ee"
#define SEED_EMPTY_FILE "d3:algd4:hash6:sha2564:tree5:bep52e5:filesld4:path6:a.json4:role5:other6:sha256" \
    "32:01234567890123456789012345678901" "4:sizei0eee7:licenced4:spdx3:MITe11:tensorswarmi1ee"
#define SEED_VERSION_ONLY "d11:tensorswarmi1ee"

const char *const tsw_fuzz_seeds[] = {
    SEED_FULL,
    SEED_EMPTY_FILE,
    SEED_VERSION_ONLY,
};
const size_t tsw_fuzz_seed_lengths[] = { sizeof SEED_FULL - 1, sizeof SEED_EMPTY_FILE - 1, sizeof SEED_VERSION_ONLY - 1 };
const size_t tsw_fuzz_seed_count = 3;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    tsw_manifest manifest;
    char error[256];
    if (tsw_manifest_parse(data, size, &manifest, error, sizeof error) != 0) return 0;
    tsw_byte_buffer again;
    tsw_byte_buffer_init(&again);
    if (tsw_manifest_encode(&manifest, &again, error, sizeof error) != 0 || again.length != size ||
        memcmp(again.bytes, data, size) != 0)
        abort();   /* an accepted manifest must be canonical */
    for (size_t i = 0; i < manifest.file_count; i++)
        if (!tsw_path_is_safe(manifest.files[i].path) || !tsw_file_type_is_allowed(manifest.files[i].path)) abort();
    tsw_byte_buffer_free(&again);
    tsw_manifest_free(&manifest);
    return 0;
}
