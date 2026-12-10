/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file fuzz_json.c
 * @brief Fuzz target: the JSON parser and the Hugging Face model info, tree and Link-header readers.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/json/tsw_json.h"
#include "../../src/manifest/tsw_hf_listing.h"

#include <string.h>

#define INFO "{\"sha\":\"c1899de289a04d12100db370d81485cdf75e47ca\",\"gated\":false,\"cardData\":{\"license\":[\"mit\"]}," \
             "\"tags\":[\"license:apache-2.0\"],\"k\\u0065y\":\"\\ud83d\\ude00\"}"
#define TREE "[{\"type\":\"file\",\"oid\":\"aa\",\"size\":726,\"path\":\"config.json\"},{\"type\":\"file\",\"size\":15," \
             "\"lfs\":{\"oid\":\"f47f71177f32bcd101b7573ec9171e6a57f4f4d31148d38e382306f42996874b\",\"size\":15}," \
             "\"path\":\"m.safetensors\"},{\"type\":\"directory\",\"path\":\"d\"}]"
#define LINK "Link: <https://h/p1>; rel=\"prev\", <https://h/p3>; rel=\"next\"\r\n"
const char *const tsw_fuzz_seeds[] = { INFO, TREE, LINK, "[1,-2.5e+3,true,false,null]", "\"\\u00e9\"" };
const size_t tsw_fuzz_seed_lengths[] = { sizeof INFO - 1, sizeof TREE - 1, sizeof LINK - 1, 27, 8 };
const size_t tsw_fuzz_seed_count = 5;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static tsw_json_node nodes[4096];
    tsw_json_document document = { nodes, 4096, 0 };
    if (tsw_json_parse(data, size, &document) == 0) {
        char text[64];
        uint64_t number;
        for (size_t i = 0; i < document.node_count; i++) {
            tsw_json_string_copy(&document, (long)i, text, sizeof text);
            tsw_json_unsigned(&document, (long)i, &number);
            if (nodes[i].type == TSW_JSON_OBJECT) tsw_json_object_find(&document, i, "sha");
            tsw_json_child(&document, i, 1);
        }
    }
    char error[128], url[256];
    tsw_hf_listing listing;
    tsw_hf_listing_init(&listing);
    tsw_hf_parse_model_info(data, size, &listing, error, sizeof error);
    tsw_hf_parse_tree(data, size, &listing, error, sizeof error);
    tsw_hf_listing_free(&listing);
    tsw_hf_next_page((const char *)data, size, url, sizeof url);
    return 0;
}
