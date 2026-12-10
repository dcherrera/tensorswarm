/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file fuzz_ingot.c
 * @brief Fuzz target: foundry's streaming Ingot decoder as tswarm drives it (forward-only input, capped output). The
 *        `.ingot` bytes are anchored by the manifest, but a hostile publisher chooses them.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "fuzz_ingot_seed.h"
#include "../../src/ingot/tsw_ingot_decode.h"

#include "ingot/container/ingot_header.h"
#include "ingot/container/ingot_stream.h"
#include "ingot/core/ingot_error.h"
#include "ingot/core/ingot_input.h"

#include <stdint.h>
#include <string.h>

const char *const tsw_fuzz_seeds[] = { (const char *)fuzz_ingot_seed };
const size_t tsw_fuzz_seed_lengths[] = { sizeof fuzz_ingot_seed };
const size_t tsw_fuzz_seed_count = 1;

typedef struct {
    const uint8_t *data;
    size_t         size;
    size_t         position;
    uint64_t       written;
} fuzz_stream;

static int read_input(void *context, void *buffer, size_t n, size_t *got) {
    fuzz_stream *stream = context;
    size_t left = stream->size - stream->position;
    *got = n < left ? n : left;
    memcpy(buffer, stream->data + stream->position, *got);
    stream->position += *got;
    return 0;
}

static int discard_output(void *context, const void *buffer, size_t n) {
    fuzz_stream *stream = context;
    (void)buffer;
    stream->written += n;
    return stream->written > (64u << 20) ? -INGOT_ECORRUPT : 0;   /* tswarm caps output at the original size */
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ingot_file_header header;   /* tswarm checks the header against the records before decoding */
    if (ingot_header_parse(data, size, &header) != 0 || header.source_size > (64u << 20) ||
        !tsw_ingot_header_is_bounded(data, size, size, header.source_size, NULL))
        return 0;
    fuzz_stream stream = { data, size, 0, 0 };
    ingot_input *input = NULL;
    if (ingot_input_open_callback(read_input, &stream, &input) != 0) return 0;
    ingot_stream_options options = { .threads = 1 };
    ingot_stream_decode(input, discard_output, &stream, &options, NULL);
    ingot_input_close(input);
    return 0;
}
