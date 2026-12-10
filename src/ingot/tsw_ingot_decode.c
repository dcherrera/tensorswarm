/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_ingot_decode.c
 * @brief Implementation of the streaming Ingot decode (pipe + decoder thread, output placed by offset and read back)
 *        and the header reader.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_ingot_decode.h"
#include "../hash/tsw_sha256.h"

#include "ingot/container/ingot_format.h"
#include "ingot/container/ingot_header.h"
#include "ingot/container/ingot_stream.h"
#include "ingot/core/ingot_error.h"
#include "ingot/core/ingot_input.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct tsw_ingot_decoder {
    char               output_path[4096];
    char               decode_path[4200];
    uint8_t            expected_sha256[32];
    uint64_t           expected_size;
    uint64_t           ingot_size;         /* the .ingot record's size: bounds the header's offsets */
    int                header_checked;
    int                threads;
    int                pipe_read;
    int                pipe_write;
    int                output_fd;
    uint64_t           written;
    tsw_sha256_context sha;
    int                decode_result;
    pthread_t          thread;
};

/* The rebuilt file in order (the decoder places the bytes with write_at): capped at the expected size and hashed
 * here, independently of the decoder. */
static int observe_output(void *context, const void *bytes, size_t length) {
    tsw_ingot_decoder *decoder = context;
    if (decoder->written + length > decoder->expected_size) return -INGOT_ECORRUPT;
    tsw_sha256_update(&decoder->sha, bytes, length);
    decoder->written += length;
    return 0;
}

/* Places decoded bytes in the .decode file; tensors decoded ahead of the output land at their offset. */
static int write_output_at(void *context, uint64_t offset, const void *bytes, size_t length) {
    tsw_ingot_decoder *decoder = context;
    if (offset > decoder->expected_size || length > decoder->expected_size - offset) return -INGOT_ECORRUPT;
    const uint8_t *cursor = bytes;
    while (length > 0) {
        ssize_t wrote = pwrite(decoder->output_fd, cursor, length, (off_t)offset);
        if (wrote < 0 && errno == EINTR) continue;
        if (wrote <= 0) return -INGOT_EIO;
        cursor += wrote;
        offset += (uint64_t)wrote;
        length -= (size_t)wrote;
    }
    return 0;
}

/* Reads placed bytes back: match sources for later tensors (hash-checked by the decoder), and early tensors when
 * the output reaches them. So nothing decoded is held in memory beyond one tensor's sources. */
static int read_output_back(void *context, uint64_t offset, void *bytes, size_t length) {
    tsw_ingot_decoder *decoder = context;
    if (offset > decoder->expected_size || length > decoder->expected_size - offset) return -INGOT_ECORRUPT;
    uint8_t *cursor = bytes;
    while (length > 0) {
        ssize_t got = pread(decoder->output_fd, cursor, length, (off_t)offset);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) return -INGOT_EIO;
        cursor += got;
        offset += (uint64_t)got;
        length -= (size_t)got;
    }
    return 0;
}

static void *decode_thread(void *argument) {
    tsw_ingot_decoder *decoder = argument;
    ingot_input *input = NULL;
    decoder->decode_result = ingot_input_open_fd(decoder->pipe_read, 1, &input);
    if (decoder->decode_result == 0) {
        decoder->pipe_read = -1;   /* the input owns it now */
        ingot_stream_options options = { .threads = decoder->threads, .read_back = read_output_back, .read_back_ctx = decoder,
                                         .write_at = write_output_at, .write_at_ctx = decoder };
        decoder->decode_result = ingot_stream_decode(input, observe_output, decoder, &options, NULL);
    }
    ingot_input_close(input);   /* closes the pipe: a writer still feeding gets EPIPE */
    return NULL;
}

tsw_ingot_decoder *tsw_ingot_decoder_start(const char *output_path, const uint8_t sha256[32], uint64_t size, uint64_t ingot_size,
                                           int threads) {
    tsw_ingot_decoder *decoder = calloc(1, sizeof *decoder);
    int fds[2];
    if (!decoder || pipe(fds) != 0) {
        free(decoder);
        return NULL;
    }
    snprintf(decoder->output_path, sizeof decoder->output_path, "%s", output_path);
    snprintf(decoder->decode_path, sizeof decoder->decode_path, "%s.decode", output_path);
    memcpy(decoder->expected_sha256, sha256, 32);
    decoder->expected_size = size;
    decoder->ingot_size = ingot_size;
    decoder->threads = threads > 0 ? threads : 1;
    decoder->pipe_read = fds[0];
    decoder->pipe_write = fds[1];
    tsw_sha256_init(&decoder->sha);
    decoder->output_fd = open(decoder->decode_path, O_RDWR | O_CREAT | O_TRUNC | O_NOFOLLOW, 0644);
    if (decoder->output_fd < 0 || pthread_create(&decoder->thread, NULL, decode_thread, decoder) != 0) {
        if (decoder->output_fd >= 0) {
            close(decoder->output_fd);
            unlink(decoder->decode_path);
        }
        close(fds[0]);
        close(fds[1]);
        free(decoder);
        return NULL;
    }
    return decoder;
}

int tsw_ingot_header_is_bounded(const uint8_t *bytes, size_t length, uint64_t ingot_size, uint64_t source_size,
                               const uint8_t *source_sha256) {
    ingot_file_header header;
    if (length < INGOT_HEADER_BYTES || ingot_header_parse(bytes, length, &header) != 0) return 0;
    if (header.version < 2 || header.version > 5 || header.file_size != ingot_size || header.source_size != source_size) return 0;
    if (header.dir_size > TSW_INGOT_MAX_DIRECTORY || header.dir_offset > ingot_size || header.dir_size > ingot_size - header.dir_offset)
        return 0;
    if (header.entry_count > header.dir_size / INGOT_ENTRY_FIXED_BYTES) return 0;
    return !source_sha256 || memcmp(header.source_sha256, source_sha256, 32) == 0;
}

int tsw_ingot_decoder_feed(void *context, const uint8_t *bytes, size_t length) {
    tsw_ingot_decoder *decoder = context;
    if (!decoder->header_checked) {   /* before any byte reaches the decoder (the first piece holds the header) */
        if (!tsw_ingot_header_is_bounded(bytes, length, decoder->ingot_size, decoder->expected_size, decoder->expected_sha256)) {
            fprintf(stderr, "tswarm: the .ingot header does not fit its record or the original; refused\n");
            return -1;
        }
        decoder->header_checked = 1;
    }
    while (length > 0) {
        ssize_t wrote = write(decoder->pipe_write, bytes, length);
        if (wrote < 0 && errno == EINTR) continue;
        if (wrote <= 0) return -1;
        bytes += wrote;
        length -= (size_t)wrote;
    }
    return 0;
}

int tsw_ingot_decoder_finish(tsw_ingot_decoder *decoder, int fetch_succeeded) {
    close(decoder->pipe_write);   /* end of input: the decoder sees EOF (or truncation after a failed fetch) */
    pthread_join(decoder->thread, NULL);
    if (decoder->pipe_read >= 0) close(decoder->pipe_read);
    uint8_t digest[32];
    tsw_sha256_final(&decoder->sha, digest);
    int result = fetch_succeeded && decoder->decode_result == 0 && decoder->written == decoder->expected_size &&
                 memcmp(digest, decoder->expected_sha256, 32) == 0 ? 0 : -1;
    if (fetch_succeeded && decoder->decode_result != 0)
        fprintf(stderr, "tswarm: Ingot decode failed (%s)\n", ingot_error_name(decoder->decode_result));
    else if (fetch_succeeded && result != 0)
        fprintf(stderr, "tswarm: the Ingot form did not rebuild the original (sha256 or size differs)\n");
    if (fsync(decoder->output_fd) != 0) result = -1;
    close(decoder->output_fd);
    if (result == 0 && rename(decoder->decode_path, decoder->output_path) != 0) result = -1;
    if (result != 0) unlink(decoder->decode_path);
    free(decoder);
    return result;
}

int tsw_ingot_read_header(const char *path, uint32_t *version, int *has_base) {
    uint8_t buffer[INGOT_HEADER_BYTES];
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t got = read(fd, buffer, sizeof buffer);
    close(fd);
    ingot_file_header header;
    if (got < 8 || ingot_header_parse(buffer, (size_t)got, &header) != 0) return -1;
    *version = header.version;
    *has_base = ingot_header_has_base(&header);
    return 0;
}
