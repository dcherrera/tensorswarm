/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_ingot_decode.h
 * @brief Ingot transfer form (spec §6.4): the verified `.ingot` prefix is fed in order, while it downloads, into
 *        foundry's streaming decoder on its own thread (through a pipe: no extra read of the `.ingot`, bounded memory).
 *        The rebuilt file goes to `<output>.decode`, capped at the expected size, and is renamed into place only if its
 *        sha256 (computed here, independently of the decoder's own checks) is the original's.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_INGOT_DECODE_H
#define TSW_INGOT_DECODE_H

#include <stddef.h>
#include <stdint.h>

typedef struct tsw_ingot_decoder tsw_ingot_decoder;

/** Starts a decoder that will rebuild the file of expected sha256/size at output_path. @return it, or NULL. */
tsw_ingot_decoder *tsw_ingot_decoder_start(const char *output_path, const uint8_t sha256[32], uint64_t size, uint64_t ingot_size,
                                           int threads);

#define TSW_INGOT_MAX_DIRECTORY (64u << 20)   /* largest .ingot directory accepted (a 4096-tensor model needs < 1 MiB) */

/**
 * Checks an .ingot header before decoding: version 2..5, file size = the record's, source size (and sha256, when
 * given) = the original's, directory inside the file and ≤ TSW_INGOT_MAX_DIRECTORY, entry count possible for its
 * size. This bounds what the decoder allocates for the directory. @return 1 accepted, 0 refused.
 */
int tsw_ingot_header_is_bounded(const uint8_t *bytes, size_t length, uint64_t ingot_size, uint64_t source_size,
                               const uint8_t *source_sha256);

/** Feeds the next verified bytes of the `.ingot` (a tsw_fetch verified-prefix callback). @return 0, or -1 (decoder gone). */
int tsw_ingot_decoder_feed(void *decoder, const uint8_t *bytes, size_t length);

/**
 * Ends the input (fetch_succeeded = 0: the download failed), waits for the decoder, checks size and sha256, and renames
 * the result into place. Frees the decoder. @return 0 rebuilt and verified; -1 otherwise (nothing left behind).
 */
int tsw_ingot_decoder_finish(tsw_ingot_decoder *decoder, int fetch_succeeded);

/**
 * Reads an `.ingot` file's header. @return 0 with *version set and *has_base (delta form), or -1 (not an .ingot).
 */
int tsw_ingot_read_header(const char *path, uint32_t *version, int *has_base);

#endif
