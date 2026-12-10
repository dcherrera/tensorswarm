/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_file_type.h
 * @brief Which files TensorSwarm moves (spec §11 allow-list: no pickle, no code), the path rules for names that
 *        come from manifests or peers (spec §18.4), and the role guessed from a file name.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_FILE_TYPE_H
#define TSW_FILE_TYPE_H

#define TSW_PATH_MAX_LENGTH 255

typedef enum {
    TSW_ROLE_WEIGHTS,
    TSW_ROLE_CONFIG,
    TSW_ROLE_TOKENIZER,
    TSW_ROLE_LICENCE,
    TSW_ROLE_OTHER,
    TSW_ROLE_COUNT,
} tsw_file_role;

/**
 * A relative path safe to join under an output directory: 1..255 bytes of [A-Za-z0-9._-/], no leading or trailing
 * "/", no empty, "." or ".." component, no component starting with "-". @return 1 safe, 0 not.
 */
int tsw_path_is_safe(const char *path);

/**
 * The file's last component is an allowed type: weights (.safetensors, .gguf, .ingot), config and tokenizer text
 * (.json, .txt, .model, .tiktoken, .jinja, .md), or a licence / readme name (LICENSE, LICENCE, COPYING, NOTICE,
 * README, with any of those extensions). Pickle (.bin, .pt, .pth, .pkl, .ckpt), code and anything else is refused.
 * @return 1 allowed, 0 refused.
 */
int tsw_file_type_is_allowed(const char *path);

/** Role guessed from the file name (weights, tokenizer, licence, config, other). */
tsw_file_role tsw_file_type_guess_role(const char *path);

/** "weights", "config", "tokenizer", "licence", "other"; NULL for an invalid role. */
const char *tsw_file_role_name(tsw_file_role role);

/** @return the role named by text (length bytes), or -1. */
int tsw_file_role_parse(const char *text, unsigned long length);

#endif
