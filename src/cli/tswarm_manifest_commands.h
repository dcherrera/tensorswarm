/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_manifest_commands.h
 * @brief `tswarm manifest build | from-hf | show`: make a manifest from a local directory or a Hugging Face repo,
 *        and print one.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSWARM_MANIFEST_COMMANDS_H
#define TSWARM_MANIFEST_COMMANDS_H

#include <stddef.h>
#include <stdint.h>

#include "../manifest/tsw_manifest.h"

/** `tswarm manifest ...` (argv[1] is "manifest"). @return process exit code. */
int tswarm_manifest_command(int argc, char **argv);

/** Reads and parses a manifest file; prints the reason on failure. bytes/length/id optional. @return 0, or -1. */
int tswarm_manifest_load(const char *path, tsw_manifest *manifest, uint8_t id[32], uint8_t **bytes, size_t *length);

/** Prints name, licence and source, the way `get` shows them before a download. */
void tswarm_manifest_print_header(const tsw_manifest *manifest, const uint8_t id[32], size_t length);

#endif
