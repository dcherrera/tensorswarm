/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_model_commands.h
 * @brief Whole-model commands: `tswarm seed <dir> --manifest M` (serve a model's files and its manifest, announce
 *        them) and `tswarm get tswarm:m/<id> | --manifest-file M -o DIR` (fetch the manifest from peers, show its
 *        licence, then fetch and verify every file under DIR without following symlinks).
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSWARM_MODEL_COMMANDS_H
#define TSWARM_MODEL_COMMANDS_H

/** `tswarm seed <dir> --manifest M... [--listen PORT] [DHT options]`. @return process exit code. */
int tswarm_seed_model_command(int argc, char **argv);

/** `tswarm get tswarm:m/<id>[?p=..] | --manifest-file M  -o DIR [options]`. @return process exit code. */
int tswarm_get_model_command(int argc, char **argv);

#endif
