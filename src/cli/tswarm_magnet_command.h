/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_magnet_command.h
 * @brief `tswarm magnet`: BitTorrent v2 magnet links (spec §20.1), one per file, for a local file, every file of a
 *        manifest, or a `tswarm:f/` link that carries its root. Any v2 client can then fetch the bytes from our
 *        seeders (they serve the info dict over BEP 9 and piece hashes with proofs over BEP 52).
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSWARM_MAGNET_COMMAND_H
#define TSWARM_MAGNET_COMMAND_H

/** `tswarm magnet ...` (argv[1] is "magnet"). @return process exit code: 0, 1 when a file got no magnet, 2 usage. */
int tswarm_magnet_command(int argc, char **argv);

#endif
