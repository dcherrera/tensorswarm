/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_publisher_commands.h
 * @brief Publisher names in the `tswarm` CLI (spec §4.5): `keygen`, `publish`, `resolve`, `get tswarm:k/...`, and
 *        the stored release records a seeder serves next to the manifests they name.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSWARM_PUBLISHER_COMMANDS_H
#define TSWARM_PUBLISHER_COMMANDS_H

#include <stddef.h>

#include "../transfer/tsw_seeder.h"
#include "tswarm_dht_commands.h"

/** `tswarm keygen -o DIR`: DIR/publisher.key (0600) and DIR/publisher.keyset. @return process exit code. */
int tswarm_keygen_command(int argc, char **argv);

/** `tswarm publish <manifest file> --key DIR --name NAME [--seq N] [--state-dir D]`. @return process exit code. */
int tswarm_publish_command(int argc, char **argv);

/** `tswarm resolve tswarm:k/<key set id>/<name> [--peer HOST:PORT]... [discovery options]`. @return exit code. */
int tswarm_resolve_command(int argc, char **argv);

/** `tswarm get tswarm:k/<key set id>/<name> -o DIR [model get options]`: resolve, then get the manifest. */
int tswarm_get_name_command(int argc, char **argv);

/**
 * Appends the stored release record (and its key set) of every name whose newest known release points at one of
 * the listed manifests in objects, as unlisted objects under K_pub. @return objects now held.
 */
size_t tswarm_publisher_add_releases(tswarm_dht_options *dht, tsw_served_manifest *objects, size_t count, size_t capacity);

#endif
