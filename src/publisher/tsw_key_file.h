/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_key_file.h
 * @brief Publisher secret key files: canonical bencode `{"ed25519": seed, "ml-dsa-65": seed, "tensorswarm-key": 1}`,
 *        created mode 0600 (never over an existing file), read only when no group or other permission is set; every
 *        buffer that held secret bytes is wiped.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_KEY_FILE_H
#define TSW_KEY_FILE_H

#include <stddef.h>

#include "../crypto/tsw_hybrid_signature.h"

/** Creates path (mode 0600, O_EXCL, no symlink) holding the secret. @return 0, -1 (exists or cannot write). */
int tsw_key_file_write(const char *path, const tsw_hybrid_secret *secret);

/**
 * Reads the secret. Refuses symlinks, non-regular files and any group / other permission bit.
 * @return 0; -1 cannot open / read; -2 permissions too open; -3 malformed.
 */
int tsw_key_file_read(const char *path, tsw_hybrid_secret *secret);

#endif
