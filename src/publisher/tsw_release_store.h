/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_release_store.h
 * @brief What a client remembers about publisher names, under its state directory: key sets by id
 *        (`keysets/<id hex>`, checked against the id) and the highest verified release record per name
 *        (`names/<slot hex>.release`). An offered record replaces the stored one only when it verifies and its seq
 *        is higher, so an old record served later is never taken back (spec §18.4, replay).
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_RELEASE_STORE_H
#define TSW_RELEASE_STORE_H

#include <stddef.h>
#include <stdint.h>

#include "../buffer/tsw_byte_buffer.h"
#include "tsw_key_set.h"
#include "tsw_release_record.h"

/** Saves key set bytes under their id (directories created 0700). @return 0, or -1. */
int tsw_key_set_store_save(const char *state_dir, const uint8_t *bytes, size_t length);

/** Loads and parses the key set with this id. @return 0 found and valid; 1 not stored; -1 unreadable or invalid. */
int tsw_key_set_store_load(const char *state_dir, const uint8_t id[32], tsw_byte_buffer *bytes, tsw_key_set *key_set);

/** Loads the stored record for (key_set, name) and verifies it. @return 0 valid; 1 none; -1 unreadable or invalid. */
int tsw_release_store_load(const char *state_dir, const tsw_key_set *key_set, const char *name, tsw_byte_buffer *bytes,
                           tsw_release *release);

/**
 * Offers a candidate record. It is stored when it verifies against key_set and name and its seq is higher than the
 * stored one's. @return 1 stored (new highest), 0 kept the stored one (candidate older or equal), -1 candidate
 * rejected (bad signature, wrong key or name, malformed), -2 cannot write.
 */
int tsw_release_store_offer(const char *state_dir, const tsw_key_set *key_set, const char *name, const uint8_t *bytes,
                            size_t length);

/** Calls visit for every stored record file (bytes unverified; the visitor verifies). @return records visited. */
int tsw_release_store_each(const char *state_dir, void (*visit)(void *context, const uint8_t *bytes, size_t length), void *context);

#endif
