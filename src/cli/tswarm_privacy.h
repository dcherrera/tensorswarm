/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_privacy.h
 * @brief Privacy modes (spec §12): seed (default: announce and serve within the caps), leech (look up, never announce
 *        or serve), web (web seeds only: no DHT, LSD, PEX, uTP or peers); and the first-use notice.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSWARM_PRIVACY_H
#define TSWARM_PRIVACY_H

#include "tswarm_dht_commands.h"

typedef enum { TSWARM_MODE_SEED = 0, TSWARM_MODE_LEECH, TSWARM_MODE_WEB } tswarm_mode;

#define TSWARM_PRIVACY_USAGE \
    "Privacy: --mode seed (default: look up, announce, serve within the caps) | leech (look up only; never announce\n" \
    "  or serve) | web (web seeds only: no DHT, LAN discovery, PEX, uTP or peers)\n"

/** "seed", "leech" or "web". @return 0, or -1. */
int tswarm_mode_parse(const char *text, tswarm_mode *mode);

/** The mode's name ("seed", "leech", "web"). */
const char *tswarm_mode_name(tswarm_mode mode);

/** Leech and web: *no_seed = 1. Web also turns every peer source off in dht (DHT, LSD, PEX, uTP, relays, mapping). */
void tswarm_mode_apply(tswarm_mode mode, int *no_seed, tswarm_dht_options *dht);

/** Prints the first-use notice (peers see your address and files; get seeds by default) once per state dir, then
 *  records that it was shown. Web mode shows nothing (no peer sees the user). */
void tswarm_first_use_notice(tswarm_dht_options *dht, tswarm_mode mode);

#endif
