/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_privacy.c
 * @brief Implementation of the privacy modes and the first-use notice (spec §12).
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tswarm_privacy.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const char *const mode_names[] = { "seed", "leech", "web" };

int tswarm_mode_parse(const char *text, tswarm_mode *mode) {
    for (int i = 0; i < 3; i++)
        if (strcmp(text, mode_names[i]) == 0) {
            *mode = (tswarm_mode)i;
            return 0;
        }
    return -1;
}

const char *tswarm_mode_name(tswarm_mode mode) {
    return mode_names[mode <= TSWARM_MODE_WEB ? mode : TSWARM_MODE_SEED];
}

void tswarm_mode_apply(tswarm_mode mode, int *no_seed, tswarm_dht_options *dht) {
    if (mode == TSWARM_MODE_SEED) return;
    *no_seed = 1;
    if (mode != TSWARM_MODE_WEB) return;
    dht->enabled = 0;
    dht->lsd_enabled = 0;
    dht->pex_enabled = 0;
    dht->utp_enabled = 0;
    dht->utp_only = 0;
    dht->map_port = 0;
    dht->relay_count = 0;
    dht->relay_links = 0;
}

void tswarm_first_use_notice(tswarm_dht_options *dht, tswarm_mode mode) {
    char path[4096];
    if (mode == TSWARM_MODE_WEB || tswarm_dht_state_file(dht, "notice_shown", path, sizeof path) != 0) return;
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0 && errno == EEXIST) return;   /* shown before */
    if (fd >= 0) close(fd);                  /* else unrecorded: shown again next time */
    fprintf(stderr,
            "tswarm: first use. TensorSwarm is peer to peer: anyone who looks up a file can see that your address\n"
            "  holds it, and peers you connect to see your address. `get` seeds what it downloads (up to --seed-ratio,\n"
            "  default 1.0) unless --no-seed. --mode leech never announces or serves; --mode web uses web seeds only.\n"
            "  (Shown once; state in %s.)\n", path);
}
