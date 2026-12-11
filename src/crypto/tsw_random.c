/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_random.c
 * @brief Implementation of OS random bytes through `/dev/urandom` (macOS and Linux; no libc extension needed).
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_random.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

int tsw_random_bytes(void *out_bytes, size_t length) {
    uint8_t *out = out_bytes;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        memset(out, 0, length);
        return -1;
    }
    size_t done = 0;
    while (done < length) {
        ssize_t got = read(fd, out + done, length - done);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) break;
        done += (size_t)got;
    }
    close(fd);
    if (done == length) return 0;
    memset(out, 0, length);
    return -1;
}
