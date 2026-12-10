/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_root_blacklist.c
 * @brief Implementation of the claimed-root blacklist file.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_root_blacklist.h"
#include "../hash/tsw_hex.h"

#include <stdio.h>
#include <string.h>

/* @return the number of lines read (stops at the cap); *found set when root is among them. */
static int scan(const char *path, const char *root_text, int *found) {
    *found = 0;
    FILE *file = fopen(path, "r");
    if (!file) return 0;
    char line[80];
    int lines = 0;
    while (lines < TSW_ROOT_BLACKLIST_MAX && fgets(line, sizeof line, file)) {
        lines++;
        if (strncmp(line, root_text, 64) == 0) *found = 1;
    }
    fclose(file);
    return lines;
}

int tsw_root_blacklist_contains(const char *path, const uint8_t root[32]) {
    char text[65];
    int found;
    tsw_hex_encode(root, 32, text);
    scan(path, text, &found);
    return found;
}

int tsw_root_blacklist_add(const char *path, const uint8_t root[32]) {
    char text[65];
    int found;
    tsw_hex_encode(root, 32, text);
    if (scan(path, text, &found) >= TSW_ROOT_BLACKLIST_MAX || found) return 0;
    FILE *file = fopen(path, "a");
    if (!file) return -1;
    int ok = fprintf(file, "%s\n", text) == 65;
    return (fclose(file) == 0 && ok) ? 0 : -1;
}
