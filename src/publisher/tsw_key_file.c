/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_key_file.c
 * @brief Implementation of publisher secret key files.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_key_file.h"
#include "../bencode/tsw_bencode.h"
#include "../../third_party/monocypher/monocypher.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define KEY_FILE_MAX_SIZE  256
#define KEY_FILE_MAX_NODES 8

/* Writes the encoding straight into a stack buffer so no heap copy of the seeds is left behind. */
static size_t encode_key(const tsw_hybrid_secret *secret, uint8_t out[KEY_FILE_MAX_SIZE]) {
    static const char head[] = "d7:ed2551932:", middle[] = "9:ml-dsa-6532:", tail[] = "15:tensorswarm-keyi1ee";
    size_t used = 0;
    memcpy(out + used, head, sizeof head - 1);
    used += sizeof head - 1;
    memcpy(out + used, secret->ed25519_seed, 32);
    used += 32;
    memcpy(out + used, middle, sizeof middle - 1);
    used += sizeof middle - 1;
    memcpy(out + used, secret->mldsa65_seed, 32);
    used += 32;
    memcpy(out + used, tail, sizeof tail - 1);
    return used + sizeof tail - 1;
}

int tsw_key_file_write(const char *path, const tsw_hybrid_secret *secret) {
    uint8_t bytes[KEY_FILE_MAX_SIZE];
    size_t length = encode_key(secret, bytes);
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    int result = fd >= 0 ? 0 : -1;
    size_t done = 0;
    while (result == 0 && done < length) {
        ssize_t wrote = write(fd, bytes + done, length - done);
        if (wrote < 0 && errno == EINTR) continue;
        if (wrote <= 0) result = -1;
        else done += (size_t)wrote;
    }
    if (fd >= 0 && fsync(fd) != 0) result = -1;
    if (fd >= 0) close(fd);
    if (result != 0 && fd >= 0) unlink(path);
    crypto_wipe(bytes, sizeof bytes);
    return result;
}

static int read_seed(const tsw_bencode_document *document, const char *key, uint8_t out[32]) {
    long node = tsw_bencode_dict_find(document, 0, key);
    if (node < 0 || document->nodes[node].type != TSW_BENCODE_STRING || document->nodes[node].string_length != 32) return -1;
    memcpy(out, document->nodes[node].string, 32);
    return 0;
}

static int parse_key(const uint8_t *bytes, size_t length, tsw_hybrid_secret *secret) {
    tsw_bencode_node nodes[KEY_FILE_MAX_NODES];
    tsw_bencode_document document = { nodes, KEY_FILE_MAX_NODES, 0 };
    int result = -3;
    if (tsw_bencode_decode(bytes, length, &document) == 0 && nodes[0].type == TSW_BENCODE_DICT && nodes[0].child_count == 6) {
        long version = tsw_bencode_dict_find(&document, 0, "tensorswarm-key");
        if (version >= 0 && nodes[version].type == TSW_BENCODE_INTEGER && nodes[version].integer == 1 &&
            read_seed(&document, "ed25519", secret->ed25519_seed) == 0 && read_seed(&document, "ml-dsa-65", secret->mldsa65_seed) == 0)
            result = 0;
    }
    crypto_wipe(nodes, sizeof nodes);
    return result;
}

int tsw_key_file_read(const char *path, tsw_hybrid_secret *secret) {
    uint8_t bytes[KEY_FILE_MAX_SIZE + 1];
    memset(secret, 0, sizeof *secret);
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return -1;
    struct stat info;
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode)) {
        close(fd);
        return -1;
    }
    if (info.st_mode & (S_IRWXG | S_IRWXO)) {
        close(fd);
        return -2;
    }
    size_t length = 0;
    while (length < sizeof bytes) {
        ssize_t got = read(fd, bytes + length, sizeof bytes - length);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) break;
        length += (size_t)got;
    }
    close(fd);
    int result = length > KEY_FILE_MAX_SIZE ? -3 : parse_key(bytes, length, secret);
    crypto_wipe(bytes, sizeof bytes);
    if (result != 0) tsw_hybrid_secret_wipe(secret);
    return result;
}
