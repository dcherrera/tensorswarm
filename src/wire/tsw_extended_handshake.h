/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_extended_handshake.h
 * @brief BEP 10 extended handshake with the `tsw` dictionary (spec §5): the sender's record for the file of this
 *        connection (absent on a manifest-only connection), the manifests it serves, and the `tsw_get` message id.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_EXTENDED_HANDSHAKE_H
#define TSW_EXTENDED_HANDSHAKE_H

#include <stdint.h>

#include "../buffer/tsw_byte_buffer.h"
#include "../record/tsw_file_record.h"

#define TSW_CLIENT_VERSION            "TensorSwarm 0.1"
#define TSW_HANDSHAKE_MAX_MANIFESTS   32
#define TSW_GET_LOCAL_EXTENSION_ID    1     /* the id we ask peers to use for `tsw_get` messages sent to us */
#define TSW_PEX_LOCAL_EXTENSION_ID    2     /* the id we ask peers to use for `ut_pex` (BEP 11) messages sent to us */
#define TSW_HOLEPUNCH_LOCAL_EXTENSION_ID 3  /* the id we ask peers to use for `ut_holepunch` (BEP 55) messages */
#define TSW_METADATA_LOCAL_EXTENSION_ID 4   /* the id we ask peers to use for `ut_metadata` (BEP 9) messages */

typedef struct {
    int             has_record;
    tsw_file_record record;
    uint32_t        request_queue_depth;    /* reqq; 0 when absent */
    uint8_t         tsw_get_id;             /* peer's id for `tsw_get` (m.tsw_get); 0: not supported */
    uint8_t         pex_id;                 /* peer's id for `ut_pex` (m.ut_pex); 0: not supported */
    uint8_t         holepunch_id;           /* peer's id for `ut_holepunch` (m.ut_holepunch); 0: not supported */
    uint8_t         metadata_id;            /* peer's id for `ut_metadata` (m.ut_metadata); 0: not supported */
    uint32_t        metadata_size;          /* `metadata_size`: its info dict size; 0: not told or over the cap */
    uint16_t        listen_port;            /* `p`: the port the peer accepts connections on; 0: not told */
    int             manifest_count;
    uint8_t         manifests[TSW_HANDSHAKE_MAX_MANIFESTS][32];
} tsw_extended_handshake;

/**
 * Encodes our extended handshake. record may be NULL (manifest-only connection); with a record, `ut_metadata` and
 * `metadata_size` (its canonical info dict, BEP 9) are offered too; manifest_ids lists up to
 * TSW_HANDSHAKE_MAX_MANIFESTS ids we serve (extra ones are left out); listen_port 0 leaves `p` out. @return 0, or -1.
 */
int tsw_extended_handshake_encode(const tsw_file_record *record, uint32_t request_queue_depth,
                                  const uint8_t (*manifest_ids)[32], int manifest_count, uint16_t listen_port,
                                  tsw_byte_buffer *out);

/** Decodes a peer's extended handshake; unknown or malformed optional fields are ignored. @return 0, or -1. */
int tsw_extended_handshake_decode(const uint8_t *body, size_t length, tsw_extended_handshake *handshake);

#endif
