<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# TensorSwarm protocol

Status: draft, changes until the first release. Names below (DHT key tags, extension names) are fixed once released:
changing them splits the network.

TensorSwarm is BitTorrent v2 (BEP 3, 10, 52) with one canonical torrent per file, found by the file's SHA-256.

## 1. File record

A file is described by its **record**:

| Field | Type | Meaning |
|---|---|---|
| `sha256` | 32 bytes | SHA-256 of the whole file: the hash the publisher posts. The file's identity. |
| `size` | integer > 0 | length in bytes. Empty files have no record. |
| `root` | 32 bytes | BEP 52 `pieces root`: Merkle root over 16 KiB blocks. |

The root is a pure function of the bytes: SHA-256 of each 16 KiB block (the last block hashed at its real length),
leaves padded with all-zero hashes to a power of two, pairs hashed upward. A file of one block or less has
`root = sha256`. Our roots, piece layers and info dicts are checked against libtorrent's for the same bytes
(`test/host/test_libtorrent_roots.c`).

## 2. Canonical torrent

Every file has exactly one torrent, so anyone holding the file computes the same infohash. Info dict (bencode, keys
sorted):

```
{ "file tree": { H: { "": { "length": size, "pieces root": root } } },
  "meta version": 2,
  "name": H,
  "piece length": 4194304 }
```

`H` = lowercase hex of `sha256`. Piece length is fixed at 4 MiB. `infohash_v2 = SHA-256(bencode(info))`; the 20-byte
form (first 20 bytes) is used in the handshake and the DHT. libtorrent produces this exact info dict for a file named
`H` with a 4 MiB piece length.

## 3. Lookup keys

| Key | Value (20 bytes) | Who announces |
|---|---|---|
| `K_file` | `SHA-256("tensorswarm-file-v1" ‖ sha256)[0:20]` | every TensorSwarm holder of the file |
| `K_v2` | `infohash_v2[0:20]` | every holder (stock v2 clients find it too) |

A seeder accepts a BEP 3 handshake under either key for a file it holds.

## 4. Peer wire

BEP 3 handshake (68 bytes): `\x13BitTorrent protocol`, 8 reserved bytes with the extension bit (BEP 10: byte 5,
`0x10`) set, the 20-byte key, a random 20-byte peer id (`-TS0001-` + 12 random bytes, new each session).

### 4.1 Extended handshake (BEP 10, message 20, extended id 0)

```
{ "m": {},
  "reqq": <requests the sender accepts in flight>,
  "tsw": { "root": <32 bytes>, "sha256": <32 bytes>, "size": <integer> },
  "v": "TensorSwarm 0.1" }
```

`tsw` carries the sender's record for the file, so a peer found by `sha256` alone tells its root (a **claimed** root,
spec §6.2). A peer whose record names a different sha256 or size is dropped. Stock clients ignore `tsw` (BEP 10:
unknown keys are ignored). Later phases add `ingot` (records of `.ingot` forms) and `manifests` (ids), and the
`tsw_get` message.

### 4.2 Messages used

| Id | Message | Limits enforced |
|---|---|---|
| 0–3 | choke, unchoke, interested, not interested | length 1 |
| 4 | have | length 5 |
| 5 | bitfield | exactly `ceil(pieces / 8)` bytes |
| 6 | request | block ≤ 16 KiB, inside the file |
| 7 | piece | 16 KiB-aligned block inside the requested piece |
| 20 | extended | body ≤ 1 MiB |
| 21 / 22 / 23 | hash request / hashes / hash reject | ≤ 512 hashes per message |

Hash messages (BEP 52) carry a 48-byte header: `pieces root` (32), then big-endian u32 `base layer`, `index`,
`length`, `proof layers`; `hashes` appends `length` hashes and the proof hashes. The piece layer of a 4 MiB-piece file
is base layer 8 (16 KiB × 2⁸).

## 5. Verification

1. The piece layer (from `hashes`) must hash to the root (zero-padded to a power of two) before any piece is used.
2. Each 4 MiB piece is hashed (zero-padded to a full piece subtree) and compared with its piece-layer entry before it
   is written. A file of one piece or less is checked against the root directly. A bad piece drops its source.
3. The whole file's SHA-256 must equal the publisher's before the file is renamed into place.

Web seeds (HTTP Range) go through the same checks.

## 6. DHT

Mainline DHT (BEP 5). Filled in by Phase 2.
