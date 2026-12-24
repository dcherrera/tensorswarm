| `K_man` | `SHA-256("tensorswarm-manifest-v1" ‖ manifest id)[0:20]` | every holder of the manifest (section 7) |
| `K_pub` | `slot[0:20]`, slot = `SHA-256("tensorswarm-publisher-v1" ‖ key set id ‖ name)` | every holder of a release record (section 11) |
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

### 2.1 Export for stock clients

`tswarm export-torrent` writes `{ "info": <canonical info dict>, "piece layers": { root: layer }, "url-list": [...] }`
(BEP 52 v2-only; `piece layers` only for files over 4 MiB; `url-list` = BEP 19 web seeds, given with `--web`). No
trackers or creation date, so the bytes depend only on the file and the web seeds. A stock v2 client finds TensorSwarm
holders under `K_v2` and saves the file under the name `H`. Checked with libtorrent 2.1: it accepts the torrent,
checks the file complete, and downloads it from `tswarm seed` (`test/reference/lt_check_export.sh`).

### 2.2 Magnet links

`tswarm magnet` prints, per file, `magnet:?xt=urn:btmh:1220<infohash_v2 hex>&dn=<name>&xl=<size>`, then `&ws=` per web
seed and `&x.pe=<host:port>` per peer given (`dn`, `ws` percent-encoded; `x.pe` as is). `dn` is the manifest path
for a model file, else the base name. v2 only: there is no v1 torrent, so no `btih`. A stock client holding only the
magnet asks a holder for the info dict over BEP 9 (section 4.9), checks its SHA-256 against the infohash, then asks
for the piece layer with proofs up to the root (BEP 52, section 4.2). Checked with libtorrent 2.1.3: magnet plus our
seeder as its one peer, DHT off, for 1 B to 2 GiB + 4 MiB + 1 (514 pieces, an uncle hash above the 512-hash range),
byte-equal (`test/reference/lt_check_magnet.sh`).

## 3. Lookup keys

| Key | Value (20 bytes) | Who announces |
|---|---|---|
| `K_file` | `SHA-256("tensorswarm-file-v1" ‖ sha256)[0:20]` | every TensorSwarm holder of the file |
| `K_v2` | `infohash_v2[0:20]` | every holder (stock v2 clients find it too) |
| `K_man` | `SHA-256("tensorswarm-manifest-v1" ‖ manifest id)[0:20]` | every holder of the manifest (section 7) |

A seeder accepts a BEP 3 handshake under either key for a file it holds.

## 4. Peer wire

BEP 3 handshake (68 bytes): `\x13BitTorrent protocol`, 8 reserved bytes with the extension bit (BEP 10: byte 5,
`0x10`) set, the 20-byte key, a random 20-byte peer id (`-TS0001-` + 12 random bytes, new each session).

### 4.1 Extended handshake (BEP 10, message 20, extended id 0)

```
{ "m": { "tsw_get": 1, "ut_holepunch": 3, "ut_metadata": 4, "ut_pex": 2 },   ut_metadata only with a record
  "metadata_size": <bytes of the canonical info dict>,   only with a record (BEP 9)
  "p": <listen port>,   optional
  "reqq": <requests the sender accepts in flight>,
  "tsw": { "manifests": [ <32-byte id>, ... ],   ≤ 32, optional
           "root": <32 bytes>, "sha256": <32 bytes>, "size": <integer> },   absent on a manifest connection
  "v": "TensorSwarm 0.1" }
```

`tsw` carries the sender's record for the file, so a peer found by `sha256` alone tells its root (a **claimed** root,
spec §6.2). A peer whose record names a different sha256 or size is dropped. Stock clients ignore `tsw` (BEP 10:
unknown keys are ignored). `manifests` lists manifests the sender serves; `m.tsw_get` is the id the sender wants
`tsw_get` messages sent to it under (1..255). Later phases add `ingot` (records of `.ingot` forms).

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
is base layer 8 (16 KiB × 2⁸). A seeder answers requests at base layer 8 only: `length` a power of two in
[2, 512], `index` a multiple of it and inside the layer, `proof layers` below the tree height (layers above the piece
layer). The answer is the `length` hashes (padding hashes past the last piece), then one uncle per proof layer from
layer log2(`length`) up, i.e. max(0, `proof layers` − log2(`length`) + 1) hashes: the layers inside the requested
range are omitted but counted, as libtorrent reads BEP 52. Anything else gets `hash reject`.

### 4.3 Connections and `tsw_get`

The 20-byte key of the BEP 3 handshake names what the connection is for: `K_file` or `K_v2` of a held file (record,
full bitfield, blocks, hashes), `K_man` of a held manifest or `K_pub` of a held release record (object connection: no record, no
bitfield; needs the extension bit). On any connection a peer that sent its extended handshake may fetch held objects
(manifests; publisher key sets by id and release records by slot, section 11):

```
request  { "id": <manifest id>, "msg_type": 0, "piece": n }
data     { "data": <bytes>, "id": ..., "msg_type": 1, "piece": n, "total_size": N }
reject   { "id": ..., "msg_type": 2, "piece": n }
```
Sent as extended messages under the receiver's `m.tsw_get` id. Pieces are 16 KiB; `0 < total_size ≤ 1 MiB`, every
piece but the last is exactly 16 KiB, the last holds the rest; `total_size` must not change between pieces. The
downloader keeps the bytes only if their SHA-256 is the id, then parses the manifest (section 7); a peer that sends
other bytes is dropped.

### 4.4 Peer exchange (BEP 11)

Both sides advertise `m.ut_pex` (we ask for id 2) and, when they accept connections, their port as `p`. A seeder
remembers, per file, each peer that told it `p` (address + `p`) for 30 minutes after it was last connected, and sends
each PEX-capable peer of that file a `ut_pex` message at most once a minute: `added` / `added6` (compact, with
`added.f` / `added6.f` flags) for peers not yet told, `dropped` / `dropped6` for peers no longer known. A downloader
reads at most 50 peers per list (a malformed message is ignored), opens them during the download, and keeps one only if
its `tsw` record names the same sha256, size and root. `--no-pex` turns both sides off.

### 4.5 Choking and seeder limits

A seeder unchokes a few interested peers (default 4 regular slots, ranked every 10 s by the rate we upload to them)
plus one optimistic slot that rotates every 30 s to the peer that has waited longest (BEP 3). Requests from a
choked peer are dropped; a downloader that is choked keeps the connection (keep-alive each minute) and waits up to
10 minutes for a slot, its piece going back to the queue. A seeder refuses a connection beyond 40 in total, 4 from
one IP, or 8 still in the handshake; the whole BEP 3 handshake must arrive within 10 s, each message within 30 s of
its first byte, and some message every 2 minutes. Upload rate, monthly volume, active hours and a ratio per file
(bytes uploaded ÷ size) are local caps; outside its hours or over its monthly volume a seeder chokes everyone.

### 4.6 uTP (BEP 29)

The same wire protocol runs over TCP or uTP. A seeder accepts both on its listen port: uTP shares the UDP socket of
its DHT node there (a datagram whose first byte is `d` is a DHT message, anything else goes to uTP), or binds the port
itself when the DHT is off. A downloader connects over TCP first and over uTP when TCP fails (`--utp-only` skips TCP,
`--no-utp` turns uTP off). Packets: BEP 29 version 1, selective acks, at most 1,200 bytes of data per packet (fits the
IPv6 minimum MTU; no path-MTU discovery). Congestion control is LEDBAT: 100 ms delay target, at most 3,000 bytes of
window growth per round trip, slow start until the first loss or delay; the window halves on loss (at most once per
round trip) and drops to one packet on a timeout (max(rtt + 4 rtt_var, 500 ms), doubling, reset when acks progress).
Limits: 255 packets / 306,000 bytes queued to send and 306,000 bytes held on receive per connection (the advertised
window; packets past it are dropped), 128 connections, 32 half-open; an incoming connection is accepted only after its
first data packet acks our random sequence number (so a spoofed SYN costs one small table entry for 10 s). Checked
with libtorrent 2.1.3, TCP off on its side: it downloads from `tswarm seed` over uTP alone, by torrent (16 KiB to
20 MiB; 256 MiB with `LT_BIG=1`) and by magnet, byte-equal, with no TCP connection; a `--no-utp` seeder gives it
nothing (`test/reference/lt_check_utp.sh`). libtorrent opens with an encrypted handshake (MSE), which we do not speak;
it retries in plain text on a new connection.

### 4.7 Port mapping (opt-in)

`--map-port` asks the home gateway to forward the listen port, TCP and UDP: PCP MAP (RFC 6887, lifetime 7200 s,
random nonce kept for renewals and the delete), then NAT-PMP (RFC 6886) when the gateway answers "unsupported
version" or nothing, then UPnP IGD (SSDP search, WANIPConnection:1/2 or WANPPPConnection:1, lease 3600 s, lease 0 when
the device takes only permanent leases). The gateway is the default route's (`--nat-gateway` overrides). Mappings are
renewed at half their lifetime and deleted on SIGINT / SIGTERM; a mapped external port different from the listen
port is the one announced on the DHT. Untrusted input: PCP / NAT-PMP replies must match the request (version,
response bit, opcode, nonce, protocol, internal port); UPnP description and control URLs must be plain http on the
IPv4 address that answered the search; HTTP responses are capped at 64 KiB (8 KiB of headers), chunked coding is
checked, element values must be printable ASCII without `<`, `&` or `"`.

### 4.8 Holepunch (BEP 55)

All peers advertise `m.ut_holepunch` (we ask for id 3). Message: msg_type (0 rendezvous, 1 connect, 2 error),
addr_type (0 IPv4, 1 IPv6), address, port (big-endian), error code (4 bytes, big-endian: 1 no such peer, 2 not
connected, 3 no support, 4 no self). Relay: every seeder. It knows each file peer's endpoint (its UDP source on a uTP
connection, else its `p`) and `p`; a rendezvous naming a peer by either gets a connect with that peer's endpoint, and
the peer gets a connect with the requester's; one rendezvous per peer per 2 s, 4 queued connects per peer; PEX marks
holepunch-capable peers (flag 0x08). Downloader: a PEX peer it cannot reach (TCP, then uTP) is asked for through the
peer that sent the PEX, over uTP (so the relay sees our UDP endpoint); it then connects over uTP to the endpoint in
the connect. Seeder behind a NAT: it keeps up to 2 uTP links to relays (`--relay`, and holders its DHT announces
find unless a port mapping succeeded; `--no-relay-links`), says `p` and not interested, sends keep-alives, and on a
connect starts a uTP connection to the endpoint (at most 10 per minute per link), which opens its NAT so the
downloader's SYN gets through. `--test-unreachable` (tests) emulates a port-restricted NAT on one machine.

### 4.9 Metadata (BEP 9)

On a file connection the seeder offers `m.ut_metadata` (id 4) and `metadata_size` and serves its canonical info dict
(section 2), which is a few hundred bytes, so one piece:

```
request  { "msg_type": 0, "piece": n }
data     { "msg_type": 1, "piece": n, "total_size": N } followed by the piece's bytes
reject   { "msg_type": 2, "piece": n }
```
Sent under the receiver's `m.ut_metadata` id. Pieces are 16 KiB; a piece past the info dict gets `reject`. Received
bodies are decoded with keys in any order; `0 < total_size ≤ 1 MiB`, a data piece is exactly its length, a request or
reject carries nothing after the dict; an unknown `msg_type` is ignored (BEP 9).

## 5. Verification

1. The piece layer (from `hashes`) must hash to the root (zero-padded to a power of two) before any piece is used.
2. Each 4 MiB piece is hashed (zero-padded to a full piece subtree) and compared with its piece-layer entry before it
   is written. A file of one piece or less is checked against the root directly. A bad piece drops its source.
3. The whole file's SHA-256 must equal the publisher's before the file is renamed into place.

Web seeds (HTTP Range) go through the same checks.

Source order (client policy, not wire format): peers first. A web seed takes a piece only when no connected,
unchoking peer has it, or while peers together deliver under a floor (default 1 MiB/s, judged over 10-second
windows). Endgame: once every remaining piece is in flight, a second source may fetch a piece held by one source (a
web stream never doubles another web stream); the first verified copy is written, the other dropped.

## 6. DHT

TensorSwarm uses the existing Mainline DHT (BEP 5, IPv6 per BEP 32): ordinary 20-byte keys, ordinary `get_peers` /
`announce_peer`. No BEP 44 items.

### 6.1 Keys and announces

- A holder also announces each manifest it serves under `K_man` (section 7).
- A holder announces each file under `K_file` and `K_v2` (section 3) with its TCP port (`implied_port` 0), on IPv4
  and IPv6, and again every 30 minutes (BEP 5 sets no peer lifetime; 30 minutes is libtorrent's practice).
- A downloader looks up `K_file`, and `K_v2` when it knows the root. It runs **read-only** (BEP 43: `ro=1`, answers
  no queries, is not added to routing tables).
- Budget: one lookup per key per 30 minutes, i.e. 2 per file. Measured on the public DHT (2026-12-10): a lookup takes
  7–12 s and about 100 queries, ~20 KB sent and ~30 KB received per key.

### 6.2 Messages and limits

- Queries sent: `ping`, `find_node`, `get_peers`, `announce_peer`; client version `v` = `TS\x00\x01`.
- Packets over 1500 bytes are dropped unread; we never send more than 1024 (BEP 32). Keys may arrive in any order
  (other clients); duplicate keys, a transaction id over 16 bytes, a token over 64 bytes or a node id other than 20
  bytes reject the packet. `nodes` / `nodes6` not a multiple of 26 / 38 bytes are ignored.
- Every response we send carries `ip` (BEP 42: the requester's address as we see it).
- Tokens: first 8 bytes of SHA-256(secret ‖ requester IP); the secret rotates every 5 minutes and the previous one
  is still accepted.
- Stored for others: 256 keys × 32 peers, 30-minute expiry. At most 200 responses per second; unknown nodes that
  query us are pinged (at most 10 per second) before they enter the routing table.

### 6.3 Lookups and hardening

- Iterative lookup: 8 queries in flight, 2 s timeout, at most 96 queries per family, at most 64 candidates.
- At most 2 candidates from one /24 (IPv4) or /48 (IPv6) network.
- BEP 42 enforcement: only nodes whose id matches their IP (CRC32C rule; local addresses exempt) count toward the end
  condition (the 8 closest that answered) and receive announces. Nodes that fail the check may hold at most 16
  candidate slots and give at most 8 peers per reply; at most half the peer list (200) comes from them, and peers
  vouched for by checked nodes are tried first.
- A lookup starts from the 8 closest table nodes plus one node from each of 8 other buckets.
- Our id follows BEP 42 once 3 nodes in different /24s agree on our external IPv4 address.
- Routing table: 8 nodes per shared-prefix length, one node per public IP, an id never moves to a new address, a
  checked node replaces an unchecked one in a full bucket.

### 6.4 Bootstrap

In order: nodes saved in `dht.dat`; nodes the user gives (`--dht-node`); the public routers `router.bittorrent.com:6881`,
`router.utorrent.com:6881`, `dht.transmissionbt.com:6881`, `dht.libtorrent.org:25401`, `dht.aelitis.com:6881`
(contacted for nodes, never stored, BEP 5). Any one live node is enough.

`dht.dat` (state directory, default `~/.tensorswarm/`, mode 0600): canonical bencode
`{"id": <20 bytes>, "nodes": <26-byte entries>, "nodes6": <38-byte entries>, "v": 1}`, at most 200 nodes per family.

### 6.5 Claimed roots

A peer found by `K_file` tells its root in the extended handshake. When peers claim different roots, the one held by
the most distinct networks is tried first. With a web seed, one piece is fetched from it and checked against the
claimed tree before any peer data is used; on a mismatch the peers are dropped and the download continues from web
seeds. A root that fails the spot check or the final sha256 is written to `bad_roots` in the state directory and never
used again.

### 6.6 Local Service Discovery (BEP 14)

On the LAN, `BT-SEARCH * HTTP/1.1` datagrams go to `239.192.152.143:6771` and `[ff15::efc0:988f]:6771` (TTL 1) with
`Host`, `Port` (our TCP port), one `Infohash` line per key (40 hex: `K_file`, `K_v2`, `K_man`, up to 16 per datagram)
and a random `cookie` that lets a node skip its own announces. A seeder announces what it holds at start and every
5 minutes, and answers a search for a held key by announcing that key again (at most once per key per 10 s). A
downloader announces the keys it wants and adds the sender of every announce for one of them as a peer; with no DHT
and no other peer it waits 2 s for answers. Datagrams over 1,400 bytes, without `Port` or a key, or with a malformed
known header are dropped. `--no-lsd` turns it off.

## 7. Manifest (a model = a set of files)

Canonical bencode, at most 1 MiB. **Manifest id** = SHA-256 of its bytes; `K_man(id) = SHA-256("tensorswarm-manifest-v1"
‖ id)[0:20]`. A manifest is accepted only if re-encoding it gives the same bytes, so unknown fields, unsorted keys or
files, and empty optional fields are all refused: one id names exactly one meaning. A new field is a new version.

```
{ "alg": { "hash": "sha256", "tree": "bep52" },
  "files": [ { "ingot": {...},          optional, see below
               "path": "model.safetensors",
               "role": "weights" | "config" | "tokenizer" | "licence" | "other",
               "root": 32 bytes,          optional (absent: learned from peers, claimed level)
               "sha256": 32 bytes,
               "size": N,                  0 allowed (empty file: sha256 of no bytes, no root)
               "web": [ "https://...", ... ] }   optional, ≤ 8
           , ... ],                          1..4096, sorted by path (byte order)
  "licence": { "file": "LICENSE", "spdx": "Apache-2.0" },   spdx required; file optional, a role-licence entry
  "name": "Qwen/Qwen3-0.6B",                 optional, printable ASCII
  "prev": 32 bytes,                          optional: id of the previous revision
  "source": { "hf_repo": "org/name", "revision": "<40 lowercase hex>" },   optional
  "tensorswarm": 1 }
```

Ingot form: `{ "base_sha256": 32 bytes (optional, delta), "format": 1..255, "root": 32 bytes, "sha256": 32 bytes,
"size": N > 0, "web": [...] }` — the record of the `.ingot` bytes; it decodes to the file above.

Rules:
- **Paths:** 1..255 bytes of `[A-Za-z0-9._-/]`; no leading or trailing `/`; no empty, `.` or `..` component; no
  component starting with `-`. No two paths may differ only in case, and no path may be both a file and a directory.
- **File types (allow-list):** `.safetensors`, `.gguf`, `.ingot`, `.json`, `.txt`, `.model`, `.tiktoken`, `.jinja`,
  `.md`, and `LICENSE` / `LICENCE` / `COPYING` / `NOTICE` / `README` with no extension or one of those. Pickle (`.bin`,
  `.pt`, `.pth`, `.pkl`, `.ckpt`), code and every other type are refused.
- **Sizes:** a file of at most 16 KiB has root = sha256; files above 2^48 bytes are refused.
- **Web seeds:** `https://` only, printable, ≤ 2048 bytes. With `source`, web seeds are also built as
  `https://huggingface.co/<hf_repo>/resolve/<revision>/<path>` and need not be listed.
- **Licence:** required. `tswarm manifest from-hf` maps Hugging Face licence ids to SPDX (`apache-2.0` →
  `Apache-2.0`), else `LicenseRef-hf-<id>`; it refuses gated and private repos and repos that name no licence.

## 8. Links

```
tswarm:f/<sha256 hex>?s=<size>[&r=<root hex>][&w=<web seed>]...[&p=<host:port>]...
tswarm:m/<manifest id hex>[?s=<size>][&p=<host:port>]...
tswarm:k/<publisher key set id hex>/<name>[?p=<host:port>]...   (section 11)
magnet:?xt=urn:btmh:1220<infohash_v2 hex>[&xl=<size>][&ws=<web seed>][&x.pe=<host:port>]
```
Values are percent-decoded and must decode to printable, non-space bytes; web seeds must be `https://`; `s` and `r`
appear at most once; at most 16 web seeds and 16 peers; links are at most 16 KiB. Unknown parameters are ignored
(magnet `dn`, `tr`).

## 9. Downloading a model

1. Manifest: from `--manifest-file` (its id must equal the link's, if one is given) or from peers (link `p=`,
   `--peer`, holders of `K_man` on the DHT) by `tsw_get`.
2. Its name, licence and source are shown before any file is fetched; a manifest without a licence never parses.
3. Each file is written under the output directory: parent directories are opened one component at a time with
   `O_NOFOLLOW` (created when missing); a symlink or non-directory on the way, or an existing non-regular file at the
   path, refuses that file. `.part` files are opened with `O_NOFOLLOW`; the verified file is renamed into place.
4. Sources per file: the manifest's peers, holders of `K_file` on the DHT, the file's `web` list, and the Hugging Face
   resolve URL built from `source`. Roots in the manifest are anchored.
5. A file already in place with the manifest's size and sha256 is kept. Empty files are created, not fetched.

A magnet link names only `infohash_v2`; it needs `xl` (the size). The first peer whose `tsw` record hashes to that
infohash anchors sha256, size and root (the info dict commits to all three).

## 10. Ingot transfer form

A manifest file may carry `ingot`: the record of an `.ingot` file that decodes (foundry `ingot/`, format versions 2–5)
to exactly that file. The `.ingot` is its own canonical torrent (`K_file` of its sha256), served by holders next to the
original as `<path>.ingot`. A downloader prefers the Ingot form when it has a source and the form needs no base; each
verified `.ingot` piece, in order, streams through a pipe into the decoder while the rest downloads. The rebuilt file
is written to `<path>.decode`, capped at the original's size, hashed independently of the decoder, and renamed into
place only if its sha256 is the original's; otherwise it is deleted and the original is fetched. The `.ingot` is
deleted after decoding unless `--keep-ingot` (to seed the Ingot form). Delta forms (`base_sha256`) are not used yet.

## 11. Publisher names

Optional signed names (spec §4.5, §18.2): `tswarm:k/<key set id>/<name>` resolves to a publisher's newest manifest.
Trust in a key set id comes from where the publisher posts it, never from the network. No BEP 44 mutable items.

**Key set** (canonical bencode, ≤ 4 KiB; key set id = its SHA-256):
```
{ "alg": ["ed25519", "ml-dsa-65"], "ed25519": <32 B>, "ml-dsa-65": <1,952 B>, "tensorswarm-keyset": 1 }
```
**Signature object** over `"tensorswarm-sig-v1" 0x00 <type> 0x00 SHA-256(object bytes)`, type `release`,
`manifest` or `keyset`; Ed25519 (RFC 8032) and ML-DSA-65 (FIPS 204, empty context, hedged):
```
{ "alg": ["ed25519", "ml-dsa-65"], "key": <key set id>, "sig": { "ed25519": <64 B>, "ml-dsa-65": <3,309 B> }, "v": 1 }
```
`alg` holds known ids only, each once, ascending; `sig` holds exactly one signature per listed id. Valid only if the
required set `{ed25519, ml-dsa-65}` is listed and every listed algorithm verifies against the key set.

**Release record** (≤ 16 KiB): `{ "release": <body bytes>, "sig": <signature object, type release> }`, body:
```
{ "alg": [...], "key": <key set id>, "manifest": <manifest id>, "manifest size": 1..1 MiB,
  "name": 1-128 bytes of [A-Za-z0-9._-] (not "." or ".."), "seq": ≥ 1, "tensorswarm-release": 1 }
```
The body's `alg` must equal the signature's; its `key` and `name` must be the ones being resolved.

**Finding and serving.** A holder announces `K_pub` (section 3) and serves, by `tsw_get`, the key set under its id
(checked by SHA-256, ≤ 4 KiB) and its newest release record under the 32-byte slot (checked by signature). A seeder
serves the stored record of every name whose newest known release points at a manifest it serves.

**Resolving.** Ask every holder found (link `p=`, `--peer`, `K_pub` on the DHT): the key set first when not stored,
then the record. A record is kept only if it verifies and its `seq` is above the stored one for (key set, name), so a
holder can withhold a newer record but never forge one or roll a client back. State: `keysets/<id>.keyset` and
`names/<slot>.release` under the state directory.

**Keys.** `publisher.key` holds the two 32-byte seeds (`{"ed25519", "ml-dsa-65", "tensorswarm-key": 1}`), created mode
0600 and never overwritten; it is refused when any group or other permission bit is set. Key pairs are derived from
the seeds on use and wiped after.
