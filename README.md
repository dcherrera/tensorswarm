# TensorSwarm

Peer-to-peer distribution of model weights, with no central server. A file is identified by the SHA-256 its
publisher already posts (for example the LFS sha256 on Hugging Face), so every download is checked against the
publisher's own hash. Pieces are verified as they arrive with BitTorrent v2 (BEP 52) Merkle roots; peers are found
through the existing BitTorrent Mainline DHT; publishers can host files over HTTP as web seeds.

## What it is / what it isn't

- **It is** a way to keep model weights available and provably original: any copy, from any peer or mirror, is checked
  against the hash the publisher posted, piece by piece. Hugging Face, a vendor site or a home server become web
  seeds; peers fill in when they are slow or gone.
- **Any publisher can sign.** A publisher (a lab, a quantizer, a finetuner) makes its own key and signs release records
  under it (Ed25519 + ML-DSA-65, both required). A name like `tswarm:k/<key>/<name>` resolves to that publisher's newest
  release. Nobody approves publishers; you choose whose key you trust.
- **It isn't an anonymity tool.** Like any BitTorrent client, peers see your IP address, and anyone who looks a file up
  on the DHT sees that you hold it. `--mode leech` stops announcing and seeding; `--mode web` talks only to web seeds.
- **It isn't a hosting service.** There is no TensorSwarm server; files stay where their owners and seeders keep them.

## Status: alpha

**What works today:** fetch a file or a whole model by sha256 from peers and web seeds, every piece verified; peers
found through the Mainline DHT, the LAN (LSD) and PEX; TCP and uTP, NAT holepunching (BEP 55), opt-in port mapping;
seeding with rate, volume, ratio and schedule caps; model manifests with the licence shown before download; the Ingot
compressed form (decoded to the exact original); a daemon with a browser and native UI; privacy modes; magnet links
and `.torrent` export for stock v2 clients. Pantheon Local can install its catalog models over TensorSwarm.

**Not yet:** tested across real home NATs and networks (gates pending), transport encryption, an external security
review, released binaries. Wire formats may still change before the first release.

**Roadmap:** hardening (long fuzzing, security review), optional encryption (Noise, hybrid X25519 + ML-KEM-768),
then a first tagged release.

**Try it** (builds on macOS and Linux, arm64 or x86-64):

    git clone --recursive https://github.com/dcherrera/tensorswarm && cd tensorswarm && make
    build/tswarm seed some-file.bin --listen 6881                 # machine A
    build/tswarm get <sha256> --size <bytes> -o out.bin --peer <A>:6881   # machine B (or let the DHT find A)

More in the [user guide](docs/user-guide.md).

## Build

    git clone --recursive https://github.com/dcherrera/tensorswarm   # or: git submodule update --init
    make          # build/libtensorswarm.a, build/tswarm and build/tswarmd
    make test     # host tests (needs openssl, xxd, shasum and curl)
    make fuzz     # fuzz targets for every parser, under ASan + UBSan

C11, no dependencies beyond libc and the curl command; the Ingot decoder comes from the pinned
`third_party/foundry` submodule (only its `ingot/` sources are built). Runs on x86-64-v2 (no AVX) and arm64.

## Use

    tswarm record <file>                       # sha256, size, BEP 52 pieces root, canonical v2 infohash
    tswarm export-torrent <file> [-o T] [--web URL]...   # the canonical v2 .torrent for stock clients
    tswarm magnet <file>... | --manifest-file M      # v2 magnet links: any v2 client can fetch from our seeders
    tswarm seed <file> --listen 6881           # serve a file to peers
    tswarm get <sha256> --size N -o PATH \
        [--root HEX] [--peer HOST:PORT]... [--web URL]... [--web-streams N] [--web-floor RATE] [--web-race]
    tswarm dht lookup <sha256>                 # holders on the DHT, with lookup time and traffic
    tswarm manifest from-hf <org/name> [REV] [--local DIR] -o M   # manifest of a Hugging Face repo
    tswarm manifest build <dir> --licence SPDX -o M               # manifest of a local model directory
    tswarm manifest show M                                        # id, link, licence, files
    tswarm seed <dir> --manifest M --listen 6881                  # serve a model and its manifest
    tswarm get tswarm:m/<id> -o DIR                               # a whole model: manifest from peers, then every file
    tswarm get --manifest-file M -o DIR                           # the same, with the manifest at hand
    tswarm manifest build <dir> --licence SPDX -o M --ingot       # X.ingot next to X becomes X's Ingot form
    tswarm keygen -o KEYS                                         # publisher keys (Ed25519 + ML-DSA-65)
    tswarm publish M --key KEYS --name NAME                       # sign NAME -> M; `seed --manifest M` announces it
    tswarm resolve tswarm:k/<key set id>/<name>                   # newest verified manifest of a name
    tswarm get tswarm:k/<key set id>/<name> -o DIR                # resolve, then get that model

Magnet links (`tswarm magnet`) work in any BitTorrent v2 client, which can then download and seed the bytes from
TensorSwarm peers. Publisher names, the Ingot form and model manifests (licence, file list) need `tswarm:` links.

Peers come first: a web seed takes only pieces no peer can serve, helps while peers together deliver under
`--web-floor` (default 1M per second, judged over 10-second windows) and joins the endgame (`--web-race`: no preference).
`get` looks the file up on the DHT and on the LAN (BEP 14), and `seed` announces it on both (DHT every 30 minutes,
LAN every 5), unless `--no-dht` / `--no-lsd` is given; peers also pass each other on (PEX, BEP 11; `--no-pex`).
Peers connect over TCP, and over uTP (BEP 29, on the same port) when TCP fails; `--no-utp` turns uTP off.
`--map-port` forwards the listen port on the home gateway (PCP, NAT-PMP or UPnP; off by default). A seeder behind a
NAT keeps links to a few other holders that can introduce peers to it (BEP 55 holepunch; `--relay HOST:PORT`).
Privacy modes (`--mode`): `seed` (default: look up, announce, serve within the caps), `leech` (look up only; never
announce or seed), `web` (web seeds only: no DHT, LAN discovery, PEX, uTP or peers). The first `get` or `seed` prints
a notice that peers can see your address and what you hold. tswarmd takes the same as the `mode` setting.
state (`dht.dat`, `bad_roots`, `upload_month`, `records/`) lives in `~/.tensorswarm/` (`--state-dir`). `records/` lets `seed`
restart without re-reading files whose size, mtime and ctime did not change, and `get` fills it for files it checked
against their root, so seeding a fresh download reads nothing (`--no-record-cache` to hash anyway).

After a verified download, `get` seeds what it fetched until it has uploaded it once (`--seed-ratio 1.0`), then
exits; `--no-seed` exits at once. Caps, for `get` and `seed`: `--max-upload-rate R`, `--max-download-rate R`,
`--monthly-upload SIZE`, `--seed-hours A-B`, `--max-connections N` (40), `--max-connections-per-ip N` (4),
`--upload-slots N` (4, plus one optimistic), `--max-seeded-files N` (256); sizes as `500K`, `2M`, `1G`.

## Daemon

    tswarmd [--downloads DIR] [--port 6880]   # owns downloads and seeding; control API on 127.0.0.1 only
    tswarm daemon url                         # the UI link, with the access token
    tswarm get <link>                         # no -o: hands the download to the running tswarmd and follows it
    tswarm daemon ls | add <link> | accept | pause | resume | remove <id>

UI: one C + elimgui program, built twice. `make ui-web` (clang with the wasm32 target) puts the WASM UI in
`build/ui/`, which `tswarmd` serves at `http://127.0.0.1:6880/` (open the link from `tswarm daemon url`);
`make ui-native` builds `build/tswarm-ui` (SDL3). Screens: downloads, add by link, the licence before a model
downloads, seeding, settings, and a first-use notice. `make test-ui` runs both against a local daemon (the WASM UI
in a headless Chrome, Chromium or Brave).

`tswarmd` runs each download as a `tswarm get` child and serves every finished one from one `tswarm seed` child on
the listen port, under the caps in its settings. A model's licence is shown before anything is fetched; the download
starts when it is accepted. The API needs the token in `~/.tensorswarm/token` (mode 0600) and refuses requests
whose `Host` is not the daemon (DNS rebinding), cross-site requests and non-JSON POSTs (CSRF).

Every piece is checked against the file's Merkle root before it is written, and the whole file against the
publisher's sha256 before it is moved into place.
The wire format, canonical torrent and lookup keys are in [docs/protocol.md](docs/protocol.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) (CLA + DCO) and [CODING.md](CODING.md) (coding and security practices every
pull request is held to).

## Licence

AGPL-3.0-or-later, see [LICENSE](LICENSE) and [NOTICE](NOTICE).
