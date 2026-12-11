# TensorSwarm user guide

TensorSwarm downloads model weights from other people who have them (peers) and from ordinary web servers (web
seeds), and checks every byte against the hash the publisher already posts. Nothing is accepted that does not match.
The wire protocol is in [protocol.md](protocol.md).

## What others can see

TensorSwarm is peer to peer. Anyone who looks up a file on the DHT can see that your address holds it, and every peer
you connect to sees your address. By default `get` keeps seeding what it downloaded until it has uploaded each file
once (ratio 1.0). The first `get` or `seed` prints this once.

| Mode | Looks up peers | Announces / serves | Who sees you |
|---|---|---|---|
| `--mode seed` (default) | yes | yes, within the caps | anyone who looks the file up |
| `--mode leech` | yes | never | the peers you download from |
| `--mode web` | no (web seeds only) | never | the web server |

There are no accounts and no telemetry; the peer id is random per session.

## Get a file

You need the file's sha256 and size (Hugging Face shows both for every LFS file):

    tswarm get <sha256> --size N -o model.safetensors --web https://huggingface.co/<org>/<repo>/resolve/main/model.safetensors

Peers are found on the DHT and the LAN. The web seed is a fallback: peers come first, and the web seed takes only
pieces no peer can serve, helps while peers together deliver under 1 MiB/s (`--web-floor RATE`), and finishes the
last pieces. `--web-race` drops the preference. A link carries the same facts:
`tswarm get 'tswarm:f/<sha256>?s=<size>&w=<url>' -o PATH`.

Every 4 MiB piece is checked before it is written; the file is renamed into place only if its sha256 is the
publisher's. An interrupted download resumes from `PATH.part`.

## Get a model

A model is a manifest (a list of files with their hashes and the licence). The licence is shown before anything is
fetched; a manifest without one is refused.

    tswarm get tswarm:m/<manifest id> -o DIR          # manifest from peers, then every file
    tswarm get --manifest-file M -o DIR               # with the manifest at hand

Publishers make manifests with `tswarm manifest build <dir> --licence SPDX -o M` or, for a Hugging Face repo,
`tswarm manifest from-hf <org/name> -o M` (gated repos are refused). `tswarm manifest show M` prints the link.

## Seed

    tswarm seed <file> --listen 6881
    tswarm seed <dir> --manifest M --listen 6881      # a model and its manifest

Caps (all off unless set): `--max-upload-rate 2M`, `--max-download-rate`, `--monthly-upload 100G`,
`--seed-hours 8-23`, `--seed-ratio 1.5`, `--max-connections 40`. `--no-seed` makes `get` exit after the download.
`--map-port` asks the home router to forward the port (PCP, NAT-PMP or UPnP; off by default).

## Daemon and UI

    tswarmd                         # owns downloads and seeding; control API on 127.0.0.1:6880 only
    tswarm daemon url               # open this link: the UI, with the access token
    tswarm get <link>               # without -o: handed to tswarmd

Downloads go to `~/TensorSwarm/`. A finished download has a "Copy magnet link" button (every file's magnet for a
model; also `GET /api/downloads/<id>/magnets`); a file whose root is not known yet gets one once the daemon has seeded
it. Settings (seeding, caps, DHT, LAN discovery, privacy mode) are in the UI or `POST /api/settings`. The token is in `~/.tensorswarm/token` (mode 0600); keep it private.

## Stock BitTorrent clients

    tswarm magnet <file>... [--web URL]... [--peer HOST:PORT]...   # one magnet link per file
    tswarm magnet --manifest-file M                                # every file of a model
    tswarm export-torrent <file> -o file.torrent [--web URL]

Magnet links work in any BitTorrent v2 client (qBittorrent, Deluge and other libtorrent 2.x clients; Transmission
does not take v2-only torrents): the client asks a TensorSwarm seeder for the torrent, then downloads and can seed the
bytes. Both are v2 only; there is no v1 (`btih`) form. The client saves the file under its sha256 and finds
TensorSwarm peers through the same DHT key. A magnet carries only the bytes: publisher names, the Ingot form and model
manifests (licence, file list) need `tswarm:` links. A file in a manifest built without local copies (`from-hf`
without `--local`) has no root yet, so it gets no magnet.

## Files and state

`~/.tensorswarm/` (`--state-dir`): `dht.dat` (DHT nodes), `bad_roots` (roots that failed a check), `upload_month`
(monthly cap), `notice_shown`, and tswarmd's `token`, settings and jobs. Deleting it is safe; you lose those.

## Troubleshooting

- `no usable source`: no peer was found and no web seed was given. Add `--web URL`, or `--peer HOST:PORT`.
- `failed verification; source dropped`: a source sent wrong bytes. Nothing was written; the download continues
  from other sources.
- `does not match the publisher's sha256; deleted`: the hash you gave is not this file's, or every source lied.
- Behind a NAT nobody can reach you: downloads still work; to seed, try `--map-port`.
