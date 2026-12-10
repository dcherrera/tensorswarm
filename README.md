# TensorSwarm

Peer-to-peer distribution of model weights, with no central server. A file is identified by the SHA-256 its
publisher already posts (for example the LFS sha256 on Hugging Face), so every download is checked against the
publisher's own hash. Pieces are verified as they arrive with BitTorrent v2 (BEP 52) Merkle roots; peers are found
through the existing BitTorrent Mainline DHT; publishers can host files over HTTP as web seeds.

Status: early development. Not ready for use.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) (CLA + DCO) and [CODING.md](CODING.md) (coding and security practices every
pull request is held to).

## Licence

AGPL-3.0-or-later, see [LICENSE](LICENSE) and [NOTICE](NOTICE).
