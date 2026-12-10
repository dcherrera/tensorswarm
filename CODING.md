# Coding practices

Every pull request is held to this file. Review checks it; a PR that breaks a rule is changed before merge.
UI code under `ui/` also follows elimgui's C conventions (its `CONTRIBUTING.md`, "Code Style").

## Names and layout

- Names say what a thing is: `tsw_fetch_resume_save`, not `save`; `pending_upload_buffer`, not `tmp`. Abbreviate only
  what everyone knows (`id`, `url`, `http`, `sha256`, `dht`).
- Public symbols carry the `tsw_` prefix (`TSW_` for macros). CLI and daemon are `tswarm` / `tswarmd`.
- Code is grouped by domain: `src/hash/`, `src/bencode/`, `src/wire/`, `src/net/`, `src/transfer/`, `src/cli/`.
  A directory with one file is usually wrong. Tests live in `test/host/`, fuzz targets in `test/fuzz/`, build output
  in `build/` (ignored).

## Size

- Function bodies stay under about 100 lines; comments above a function do not count.
- Files stay under 1,000 lines of code; split where the meaning splits, not to hit a number.

## Library first

- Every module is written as if it were its own library: a header is the contract, the `.c` the implementation, no
  hidden globals, project-specific values passed in as parameters.

## File header

Every source file starts with the licence lines and a documentation block. All three sections are always present,
even when empty:

```c
/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_example.c
 * @brief What this file implements (1-3 lines)
 *
 * @status None
 * @issues None
 * @todo None
 */
```

Shell scripts carry `# SPDX-License-Identifier: AGPL-3.0-or-later` on line 2.

## Errors

- Never swallow an error. Handle it where you can say something useful, and print a plain message that names the
  cause (`tswarm: cannot read model.safetensors`), never a raw errno dump.
- Every write follows a deliberate action (a download step, a user command). No timers or watchers that write on
  their own.

## Security (every PR)

- **Bounded input.** Nothing read from the network allocates without a fixed cap (message sizes, bitfields, manifests,
  DHT packets). Lengths from peers are checked against what we asked for before use.
- **Fuzz every parser.** Each parser of untrusted bytes (bencode, wire messages, handshakes, manifests, DHT messages)
  has a target in `test/fuzz/`, run under ASan + UBSan (`make fuzz`). A new parser lands with its fuzz target.
- **Verify before write.** Bytes from peers or web seeds are verified against the root-checked piece layer before
  they touch disk; the publisher's sha256 is checked before a file is renamed into place.
- **Paths.** Any path that comes from a manifest or peer is validated (narrow charset, no `..`, no absolute paths)
  before it is joined to a directory.
- **Crypto.** Never write our own. Only reviewed libraries (PQClean / liboqs / mldsa-native for ML-DSA, Monocypher for
  Ed25519), licences compatible with AGPL. Compare MACs, signatures and secrets in constant time.
- **Processes.** Only signal a PID you started and saved, checked `> 0`. Never kill by name or pattern.

## Dead code

Delete it. Do not comment it out; git has the history.

## Tests

- A test you have never seen fail is not evidence. Before trusting green, break the code it covers and watch it go
  red; say so in the PR.
- macOS ships GNU Make 3.81, which skips rebuilds of files edited in the same second as their object. When proving a
  test red, delete the object and the test binary, or work in a scratch copy with its own `build/`.
- `make test` must pass with zero compiler warnings on macOS (clang) and Linux (gcc).

## Commits and pull requests

- One logical change per PR; title `scope: imperative summary` (≤ 72 chars), a short body: what and why.
- Every commit signed off (`git commit -s`, DCO), author on the CLA roster (`.cla/signatures.md`).
- No tool, assistant or generator attribution anywhere.
