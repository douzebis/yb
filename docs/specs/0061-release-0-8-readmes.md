<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0061 — Release 0.8.0: crate READMEs with demos, and nixpkgs by r-ryantm

**Status:** in-progress
**App:** yb
**Implemented in:** <!-- YYYY-MM-DD, fill after implementation -->

## Problem

yb 0.8.0 (yb, yb-core) and libyubiblob 0.7.0 (yubiblob) are ready: Thales
eToken Fusion support (spec 0054), one store format (0058), the clearer
guided format (0059, 0060), KeePassYB's key-file vaults and cached
management key (0056).  Their crates.io pages still describe 0.7: a
YubiKey-only product, no picture of what using it looks like.  crates.io
pages only change with a release.

## Goals

- Each crate's README fits its audience, in base91-rs's pattern (a bold
  one-line pitch, badges, a short intro, features, an example, install,
  which crate, links, license), and names both device families: YubiKey 5
  and Thales eToken Fusion.
- `yb`'s README shows the `yb format` demo on a YubiKey (the teleprompt
  GIF: the guided format, store, list, fetch, with the keys and touches).
- `yubiblob`'s README shows the KeePassYB demo on a YubiKey (a vault
  created, unlocked by a key file on the YubiKey, saved without a touch,
  locked and unlocked), recorded with the current KeePassYB.
- `yb-core`'s README gets the same content update, without a GIF.
- The GIFs are committed under `docs/assets/` and referenced by absolute
  `raw.githubusercontent.com` URLs pinned to the release tag (crates.io
  hosts no images).
- No claim about quantum computers (spec 0059 S5): "the store" and "the
  legacy store" (which used ECDH).
- nixpkgs: r-ryantm opens the update PR on its own, which needs 0.8.0 to
  build with nixpkgs' current `yb` recipe changed only in the version and
  hashes; this is checked locally before tagging (spec 0029's build).

## Non-goals

- No change to the top-level README beyond what the release needs.
- No manual nixpkgs PR unless r-ryantm doesn't open one.
- No KeePassYB release (its push comes later).

## Specification

### S1. Versions and tags

- yb and yb-core: `0.8.0-dev` → `0.8.0`; yubiblob stays `0.7.0` (ABI 3).
- CHANGELOG: the Unreleased section becomes `0.8.0 — YYYY-MM-DD` (yb,
  yb-core) with libyubiblob 0.7.0's entries in it.
- The tag `v0.8.0` (no separate yubiblob tag: only `yubiblob-v0.1.0`
  was ever tagged, and the `v0.8.0` workflow publishes yubiblob at its own
  version), and a GitHub **release** for
  `v0.8.0`: the release is what r-ryantm picks up (as it does for the
  user's other projects), and nixpkgs' `changelog` points at it.  After the release, main goes to
  `0.9.0-dev`.

### S2. READMEs

- `rust/yb/README.md`: pitch "Secrets on your YubiKey or eToken, by name";
  the GIF right after the badges; sizes (about 50 KB on a YubiKey, about
  108 KB on an eToken); the guided format (one PIN, factory values
  refused); the example; features; install; which crate.
- `rust/yubiblob/README.md`: pitch naming both families; the KeePassYB
  GIF; 0.7.0's additions (device family and label, `<family>/<serial>`,
  `YUBIBLOB_OPEN_CACHE_MANAGEMENT_KEY` and
  `yubiblob_forget_management_key`); guarantees; the C example; building.
- `rust/yb-core/README.md`: both families, sizes, the guided format's
  rules where relevant.

### S3. Checks before tagging

- The October candidate bug (no store: `yb ls`/`fetch` said "rejected
  read object 0x5F0000 (unexpected)" instead of "no store: run `yb
  format`") is checked on a virtual device and fixed if still there.
- `cargo package` for the three crates (the README rendered, no missing
  file); the README doctest of yb-core.
- nixpkgs: build `pkgs/by-name/yb/yb/package.nix` from current nixpkgs
  with `version = "0.8.0"` and the source and cargo hashes of the release
  commit (as `nix-update` would), tests included.

### S4. Publishing (each step confirmed by the user)

Tag and push the tags; GitHub release; `cargo publish` in dependency
order (yb-core, then yb and yubiblob); main to `0.9.0-dev`.

## Invariants

- None new.

## Open questions

- None.

## References

- Specs 0029 (nixpkgs-aligned build), 0054–0060.
- base91-rs's README (`~/code/base91/rust/base91/README.md`).
