<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# yb

**Secrets on your YubiKey, by name: `yb store`, `yb fetch`.**

[![crates.io](https://img.shields.io/crates/v/yb.svg)](https://crates.io/crates/yb)
[![license](https://img.shields.io/crates/l/yb.svg)](https://github.com/douzebis/yb/blob/main/LICENSES/MIT.txt)

yb keeps small files (API tokens, SSH or GPG keys, a password database)
on a YubiKey 5 (or a Thales eToken Fusion), in its PIV data objects:
about 50 KB in all.  Each blob is encrypted with a key the YubiKey
computes, with your PIN and a touch, and sealed by it, so that tampering is detected before use.  No copy needs to stay on
the computer: the secret travels with the YubiKey.

## Example

```console
$ yb format                      # once: guided, asks before writing anything
$ echo "s3cr3t" | yb store -n api-token
Stored 'api-token' (7 bytes, encrypted)
$ yb store notes.txt
Stored 'notes.txt' (7 bytes, encrypted)
$ yb ls -l                       # no PIN, no touch: checksums checked
-  1  Oct 18 19:20       7  api-token
-  1  Oct 18 19:20       7  notes.txt
$ yb fetch -p api-token
s3cr3t
$ yb rm notes.txt
Removed 'notes.txt'
```

yb keeps one PIN for the PIV and FIDO2 applications (the guided format
sets it, refusing factory values; `--separate-pins` keeps two, and the
prompt is then for the FIDO2 PIN).  The PIN is asked only when needed
(writing, decrypting), at a prompt, or from `YB_PIN` or `--pin-stdin`
for scripts; each blob written or read needs a touch.

## Features

- **Protected by the YubiKey:** every key comes from its FIDO2
  application, computed with your PIN and a touch.
- **Legacy stores** of earlier versions, which used ECDH, are still read
  and written, with a warning: they are less secure, as they rely on
  public-key cryptography (ECDH) that a future quantum computer could break.
- **Safe writes:** a YubiKey pulled out mid-write keeps the previous
  version; several programs using one YubiKey at once get the outcome of
  running one at a time.
- **A health report:** `yb fsck` shows the YubiKey's PINs, management
  key and store, checks every blob, and with `--nvm` estimates the free
  memory.
- **Several YubiKeys:** `--serial`, or `yb select` to pick one.
- **Scripts:** exit status 2 when a blob is not found, 3 when the store
  is full; `--pin-stdin` reads the PIN, then the payload, from standard
  input.
- **Shell completions** for bash, zsh and fish, blob names included, and
  man pages.

Each guarantee is documented and checked by regression tests against
emulated YubiKeys: [the invariants](https://github.com/douzebis/yb/tree/main/docs/invariants).

## Install

```sh
cargo install --locked yb
```

It builds yb from source, and needs `pkg-config` and two development
libraries:

| | PC/SC | libfido2 |
|---|---|---|
| Debian, Ubuntu | `libpcsclite-dev` | `libfido2-dev` |
| Fedora | `pcsc-lite-devel` | `libfido2-devel` |
| Arch | `pcsclite` | `libfido2` |
| macOS (Homebrew) | built in | `libfido2` |

On Linux, PC/SC's daemon (`pcscd`) must be running.  Also packaged in
nixpkgs (`yb`); on Windows, a preview, on the
[release page](https://github.com/douzebis/yb/releases): it makes and
reads legacy stores only, until the store comes to Windows.

## Which crate?

- **yb:** this command.
- **[`yb-core`](https://crates.io/crates/yb-core):** the same store, as a
  Rust library.
- **[`yubiblob`](https://crates.io/crates/yubiblob):** libyubiblob, the
  same store for C and C++ programs (used by
  [KeePassYB](https://github.com/douzebis/keepassyb), a KeePassXC with
  its database on a YubiKey).

More: [the full documentation](https://github.com/douzebis/yb#readme)
(the cryptography, the storage model, completions, man pages),
[the changelog](https://github.com/douzebis/yb/blob/main/CHANGELOG.md).

## License

MIT.
