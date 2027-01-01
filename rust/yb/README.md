<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# yb

**Secrets on your YubiKey or eToken, by name: `yb store`, `yb fetch`.**

[![crates.io](https://img.shields.io/crates/v/yb.svg)](https://crates.io/crates/yb)
[![license](https://img.shields.io/crates/l/yb.svg)](https://github.com/douzebis/yb/blob/main/LICENSES/MIT.txt)

![yb format on a YubiKey at factory state, then store, list and fetch a
note: the PIN typed once for both applications, a touch per secret](https://raw.githubusercontent.com/douzebis/yb/v0.8.0/docs/assets/yb-format-yubikey.gif)

yb keeps small files (API tokens, SSH or GPG keys, a password database)
on a security key, in its PIV data objects: about 50 KB on a YubiKey 5,
about 108 KB on a Thales eToken Fusion.  Each blob is encrypted with a key
the security key computes, with your PIN and a touch, and sealed by it,
so that tampering is detected before use.  No copy needs to stay on the
computer: the secret travels with the key.

## Example

```console
$ yb format                      # once: guided, asks before writing anything
$ echo "s3cr3t" | yb store -n api-token
Stored 'api-token' (7 bytes, encrypted)
$ yb store notes.txt
Stored 'notes.txt' (31 bytes, encrypted)
$ yb ls -l                       # no PIN, no touch: checksums checked
-  1  Dec 21 18:01       7  api-token
-  1  Dec 21 18:01      31  notes.txt
$ yb fetch -p api-token
s3cr3t
$ yb rm notes.txt
Removed 'notes.txt'
```

## Setting up a key

`yb format` walks you through it, and asks only what it must:

- it shows what the key reports (a YubiKey says whether its PIN, PUK and
  management key are still the factory ones; an eToken can't);
- it refuses factory values, and sets **one PIN** for the key's PIV and
  FIDO2 applications (`--separate-pins` keeps two);
- it replaces the factory management key with a random one, kept on the
  key and unlocked by your PIN: you never type it;
- it spends a PIN or key try only on a value you typed, and makes no
  change until both touches it needs are done.

PINs are typed with a `●` per key; they can also come from `YB_PIN` or
`--pin-stdin`, for scripts.

## Features

- **Two device families:** YubiKey 5 and Thales eToken Fusion (USB-A and
  USB-C).  Two keys with the same serial are told apart with
  `--serial yubikey/<serial>` or `--serial etoken/<serial>`.
- **Protected by the key:** every blob key comes from its FIDO2
  application, computed with your PIN and a touch.
- **Safe writes:** a key pulled out mid-write keeps the previous version;
  several programs using one key at once get the outcome of running one
  at a time.
- **A health report:** `yb fsck` shows the key's PINs, management key and
  store, checks every blob, and with `--nvm` reports the free memory.
- **Scripts:** exit status 2 when a blob is not found, 3 when the store
  is full.
- **Shell completions** for bash, zsh and fish, blob names included, and
  man pages.
- **Legacy stores** of yb before 0.8, which used ECDH, are still read and
  written, with a warning.

Each guarantee is documented and checked by regression tests against
emulated keys: [the invariants](https://github.com/douzebis/yb/tree/main/docs/invariants).

## Install

```sh
cargo install --locked yb
```

It builds yb from source, with Rust alone.  yb loads two system
libraries when it runs (or `YB_LIBPCSCLITE` and `YB_LIBFIDO2` name
them):

| | PC/SC | libfido2 |
|---|---|---|
| Debian, Ubuntu | `libpcsclite1`, `pcscd` | `libfido2-1` |
| Fedora | `pcsc-lite` | `libfido2` |
| Arch | `pcsclite` | `libfido2` |
| macOS (Homebrew) | built in | `libfido2` |

On Linux, PC/SC's daemon (`pcscd`) must be running, and the eToken's
FIDO2 interface needs a udev rule (`08e6:34d2`, see the full
documentation).  Also packaged in nixpkgs (`yb`).  On Windows, a preview
on the [release page](https://github.com/douzebis/yb/releases), for legacy
stores only, for now.

## Which crate?

- **yb:** this command.
- **[`yb-core`](https://crates.io/crates/yb-core):** what both are built
  on; its interface changes more often.
- **[`yubiblob`](https://crates.io/crates/yubiblob):** the same store, for
  applications in Rust, C and C++ (libyubiblob), used by
  [KeePassYB](https://github.com/douzebis/keepassyb), a KeePassXC whose
  vaults live on the security key.

More: [the full documentation](https://github.com/douzebis/yb#readme),
[the changelog](https://github.com/douzebis/yb/blob/main/CHANGELOG.md).

## License

MIT.
