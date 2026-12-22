<!--
SPDX-FileCopyrightText: 2025 - 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/douzebis/yb)
[![Crates.io](https://img.shields.io/crates/v/yb.svg)](https://crates.io/crates/yb)

# yb — Secure Blob Storage in Your YubiKey

**yb** is a command-line tool for securely storing, retrieving, and managing
binary blobs directly within a [YubiKey](https://www.yubico.com/products/)
or a [Thales eToken Fusion](#thales-etoken-fusion), in its PIV
application. Blobs are stored under human-friendly names, optionally
encrypted, in a store protected by the security key's FIDO2 application
(your PIN and a touch).

> **Installing with `cargo install`?**  It builds yb from source.  On Linux,
> install `pkg-config` and the development files of PC/SC (pcsclite) and
> libfido2 first; on NixOS, build in a `nix-shell` that provides them; on
> macOS, libfido2 from Homebrew.  See [Installation](#installation).

**GitHub**: https://github.com/douzebis/yb

---

## Features

- **Store** binary blobs under human-friendly names (files or stdin)
- **Protected by the security key:** every key comes from the security
  key's FIDO2 application, computed on the device with your PIN and a
  touch
- **Tamper detection:** every blob, its name and metadata included, is
  sealed; `fetch` checks the seal before returning anything
- **Integrity checking** in `list` and `fsck`, no PIN or touch required —
  they flag a CORRUPTED blob
- **Legacy stores** of earlier versions are still read and written, with a
  warning (see [Legacy stores](#legacy-stores))
- **List**, **fetch**, and **remove** blobs by exact name or glob pattern
- **Multiple security keys** supported via `--serial`
- **Management key kept on the security key**, unlocked by the PIN: writes need
  only the PIN
- **Shell completions** for bash, zsh, and fish (dynamic blob-name completion)
- No runtime dependencies beyond PC/SC and libfido2 — a single binary

---

## Installation

### NixOS / Nix

yb is packaged in nixpkgs (which may lag behind crates.io):

```nix
# configuration.nix
environment.systemPackages = [ pkgs.yb ];
services.pcscd.enable = true;
```

Or try it without installing: `nix-shell -p yb`.

Build and install from the repo:

```shell
nix-build
result/bin/yb --help
```

Or enter a development shell with `yb` on `PATH` and shell completions
activated automatically:

```shell
nix-shell
```

### cargo install (Debian, Arch, Fedora, NixOS, macOS, …)

`cargo install` builds yb from source.  It needs `pkg-config` and the
development files of PC/SC and libfido2 (for the security key's FIDO2
application); install them first:

```shell
# Debian / Ubuntu
sudo apt install pkgconf libpcsclite-dev libfido2-dev

# Arch
sudo pacman -S pkgconf pcsclite libfido2

# Fedora
sudo dnf install pkgconf pcsc-lite-devel libfido2-devel

# macOS — PC/SC is built into the OS
brew install pkgconf libfido2
```

Then:

```shell
cargo install --locked yb
```

On NixOS, libraries are not installed globally: build in a shell that
provides them, in one step:

```shell
nix-shell -p cargo rustc pkg-config pcsclite libfido2 --run 'cargo install --locked yb'
```

`--locked` is recommended: it uses the dependency versions yb was tested
with at release time.  Plain `cargo install yb` (as shown on crates.io)
works too; it picks the newest compatible versions, which may need a more
recent Rust toolchain than yours.

Runtime requirement: a PC/SC daemon must be running (`pcscd` on Linux; on
NixOS, `services.pcscd.enable = true;`).  No other external tools are
needed.

**Troubleshooting:**

- *The build fails with `Could not find a PCSC library` … `The pkg-config
  command could not be found`.*  `pkg-config` or the PC/SC library is
  missing: install them as above (on NixOS, use the `nix-shell` line).
- *`yb --version` answers `No such option: --version`, or `yb ls` reports
  `Store has bad object size`.*  An older yb (the 0.1.x Python version)
  comes first on your `PATH`.  Check with `type -a yb`: `cargo install`
  puts yb in `~/.cargo/bin`.  Remove the old one, or put `~/.cargo/bin`
  first on your `PATH`.

> **Man pages:** `cargo install` does not install man pages.  To generate
> them locally, run:
>
> ```shell
> cargo install --locked --bin yb-gen-man yb
> yb-gen-man /usr/local/share/man/man1
> ```
>
> Or, if you have the source tree available:
>
> ```shell
> cargo run --manifest-path rust/Cargo.toml --bin yb-gen-man -- /usr/local/share/man/man1
> ```

### Build from source

```shell
git clone https://github.com/douzebis/yb
cd yb/rust
cargo build --release
# Binary is at target/release/yb
```

### Windows (preview)

Each release from 0.7.0 on carries `yb-X.Y.Z-windows-x86_64.zip`
(x86-64), built and tested by CI against a simulated YubiKey, not yet on a
real one: please report problems.  **Legacy stores only, for now:** the
store is not supported on Windows yet (spec 0041), so `yb format` makes
legacy stores there, with a warning: they are less secure, as they rely on
public-key cryptography (ECDH) that a future quantum computer could
break.  This lasts until the store comes to Windows.

1. Download the zip and `SHA256SUMS` from the
   [release page](https://github.com/douzebis/yb/releases).
2. Check it, in PowerShell: `Get-FileHash yb-X.Y.Z-windows-x86_64.zip`
   must print the hash listed in `SHA256SUMS`.  Or check where it was
   built: `gh attestation verify yb-X.Y.Z-windows-x86_64.zip --repo
   douzebis/yb`.
3. Unpack it, and put `yb.exe` in a folder on your `PATH`.

yb uses Windows' Smart Card service, which runs by default.  No other
software is needed.

---

## Shell Completions

yb supports dynamic shell completions — blob names and serial numbers are
completed live against the connected security key.

### bash

```shell
source <(YB_COMPLETE=bash yb | sed 's/yb//2;s/yb//2')
```

Add to `~/.bashrc` for persistence.

### zsh

```shell
YB_COMPLETE=zsh yb > ~/.zfunc/_yb
# Ensure ~/.zfunc is in your fpath, then:
autoload -Uz compinit && compinit
```

### fish

```shell
YB_COMPLETE=fish yb > ~/.config/fish/completions/yb.fish
```

When installed via `nix-build`, completion scripts are installed automatically
into the system completion directories.  When using `nix-shell`, bash
completions are activated for the current session automatically.

---

## Quick Start

```shell
# One-time setup, guided: one PIN for PIV and FIDO2 (factory values are
# refused), the management key kept on the security key
yb format

# Stash a secret (your PIN, a touch)
echo "s3cr3t" | yb store -n api-token

# Retrieve it (your PIN, a touch)
yb fetch -p api-token

# See what's there — checksums checked automatically, no PIN or touch
yb ls -l

# Something feels off? Check the store
yb fsck --nvm

# The store as a directory, for any program (Linux; Ctrl-C to unmount)
yb mount ~/yb
```

For full option details: `yb <command> --help` or `man yb`.  `yb mount`:
[docs/mount.md](docs/mount.md).

---

## PIN Handling

yb keeps **one PIN** for the PIV and FIDO2 applications: the guided
`yb format` requires both to be the same (it sets a new common PIN where
they differ, or where one is the factory value), so a store asks for
"PIN:" (a legacy store: the PIV PIN).  With `yb format --separate-pins`,
the two stay different, and that prompt is for the FIDO2 PIN.  yb
resolves the PIN in this order:

1. `--pin-stdin` — reads one line from stdin (for scripting and pipelines)
2. `YB_PIN` environment variable
3. Interactive TTY prompt — deferred until a PIN is actually needed

Commands that never need a PIN (`list`, `fsck` without `--seals` or
`--check-key`) never prompt: they check each blob's checksum (a legacy
store: its signature, with the public key of the store's certificate).

> **Security note:** `YB_PIN` and `--pin-stdin` are convenient for
> scripting but carry OS-level exposure risks.  `YB_PIN` is visible to
> child processes and, on some systems, to other users via `/proc`.
> `--pin-stdin` is the safer non-interactive option — pipe the PIN on
> stdin rather than setting an environment variable when possible.
> The default interactive TTY prompt (`rpassword`) has no such exposure.

---

## Cryptographic Model

### The store

Every key of the store comes from the security key's FIDO2 application,
computed on the device with the PIN and a touch;
yb uses it to encrypt a blob (AES-256-GCM) or to seal an unencrypted one,
so that a blob altered on the security key is refused before it is
decrypted or returned.  `yb ls` and `yb fsck` check a checksum of each
blob without any PIN or touch; `yb fsck --seals` checks the seals.

Writes also need the PIV management key.  The store keeps a copy of it in
its descriptor, encrypted with a key the FIDO2 application computes; a
write decrypts it (that write's touch) and checks it against the card
first.  When the guided `yb format` replaces a factory management key, or
finds the key already kept by yb, it also keeps the key in the PRINTED
PIV object, unlocked by the PIV PIN (see
[Default Credential Detection](#security-default-credential-detection)):
that copy lets the PIV application be managed after a FIDO2 reset.

A FIDO2 reset destroys the store's keys, and so its blobs: keep backups.

### Legacy stores

Stores made by earlier versions of yb, and for now by `yb format` on
Windows, are legacy stores, which used ECDH: **less secure, they rely on
public-key cryptography that a future quantum computer could break**.  yb still reads and writes
them, and says so once per command:

```text
Warning: this is a legacy store: less secure, it relies on public-key cryptography that a future quantum computer could break.  Consider moving its blobs to a new store (yb format).
```

(`--quiet` silences it.)  To move: fetch the blobs, run `yb format`
(which erases the store), and store them again.

A legacy store uses the PIV PIN, needs no touch, and keeps its blobs
signed: `yb ls` and `yb fsck` check the signatures without any PIN.  Blobs
written before yb 0.3 carry no signature (marked UNSIGNED); blobs of the
Python predecessor use an unauthenticated encryption (marked LEGACY).
Storing such a blob again fixes both.  A signature protects against
anyone who can write PIV objects without the PIN; not against someone
with the PIN.

In neither mechanism does **yb offer rollback protection**: a whole store
restored to an older, genuine state cannot be told apart from the current
one by the security key alone.

---

## Storage Model

yb stores blobs in custom PIV data objects (retired key certificate slots
`0x5F_0000`–`0x5F_0013`).  Large blobs are split across multiple objects
using a linked-chunk format.  Default store configuration on a YubiKey (see
[Thales eToken Fusion](#thales-etoken-fusion) for the eToken's):

| Parameter | Default | Notes |
|---|---|---|
| Object count | 32 (one holds the store's descriptor) | Tunable at format time (`--object-count`) |
| Max object size | 3,063 bytes | Each PIV object is written at the size its content requires |
| Gross capacity | up to ~61 KB | Shared with other PIV data; YubiKey 5 NVM pool is 51,200 bytes |

A legacy store also uses a key slot, `0x82` on a YubiKey (`--key-slot`
on Windows).

---

## Thales eToken Fusion

yb also works with the Thales SafeNet eToken Fusion NFC PIV (USB-A and
USB-C), on its stock configuration: the store lives in the token's 20
vendor objects `0x5F_FF20`–`0x5F_FF33` (up to 32,763 bytes each), yb's key
in slot 9D, without a certificate (so it stays out of the certificate
lists of browsers and VPN clients) for a legacy store; a store pairs the
PIV side with the token's FIDO2 side by USB serial.  The token's printed serial
is the one `--serial` takes (e.g. `yb --serial 433RFL61 list`).

Differences from a YubiKey:

- The management key is AES-128 and has 16 tries: yb reads the tries left
  before each authentication and won't try with 3 or fewer left (unless
  `--allow-low-management-key-attempts`); 16 failures block it for good.
- The token can't tell whether the PIN or the PUK is still the factory
  value without spending a try: the guided `yb format` asks for the PIN
  ("PIV PIN:", Enter shows the factory value as a hint and costs nothing)
  and refuses the factory PIN; it never asks for, checks or changes the
  PUK, and warns you to make sure it isn't the factory one (12345678):
  anyone who knows it can reset your PIN.  Resetting the token (`yb self-test`) needs
  the PUK, from `YB_PUK` or confirmed as the factory one.
- The management key keeps its algorithm and length (AES-128 on a stock
  token): yb never writes another one, which would deactivate the key for
  good (only Thales could reinitialize the token).  `yb fsck` reports a
  deactivated key.
- Close SafeNet Authentication Client's tools before yb changes the
  management key (yb says so when it sees SAC running): one still logged
  in with the old key would spend a try.
- While the eToken waits for a touch, its PIV side stops answering, and a
  slow touch could lock up its USB connection; yb asks for touches in
  short rounds to avoid it: see [docs/etoken.md](docs/etoken.md).

On Linux, install yb's udev rule, `contrib/udev/70-yb-etoken.rules`: it
gives the logged-in user the eToken's FIDO2 interface (`08e6:34d2`, which
older systems' rules don't list) and lets yb reset a locked-up token; see
[docs/etoken.md](docs/etoken.md).  The CCID driver must be 1.5.1 or
later.

---

## Multiple Security Keys

```shell
# List connected readers
yb list-readers

# Use a specific security key by serial number
yb --serial 12345678 list
yb --serial 12345678 store secret.txt
```

When multiple security keys are connected and `--serial` is omitted, yb prints
the available serials and exits.

---

## Security: Default Credential Detection

yb checks for factory-default credentials (PIN `123456`, PUK `12345678`,
management key `010203...`).  It refuses to store secrets in a legacy
store behind a factory PIV PIN or PUK, and warns elsewhere; `yb fsck`
reports them.  On a new
security key, the guided `yb format` requires you to change them: factory
values are the same on every device, and published.  (`yb format
--allow-factory-credentials` keeps a factory PIN or PUK, for tests.)  yb
never tries a factory value by itself: it spends a try only on a value
you typed, or chose with Enter where the prompt says so (invariant
0026).  To change them on a YubiKey without touching the store:

```shell
ykman piv access change-pin
ykman piv access change-puk
```

For the management key, the convenient approach is to **keep it on the
security key**: it is replaced with a random value stored on the security
key itself (the PRINTED PIV object), which only your PIV PIN unlocks.  You
then never need to keep or type the management key.  This is a
convenience, not extra security.  ykman calls this "PIN-protected" mode.

The guided `yb format` always ends with the management key kept on the
security key.  It asks "Management key: keep, set, automatic?": keep
(not offered for the factory key), set your own (16, 24 or 32 characters,
or 32, 48 or 64 hex digits, whose length sets the algorithm: AES-128,
AES-192, AES-256), or automatic (the default: a random key).  A random key gets the strongest algorithm the
device supports (AES-256 on a YubiKey from firmware 5.4; an eToken keeps
its own); `--management-key-algorithm` forces one.  With the key kept on
the device, anyone with the PIV PIN can delete blobs (not read or forge
them).  This copy in PRINTED is read with the PIV PIN, never with the
FIDO2 application.  A store's writes use the store's own copy, in its
descriptor, which the FIDO2 application decrypts (see
[Cryptographic Model](#cryptographic-model)); the copy in PRINTED is what
lets you manage the PIV application after a FIDO2 reset (an eToken's PIV
application can't even be reset without its management key).  A legacy
store's writes read the copy in PRINTED, with the PIV PIN.

As with ykman, the key is read into the computer's memory for the write
that needs it: PIV authenticates the management key on the host side, so
it cannot stay on the security key.  yb holds it in memory that is
overwritten when the write is done.

To change the management key of a store, use ykman (or SafeNet
Authentication Client on an eToken), then tell yb with
`yb management-key set`.  On a legacy store, `yb rotate-management-key`
replaces the key with a random one kept on the security key, without
touching the store (`--management-key-algorithm` as for `yb format`).

To bypass the default-credential check (testing only): `--allow-defaults` or
`YB_SKIP_DEFAULT_CHECK=1`.

On a YubiKey, credential detection requires firmware 5.3 or later; an
eToken Fusion can't tell whether its PIN or PUK is the factory value (see
[Thales eToken Fusion](#thales-etoken-fusion)).

---

## C Library (libyubiblob)

`rust/yubiblob` builds **libyubiblob**, a C interface to yb's blob store,
for programs that want a small, safe store on a security key without running
the `yb` command: list, fetch, store and remove blobs, with typed status
codes, the PIN passed in memory, and the same guarantees as `yb`
(interrupted writes lose nothing, tampering is detected).  It assumes a
security key set up with `yb format`.

```shell
cd rust
cargo cinstall -p yubiblob --release --prefix /usr/local   # needs cargo-c
pkg-config --cflags --libs yubiblob
```

The interface, its rules (memory, strings, errors, threads) and its
versioning: [spec 0039](docs/specs/0039-c-api.md).  Before 1.0, each
minor version may change the interface.

On Windows, each release carries `libyubiblob-A.B.C-windows-x86_64.zip`
(DLL, import and static libraries, header), a preview like `yb.exe`, for
legacy stores only, for now.

---

## Format Specification

The yblob binary format is fully documented in
[`docs/YBLOB_FORMAT.md`](docs/YBLOB_FORMAT.md).  It is designed to be
implementation-independent: any tool that can read and write YubiKey PIV data
objects can interoperate with a yblob store without using `yb` itself.

---

## File Format Recognition

The yblob binary format is registered in the
[`file` magic database](https://github.com/file/file): legacy stores since
June 2025 ([bug #666](https://bugs.astron.com/view.php?id=666)),
stores since October 2026
([bug #813](https://bugs.astron.com/view.php?id=813)), which `file` calls
"post-quantum" (the historical name; yb uses no post-quantum algorithm).  On any system with
an up-to-date `file` installation, raw PIV object dumps are identified
automatically:

```shell
$ file legacy.bin descriptor.bin chunk00.bin
legacy.bin:     yblob object store image data
descriptor.bin: yblob post-quantum object store image data, store descriptor, version 1, 16 chunks
chunk00.bin:    yblob post-quantum object store image data, chunk, in use
```

Every PIV object written by yb starts with a magic number (little-endian
u32 at offset 0): `0xF2ED5F0B` in a legacy store, `0xF2EDF0B2` in a
store.

---

## License

MIT License. See `LICENSE` for full text.
