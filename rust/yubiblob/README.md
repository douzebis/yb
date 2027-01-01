<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# yubiblob

**Named blobs on a YubiKey or eToken, encrypted and sealed by it, from Rust, C and C++.**

[![crates.io](https://img.shields.io/crates/v/yubiblob.svg)](https://crates.io/crates/yubiblob)
[![license](https://img.shields.io/crates/l/yubiblob.svg)](https://github.com/douzebis/yb/blob/main/LICENSES/MIT.txt)

![KeePassYB, built on libyubiblob: a vault created on a YubiKey and
unlocked by a key file kept on it, an entry saved without a touch, then
the vault locked and unlocked with the PIN and one touch](https://raw.githubusercontent.com/douzebis/yb/v0.8.0/docs/assets/keepassyb-yubikey.gif)

yubiblob keeps small files (secrets, keys, a password database) in a
security key's PIV data objects, under names you choose: about 50 KB on a
YubiKey 5, about 108 KB on a Thales eToken Fusion.  Each blob can be
encrypted with a key the security key computes, and is sealed by it, so
that tampering is detected before use.  It is the library of
[yb](https://github.com/douzebis/yb), for applications: they list, fetch,
store and remove blobs in their own process, with typed errors and the PIN
passed in memory.  It is a Rust crate, and libyubiblob, the same library
for C and C++.  [KeePassYB](https://github.com/douzebis/keepassyb), a
KeePassXC whose vaults live on the security key, is built on it (above).

## Guarantees

Each one is documented, and checked by regression tests against emulated
keys ([the invariants](https://github.com/douzebis/yb/tree/main/docs/invariants)):

| | |
|---|---|
| **Interrupted writes lose nothing** | A key pulled out, or its memory full, mid-write: the previous version stays. |
| **Several programs, one key** | The programs of a user built on yb take turns on the key: their outcome is that of running them one at a time, and none disturbs another's touch. |
| **Tampering is detected before use** | A blob altered on the key is refused before it is decrypted or returned. |
| **Reading never writes** | Listing and fetching change nothing on the key. |

## Features

(C names; the Rust API has the same, as methods and options.)

- **A session is the store as last read:** listing, the room left and
  unencrypted blobs are answered from that copy, at once.
  `yubiblob_session_refresh()` reads the key again;
  `YUBIBLOB_STORE_IF_UNCHANGED` writes only if the blob is still as the
  session saw it (`YUBIBLOB_ERR_CHANGED` otherwise).
- **Two kinds of store,** told apart by `yubiblob_session_store_kind()`:
  - **the store** (`YUBIBLOB_KIND_STORE`, made by `yb format`): protected
    by the FIDO2 application; the PIN and one touch per blob;
  - **the legacy store** (`YUBIBLOB_KIND_LEGACY`), which used ECDH: less
    secure; the PIV PIN.  Still read and written; `yb format` makes it
    on Windows only, for now.
- **YubiKey and eToken:** `yubiblob_devices_list()` lists both;
  `yubiblob_session_open()` takes a device's id (`yubikey/32283437`), a
  serial number, or NULL for the only one connected.
- **Touches are announced:** a callback says when the key waits for a
  touch, and what for, and another when it no longer does.
- **Calls can be canceled:** a cancel token ends a call from another
  thread, while it waits for its turn or for a touch (on Linux at once; on
  macOS when the touch is given or times out).
- **A touch to open, none to save:** a session opened with
  `YUBIBLOB_OPEN_CACHE_MANAGEMENT_KEY` keeps the store's management key
  (zeroized, locked in memory, checked against the card before each
  use), so unencrypted blobs are written and read without PIN or touch;
  `yubiblob_session_forget_management_key()` drops it (KeePassYB does,
  when a vault is locked).
- **PINs only when needed:** a call that needs the PIN and has none fails
  at once with `YUBIBLOB_ERR_PIN_REQUIRED`.
  `yubiblob_session_fetch_unencrypted()` reads an unencrypted blob
  without any PIN or touch, for a key whose PIN is blocked.
- **Secrets wiped:** PINs, and fetched content when freed, are
  overwritten in memory.

## Example

The key must first be set up with `yb format` (from the
[`yb`](https://crates.io/crates/yb) command).

In Rust:

```rust
use yubiblob::{OpenOptions, Pin, Session, StoreOptions, TouchObserver, TouchReason};

struct Prompt;

impl TouchObserver for Prompt {
    fn waiting(&mut self, _reason: TouchReason) {
        eprintln!("Touch your security key…");
    }
    fn done(&mut self) {}
}

fn main() -> yubiblob::Result<()> {
    let pin = std::env::var("YB_PIN").ok().map(Pin::new); // the FIDO2 PIN
    let mut session = Session::open(None, &OpenOptions::new(), None)?; // the only key
    session.set_touch_observer(Some(Box::new(Prompt)));

    let options = StoreOptions::new().encrypt(true);
    session.store("greeting", b"Hello, security key!", pin.as_ref(), &options, None)?;
    for blob in session.list() {
        println!("{}: {} bytes", blob.name(), blob.size());
    }
    let content = session.fetch("greeting", pin.as_ref(), None)?; // wiped when dropped
    println!("{}", String::from_utf8_lossy(&content));
    Ok(())
}
```

In C:

```c
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <yubiblob.h>

static void waiting(uint32_t reason, void* user) {
    (void)reason; (void)user;
    fprintf(stderr, "Touch your security key…\n");
}

int main(void) {
    const char* pin = getenv("YB_PIN"); /* the FIDO2 PIN (a legacy store: the PIV PIN) */
    const uint8_t* p = (const uint8_t*)pin;
    size_t pin_len = pin ? strlen(pin) : 0; /* 0: no PIN */
    const char hello[] = "Hello, security key!";
    yubiblob_session_t* s = NULL;
    yubiblob_blobs_t* blobs = NULL;
    yubiblob_buffer_t* data = NULL;

    yubiblob_status_t st = yubiblob_session_open(NULL, 0, NULL, &s); /* the only key */
    if (st == YUBIBLOB_OK)
        st = yubiblob_session_set_touch_observer(s, waiting, NULL, NULL);

    /* Store a blob, encrypted and sealed. */
    if (st == YUBIBLOB_OK)
        st = yubiblob_session_store(s, "greeting", (const uint8_t*)hello, strlen(hello),
                                    YUBIBLOB_STORE_ENCRYPT, p, pin_len, NULL);

    /* List: no PIN needed. */
    if (st == YUBIBLOB_OK)
        st = yubiblob_session_list(s, &blobs);
    for (size_t i = 0; i < yubiblob_blobs_count(blobs); i++) {
        const yubiblob_blob_t* b = yubiblob_blobs_get(blobs, i);
        printf("%s: %llu bytes\n", yubiblob_blob_name(b),
               (unsigned long long)yubiblob_blob_size(b));
    }

    /* Fetch: checked, then decrypted with the key's help. */
    if (st == YUBIBLOB_OK)
        st = yubiblob_session_fetch(s, "greeting", p, pin_len, NULL, &data);
    if (st == YUBIBLOB_OK)
        printf("%.*s\n", (int)yubiblob_buffer_len(data),
               (const char*)yubiblob_buffer_data(data));
    else
        fprintf(stderr, "%s\n", yubiblob_last_error_message());

    yubiblob_buffer_free(data); /* overwritten, then freed; NULL is fine */
    yubiblob_blobs_free(blobs);
    yubiblob_session_close(s);
    return st == YUBIBLOB_OK ? 0 : 1;
}
```

```sh
cc example.c $(pkg-config --cflags --libs yubiblob) -o example
```

The C interface's rules (memory, strings, errors, threads) are in the
comments of `yubiblob.h`.  At startup, check that the library is the one
the program was built for, or a later one it can use:

```c
yubiblob_abi_version() == YUBIBLOB_ABI_VERSION
    && (int)yubiblob_abi_minor() >= YUBIBLOB_ABI_MINOR
```

The shared library is named after the former (`libyubiblob.so.4`).

## Several programs at once

- **The programs of one user take turns:** yb, a `yb mount`, and every
  application built on this version of yubiblob or a later one.  A call
  waits at most 90 s, then fails with `YUBIBLOB_ERR_BUSY`; nothing was
  written.  A touch another program waits for is never disturbed.
- **While a session is open,** `yb format` and yb's key commands refuse to
  run on that key ("in use").  While one of them runs, opening a session
  fails with `YUBIBLOB_ERR_BUSY`, at once.
- **Other programs don't take part:** ykman, gpg, a browser, an older yb,
  and another user's yb, `sudo yb` included (run yb as yourself).  Writes
  stay safe, but such a program can end a touch, or make a call fail.

## Building

With [cargo-c](https://github.com/lu-zero/cargo-c):

```sh
cargo cinstall -p yubiblob --release --prefix /usr/local
```

This installs `libyubiblob` (shared and static), `yubiblob.h` and
`yubiblob.pc`.  It builds with Rust and cargo-c alone; the library loads
two system libraries when it runs (or `YB_LIBPCSCLITE` and `YB_LIBFIDO2`
name them), so programs built against it link only libyubiblob:

| | PC/SC | libfido2 |
|---|---|---|
| Debian, Ubuntu | `libpcsclite1`, `pcscd` | `libfido2-1` |
| Fedora | `pcsc-lite` | `libfido2` |
| Arch | `pcsclite` | `libfido2` |
| macOS (Homebrew) | built in | `libfido2` |

On Linux, PC/SC's daemon (`pcscd`) must be running.

Windows isn't
supported for now: libyubiblob builds there, for legacy stores only, but
releases carry no Windows files.

## Packaging

- **The two libraries' paths** can be recorded at build time, so that the
  program finds them where the loader doesn't look (NixOS).  The build
  takes them from `pkg-config`, when it finds `libfido2` and `libpcsclite`,
  or from `YB_LIBFIDO2_PATH` and `YB_LIBPCSCLITE_PATH`.  A nixpkgs package
  needs only `pkg-config`, `libfido2` and (on Linux) `pcsclite` among its
  inputs, and no `patchelf`.
- **A sandboxed application must share yb's runtime directory,**
  `$XDG_RUNTIME_DIR/yb`, to take turns with the user's other programs.
  For a Flatpak: `--filesystem=xdg-run/yb:create`.

## Which crate?

- **[`yb`](https://crates.io/crates/yb):** the command, to set up a
  YubiKey or eToken and manage its blobs.
- **[`yb-core`](https://crates.io/crates/yb-core):** what both are built
  on; its interface changes more often.
- **yubiblob:** this library, for applications in Rust, C and C++.

More: [the storage format](https://github.com/douzebis/yb/blob/main/docs/YBLOB_FORMAT.md),
[the changelog](https://github.com/douzebis/yb/blob/main/CHANGELOG.md).

## License

MIT.
