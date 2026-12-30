<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# libyubiblob

**Named blobs on a YubiKey or eToken, encrypted and sealed by it, from C and C++.**

[![crates.io](https://img.shields.io/crates/v/yubiblob.svg)](https://crates.io/crates/yubiblob)
[![license](https://img.shields.io/crates/l/yubiblob.svg)](https://github.com/douzebis/yb/blob/main/LICENSES/MIT.txt)

![KeePassYB, built on libyubiblob: a vault created on a YubiKey and
unlocked by a key file kept on it, an entry saved without a touch, then
the vault locked and unlocked with the PIN and one touch](https://raw.githubusercontent.com/douzebis/yb/v0.8.0/docs/assets/keepassyb-yubikey.gif)

libyubiblob keeps small files (secrets, keys, a password database) in a
security key's PIV data objects, under names you choose: about 50 KB on a
YubiKey 5, about 108 KB on a Thales eToken Fusion.  Each blob can be
encrypted with a key the security key computes, and is sealed by it, so
that tampering is detected before use.  It is the C interface of
[yb](https://github.com/douzebis/yb): programs list, fetch, store and
remove blobs in their own process, with typed status codes and the PIN
passed in memory.  [KeePassYB](https://github.com/douzebis/keepassyb), a
KeePassXC whose vaults live on the security key, is built on it (above).

## Guarantees

Each one is documented, and checked by regression tests against emulated
keys ([the invariants](https://github.com/douzebis/yb/tree/main/docs/invariants)):

| | |
|---|---|
| **Interrupted writes lose nothing** | A key pulled out, or its memory full, mid-write: the previous version stays. |
| **Several programs, one key** | Every read and write holds the card's lock, and their outcome is that of running them one at a time. |
| **Tampering is detected before use** | A blob altered on the key is refused before it is decrypted or returned. |
| **Reading never writes** | Listing and fetching change nothing on the key. |

## Features

- **Two kinds of store,** told apart by `yubiblob_store_info()`:
  - **the store** (`YUBIBLOB_KIND_POST_QUANTUM`, a historical name, made
    by `yb format`): protected by the FIDO2 application; the PIN and one
    touch per blob, announced by
    `yubiblob_set_touch_callback()` and `yubiblob_set_touched_callback()`;
  - **the legacy store** (`YUBIBLOB_KIND_LEGACY`), which used ECDH: less
    secure; the PIV PIN.  Still read and written; `yb format` makes it
    on Windows only, for now.
- **YubiKey and eToken:** `yubiblob_list_devices()` lists both, with their
  family (`YUBIBLOB_FAMILY_YUBIKEY`, `YUBIBLOB_FAMILY_ETOKEN_FUSION`) and
  label; `yubiblob_open_serial()` takes a serial, or
  `<family>/<serial>` when a YubiKey and an eToken show the same one.
- **A touch to open, none to save:** a session opened with
  `YUBIBLOB_OPEN_CACHE_MANAGEMENT_KEY` keeps the store's management key
  (zeroized, locked in memory, checked against the card before each
  use), so unencrypted blobs are written and read without a touch;
  `yubiblob_forget_management_key()` drops it (KeePassYB does, when a
  vault is locked).
- **PINs only when needed:** listing needs none; writing and decrypting
  need the PIN.  `yubiblob_fetch_unencrypted()` reads an unencrypted blob
  without any PIN or touch, for a key whose PIN is blocked.
- **Snapshots and conditional writes:** `YUBIBLOB_OPEN_SNAPSHOT` reads
  the store once; `YUBIBLOB_STORE_IF_UNCHANGED` writes only if the blob
  is still as the snapshot saw it (`YUBIBLOB_ERR_CHANGED` otherwise).
- **Secrets wiped:** fetched content is overwritten when freed
  (`yubiblob_buffer_free()`).

## Example

The key must first be set up with `yb format` (from the
[`yb`](https://crates.io/crates/yb) command).

```c
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <yubiblob.h>

static void touch(void* user) { (void)user; fprintf(stderr, "Touch your security key…\n"); }

int main(void) {
    const char* pin = getenv("YB_PIN"); /* the FIDO2 PIN (a legacy store: the PIV PIN) */
    size_t pin_len = pin ? strlen(pin) : 0;

    yubiblob_session_t* s = NULL;
    if (yubiblob_open(0, 0, &s) != YUBIBLOB_OK) { /* 0: the only security key connected */
        fprintf(stderr, "%s\n", yubiblob_last_error());
        return 1;
    }
    yubiblob_set_touch_callback(s, touch, NULL); /* one touch per blob */

    /* Store a blob, encrypted and sealed. */
    const char hello[] = "Hello, security key!";
    yubiblob_status_t st = yubiblob_store(s, "greeting", (const uint8_t*)hello, strlen(hello),
                                          YUBIBLOB_STORE_ENCRYPT, (const uint8_t*)pin, pin_len);

    /* List: no PIN needed. */
    yubiblob_blob_info_t* blobs = NULL;
    size_t count = 0;
    if (st == YUBIBLOB_OK && (st = yubiblob_list(s, &blobs, &count)) == YUBIBLOB_OK) {
        for (size_t i = 0; i < count; i++)
            printf("%s: %u bytes\n", blobs[i].name, blobs[i].size);
        yubiblob_blobs_free(blobs, count);
    }

    /* Fetch: checked, then decrypted with the key's help. */
    uint8_t* data = NULL;
    size_t len = 0;
    if (st == YUBIBLOB_OK
        && (st = yubiblob_fetch(s, "greeting", (const uint8_t*)pin, pin_len, &data, &len)) == YUBIBLOB_OK) {
        printf("%.*s\n", (int)len, (const char*)data);
        yubiblob_buffer_free(data, len); /* overwritten, then freed */
    }

    if (st != YUBIBLOB_OK)
        fprintf(stderr, "%s\n", yubiblob_last_error());
    yubiblob_close(s);
    return st == YUBIBLOB_OK ? 0 : 1;
}
```

```sh
cc example.c $(pkg-config --cflags --libs yubiblob) -o example
```

The interface, its rules (memory, strings, errors, threads) and its
versioning: [spec 0039](https://github.com/douzebis/yb/blob/main/docs/specs/0039-c-api.md),
and the comments of `yubiblob.h`.  Before 1.0, a minor version may
change the interface: check `yubiblob_abi_version()` against
`YUBIBLOB_ABI_VERSION` at run time.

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

On Linux, PC/SC's daemon (`pcscd`) must be running.  Windows isn't
supported for now: libyubiblob builds there, for legacy stores only, but
releases carry no Windows files.

## Which crate?

- **[`yb`](https://crates.io/crates/yb):** the command, to set up a
  YubiKey or eToken and manage its blobs.
- **[`yb-core`](https://crates.io/crates/yb-core):** the same store, as a
  Rust library.
- **yubiblob:** this library, for C and C++ programs.

More: [the storage format](https://github.com/douzebis/yb/blob/main/docs/YBLOB_FORMAT.md),
[the changelog](https://github.com/douzebis/yb/blob/main/CHANGELOG.md).

## License

MIT.
