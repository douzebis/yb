<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# yb-core

**Named blobs on a YubiKey or eToken, encrypted and sealed by it, from Rust.**

[![crates.io](https://img.shields.io/crates/v/yb-core.svg)](https://crates.io/crates/yb-core)
[![docs.rs](https://img.shields.io/docsrs/yb-core)](https://docs.rs/yb-core)
[![license](https://img.shields.io/crates/l/yb-core.svg)](https://github.com/douzebis/yb/blob/main/LICENSES/MIT.txt)

yb-core keeps small files (secrets, keys, a password database) in a
security key's PIV data objects, under names you choose: about 50 KB on a
YubiKey 5, about 108 KB on a Thales eToken Fusion.  Each blob can be
encrypted with a key derived by the security key, and is sealed by it, so
that tampering is detected before use.
It is the library under the [`yb`](https://crates.io/crates/yb) command
and libyubiblob, its C interface.

## Guarantees

Each one is documented, and checked by regression tests against emulated
keys ([the invariants](https://github.com/douzebis/yb/tree/main/docs/invariants)):

| | |
|---|---|
| **Interrupted writes lose nothing** | A key pulled out, or its memory full, mid-write: the previous version stays. |
| **Several programs, one key** | Operations take the card's lock, and their outcome is that of running them one at a time. |
| **Tampering is detected before use** | A blob altered on the key is refused before it is decrypted or returned. |
| **Reading never writes** | Listing and fetching change nothing on the key. |
| **The management key is never lost** | Changing it is interruption-safe, and it is held in memory that is wiped after use. |

## Features

- **Two kinds of store:**
  - **the store:** protected by the security key's FIDO2 application;
    the PIN and one touch per blob;
  - **the legacy store,** which used ECDH: less secure; still read and
    written, and made by `yb format` on Windows only, for now.
- **YubiKey and eToken:** one interface for both families
  (`DeviceFamily`), selected by serial or `<family>/<serial>`; on an
  eToken, yb never changes the management key's algorithm or length (a
  refused change deactivates the key for good).
- **Blobs** of any content, compressed when it helps (brotli or xz),
  listed with their sizes and modification times.
- **PINs only when needed:** listing needs none; writing and decrypting
  need the PIN.
- **Snapshots and conditional writes:** read the store once, and write
  only if a blob is still as you last saw it.
- **Testing without a YubiKey:** `VirtualPiv`, a simulated YubiKey in
  memory (feature `virtual-piv`).

## Example

The key must first be set up with `yb format` (from the
[`yb`](https://crates.io/crates/yb) command).

```rust,no_run
use yb_core::{orchestrator, store::Store, Compression, Context, ContextOptions, OutputOptions};

fn main() -> anyhow::Result<()> {
    let mut ctx = Context::new(
        ContextOptions::default(),
        Box::new(|| Ok(None)),     // no PIV PIN: not used by this kind of store
        Box::new(|_, _| Ok(None)), // the only YubiKey connected
        OutputOptions::default(),
    )?;
    ctx.fido2_pin_fn = Box::new(|| Ok(std::env::var("YB_PIN").ok()));
    ctx.on_touch = Box::new(|| eprintln!("Touch your YubiKey…"));

    let mut store = Store::from_device(&ctx.reader, ctx.piv.as_ref())?;
    let descriptor = store.descriptor().cloned().expect("a store of the current kind");
    let session = ctx.post_quantum_session()?; // asks for the PIN, once
    let protection = session.protection(&ctx, &descriptor);

    // Store a blob, encrypted and sealed: one touch.
    let stored = orchestrator::store_blob_with(
        &mut store,
        ctx.piv.as_ref(),
        &protection,
        "greeting",
        b"Hello, YubiKey!",
        true, // encrypted
        Compression::Auto,
        None, // the management key: the protection unwraps the store's copy
    )?;
    assert!(stored, "the store is full");

    // List: no PIN, no touch.
    for blob in orchestrator::list_blobs(&store) {
        println!("{}: {} bytes", blob.name, blob.plain_size);
    }

    // Fetch: its seal checked, then decrypted: one touch.
    let data = orchestrator::fetch_blob_with(&store, &protection, "greeting")?;
    assert_eq!(data.as_deref(), Some(&b"Hello, YubiKey!"[..]));
    Ok(())
}
```

Legacy stores (no touch, the PIV PIN), removal, snapshots and the other
operations: see [the documentation](https://docs.rs/yb-core).

## Building

yb-core builds with Rust alone: it compiles no C code and links no C
library but the system's own (on macOS, the PC/SC framework).  It loads
two libraries at run time, the first time it needs each:

| | PC/SC | libfido2 |
|---|---|---|
| Debian, Ubuntu | `libpcsclite1`, `pcscd` | `libfido2-1` |
| Fedora | `pcsc-lite` | `libfido2` |
| Arch | `pcsclite` | `libfido2` |
| macOS (Homebrew) | built in | `libfido2` |
| NixOS | `pcsclite` | `libfido2` |

It looks for each in the path given by `YB_LIBPCSCLITE` or `YB_LIBFIDO2`
(ignored in a setuid program), then where `pkg-config` found it when
yb-core was built (packagers can set `YB_LIBPCSCLITE_PATH` and
`YB_LIBFIDO2_PATH` instead), then where the system's loader finds it.  A
library it can't find makes only the operations that need it fail, with
`yb_core::LibraryMissing`.

At run time, PC/SC's daemon (`pcscd`) must be running on Linux.  On
Windows, only legacy stores are supported for now, without libfido2.

## Which crate?

- **[`yb`](https://crates.io/crates/yb):** the command (`yb store`,
  `yb fetch`, `yb ls`…), to set up a YubiKey and manage its blobs.
- **yb-core:** this library, which both are built on; its interface
  changes more often than `yubiblob`'s.
- **[`yubiblob`](https://crates.io/crates/yubiblob):** the same store, for
  applications in Rust, C and C++ (libyubiblob; used by
  [KeePassYB](https://github.com/douzebis/keepassyb), a KeePassXC with
  its database on a YubiKey).

More: [the storage format](https://github.com/douzebis/yb/blob/main/docs/YBLOB_FORMAT.md),
[the changelog](https://github.com/douzebis/yb/blob/main/CHANGELOG.md).

## License

MIT.
