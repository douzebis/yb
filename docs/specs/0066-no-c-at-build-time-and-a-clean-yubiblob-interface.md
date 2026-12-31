<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0066 — No C at Build Time, and a Clean yubiblob Interface

**Status:** draft
**App:** yb-core (parts 1 and 2), yubiblob and libyubiblob (part 3), yb
**Implemented in:** <!-- YYYY-MM-DD, fill after implementation -->

## Problem

yb's libraries can't be used by a Rust program that wants no C at build
time, such as RustPass (spec 0065), and libyubiblob's C interface has
grown by accretion.

**1. Two C libraries are needed to build.**  yb-core links both at build
time, and so everything built on it does (yb, the `yubiblob` crate,
libyubiblob):

| Library | Linked by | Needed to build (Linux) |
|---|---|---|
| libfido2 (with libcbor, OpenSSL) | `yb-core/build.rs`, pkg-config, 1.10 or later | `libfido2-dev`, pkg-config |
| libpcsclite | the `pcsc` crate (`pcsc-sys/build.rs`, pkg-config) | `libpcsclite-dev`, pkg-config |

Without them, the build stops ("libfido2 (1.10 or later) was not found";
"Could not find a PCSC library").  The libyubiblob that Nix builds has
`NEEDED libfido2.so.1` and `NEEDED libpcsclite.so.1`, and it works on
NixOS only because the linker wrote both libraries' store paths in its
RUNPATH.

RustPass shows that a Rust desktop program can do without this: its
binaries depend only on libc, libm and libgcc_s, and it loads the C
libraries it uses (libEGL, libGL, libX11, libxkbcommon, libwayland) at
run time.

**2. C code compiled from a dependency.**  `rcgen` 0.13, used to create
the store key's self-signed certificate, pulls in `ring`, which compiles
C and assembly with `cc`.  It's the only crate in the tree that does on
Linux and macOS (`cargo tree -i cc`; the other one,
`iana-time-zone-haiku`, is for Haiku only).

**3. libyubiblob's interface.**  It is reachable only through C (an
oversight of spec 0039: a Rust program would have to go through C), and
its C side has these flaws:

- **Public structs:** `yubiblob_device_t`, `yubiblob_blob_info_t` and
  `yubiblob_store_info_t` are laid out in the header.  Adding a field
  breaks the ABI: that is why ABI 2 (`serial_text`) and ABI 3 (`family`,
  `label`) happened.
- **Leftovers:** `yubiblob_open` (a `uint32_t` serial, YubiKey only) next
  to `yubiblob_open_serial`; `serial` next to `serial_text` in
  `yubiblob_device_t`; the store kind 1, whose constant's name (kept "for
  the ABI") claims an algorithm yb doesn't use.
- **No cancel:** a touch can't be canceled from the application (spec
  0063 added `yb_core::fido2::cancel_touch`, which libyubiblob doesn't
  expose).
- Two setters for one pair of touch callbacks.

## Goals

- **G1. No C library needed to build** yb-core, yb, the `yubiblob` crate
  and libyubiblob, on Linux and macOS: a machine with only a Rust
  toolchain builds them (no `-dev` package, no pkg-config).
- **G2. The C libraries are loaded at run time,** when first needed:
  libfido2 for stores (FIDO2), libpcsclite for any device (Linux).
  Without them, the build still works, and at run time only what needs
  them fails, with a message that names the library and how to install
  it.  Behavior with the libraries present is unchanged.
- **G3. NixOS works without extra steps, and without a nixpkgs PR:** the
  nixpkgs recipe builds packages that find their libraries **with no
  change to the recipe** other than what r-ryantm's bumps change (version,
  source hash, `cargoHash`).  So the release needs no PR of ours and no
  review by a committer.  The same goes for our own Nix builds and the
  nix-shell.  This is a standing rule, not only for this spec: no yb
  change may need an edit of the nixpkgs recipe (S2.6).
- **G4. No C code compiled from our dependencies** on Linux and macOS:
  `ring` is gone.
- **G5. A clean interface,** designed once and meant to last until 1.0:
  - a safe Rust API in the `yubiblob` crate, which is what RustPass uses;
  - a C ABI (ABI 4) of thin wrappers over it, with no public structs, so
    that adding information never breaks it again.
- **G6. Checked by CI:** each goal above has a check that fails if it
  regresses.

## Non-goals

- **Rewriting libfido2 or the PC/SC client in Rust** (considered and
  rejected 2026-12-30: security-critical code, device quirks, testing on
  the last working eToken).  Re-evaluating Yubico's `yubikit` crate is for
  later.
- **No C compiler at all.**  On Linux, rustc links through `cc`, so a C
  toolchain is present anyway.  G4 is about compiling no C code, not about
  the linker.
- **Windows:** `winscard.dll` stays linked (a system library: nothing to
  install).  No FIDO2 on Windows, as today.  The CI check of yb-core and
  libyubiblob on Windows stays.
- **macOS's PCSC framework** stays linked: it is part of the system.
- Letting a C program give libyubiblob library paths through a function
  (the environment variables of S2.2 do it).
- Symbol versioning (a linker version script) for libyubiblob.
- RustPass itself (spec 0065).

## Specification

### Part 1 — Remove `ring` (yb-core)

#### S1.1 Certificates with `x509-cert`

`rcgen` is replaced by `x509-cert` 0.2's types, which yb-core already
depends on (RustCrypto, pure Rust).  A new module,
`yb-core/src/piv/certificate.rs`, builds the `TBSCertificate` directly,
not through `x509-cert`'s `builder` feature: that feature adds `sha1`,
and its profiles other than `Manual` add extensions that rcgen didn't
write.

- **One function for both devices:** `self_signed_p256(subject,
  public_point, sign)`, where `sign` gets the DER of the to-be-signed
  part and returns its ECDSA signature, as DER.
  - **Hardware** (`piv/hardware.rs`, `generate_certificate`): `sign`
    hashes with SHA-256 and calls `general_authenticate_sign`, as
    rcgen's remote key pair did.  A signing failure now keeps its cause
    (rcgen turned it into `RemoteKeyError`).
  - **Simulated device** (`piv/virtual_piv.rs`): `p256::ecdsa::SigningKey`
    signs directly; the PKCS#8 round trip goes away.
- **The certificate is the one rcgen 0.13 made**, read from rcgen's code:
  - X.509 v3;
  - serial: the first 20 bytes of SHA-256 of the public key point, top
    bit cleared;
  - signature algorithm ecdsa-with-SHA256, without parameters;
  - issuer and subject the same name: `CN`, `O` and `OU` from the
    `/`-separated subject, as UTF8String, each kind once where it first
    appears, with the last value given (rcgen's `DistinguishedName::push`);
    other parts dropped;
  - validity 2000-01-01 (UTCTime) to 9999-12-31 (GeneralizedTime);
  - no extensions.
- **Checked against rcgen itself:** before rcgen was removed, its
  certificates for a fixed key and six subjects (including the empty
  one, a leading `/`, a repeated `CN` and an unknown attribute) were
  recorded in `yb-core/tests/fixtures/rcgen-certificates.tsv`.  A test
  checks that the new code's `TBSCertificate` is byte for byte the same
  for each, and that its signature verifies.

#### S1.2 Check

`scripts/check-no-c-code`: `cargo tree -e normal,build -i cc --target
<t>` finds nothing for `x86_64-unknown-linux-gnu`,
`aarch64-unknown-linux-gnu`, `aarch64-apple-darwin` and
`x86_64-apple-darwin`, with the features we ship.  It runs in local CI and
GitHub CI.

### Part 2 — Load libfido2 and libpcsclite at run time (yb-core)

#### S2.1 Layout

A new private module `yb_core::sys`:

- `sys::loader`: finds and opens a library (S2.2) through `libloading`,
  and resolves its symbols.  The library and its table are kept for the
  life of the process, in a `OnceLock`.  A failure is kept too: installing
  the library later needs a restart.
- `sys::fido2`: a table of function pointers for the 48 libfido2
  functions `fido2/ffi.rs` declares today.  One macro writes both the
  declarations and the loader, so that the list can't drift.  `ffi.rs`'s
  constants and types stay.  `fido_init` is called once, after loading.
- `sys::pcsc`: the PC/SC functions the `pcsc` crate calls, as `pcsc-sys`
  declares them (its 409 lines of declarations become a table).
  - On Linux and the BSDs, they're loaded from libpcsclite.
  - On macOS and Windows, they're linked as today (PCSC framework,
    `winscard`), through the same table type, so the code above it is the
    same everywhere.
  - Types and link names follow each platform as in `pcsc-sys`: `DWORD`
    is `unsigned long` with pcsclite and `uint32_t` on macOS; on macOS,
    `SCardControl` is `SCardControl132`.
- `yb_core::pcsc`: **the `pcsc` crate's safe wrapper, vendored** from
  `pcsc` 2.9.0 (Ran Benita, MIT; 1,751 lines), over `sys::pcsc` in place
  of `pcsc-sys`.
  - **Why vendored:** `pcsc-sys`'s build script always asks the linker for
    libpcsclite.  Its only way out (the `links = "pcsc"` override in
    `.cargo/config.toml`) and Cargo's `[patch]` work only in the top-level
    project, so every program built on yb-core (RustPass) would have to
    set them.  Vendoring keeps their tested safe code and leaves us only
    the loader and the table.
  - **Changes to their code are limited to the binding layer** (the
    `ffi::` calls), each marked `// yb:` so that a comparison with
    upstream shows only them.  The upstream version is noted at the top of
    the module.
  - **Credit:** an `[[annotations]]` block in `REUSE.toml` for the vendored
    files, with Ran Benita's copyright and the MIT license; his license
    text goes in `LICENSES/` if REUSE needs it.
  - **Upkeep:** when `pcsc` releases, the upstream changes are compared
    and brought in by hand (last release 2024-12).
  - Call sites change only their `use` lines.  The `pcsc` and `pcsc-sys`
    crates leave the dependency tree.
  - **If upstream ever adds run-time loading** (a `dlopen` feature in
    `pcsc-sys`, which nobody has asked for yet), we may go back to the
    crate.  Nothing waits on it.
- `yb-core/build.rs` no longer links anything (S2.3).

Only what needs a library loads it:
- listing devices and PIV work load libpcsclite;
- a store's FIDO2 work (touch, hmac-secret, pairing) loads libfido2.

So a legacy store works without libfido2, and the simulated device
(`YB_FIXTURE`) needs neither library.

#### S2.2 Where a library is looked for

In this order, stopping at the first that opens and has every symbol:

1. **The environment:** `YB_LIBFIDO2` or `YB_LIBPCSCLITE`, a full path.
   It's ignored in secure-execution mode (`getauxval(AT_SECURE)` on
   Linux, `issetugid()` on macOS and the BSDs), as glibc ignores
   `LD_LIBRARY_PATH` there.
2. **The path recorded at build time** (S2.3), if there is one.
3. **The soname,** found through the dynamic loader's usual search
   (RUNPATH, `LD_LIBRARY_PATH`, the loader's cache): `libfido2.so.1` and
   `libpcsclite.so.1` on Linux, `libfido2.1.dylib` on macOS.
4. **On macOS only,** Homebrew's and MacPorts' directories:
   `/opt/homebrew/lib`, `/usr/local/lib` and `/opt/local/lib`, which
   `dlopen` doesn't search.

When a library is found but lacks a symbol, the next place is tried, and
in the end the error names the missing symbol ("libfido2 at … is too old:
it lacks fido_…; yb needs 1.10 or later").  When none is found, the error
lists every place tried and says how to install the library (Debian,
Fedora, Arch, Homebrew, NixOS) or how to point `YB_LIBFIDO2` at it.

New error variants:
- in yb-core: `LibraryMissing { library, tried }`;
- in yubiblob: `ErrorKind::Library`, `YUBIBLOB_ERR_LIBRARY = 22`
  in C;
- in the yb CLI: the same text, in the error catalog (spec 0059's style).

#### S2.3 The path recorded at build time

`yb-core/build.rs` looks for each library, **without failing and without
linking**:

1. `YB_LIBFIDO2_PATH` or `YB_LIBPCSCLITE_PATH` in the build environment,
   for packagers;
2. otherwise pkg-config (`pkg_config::Config::new().cargo_metadata(false)
   .atleast_version(…).probe(…)`), when pkg-config and the `.pc` file are
   there: the library's `libdir` joined with the soname, if that file
   exists.

The result goes into the code with `cargo:rustc-env=…` (`env!` in
`sys::loader`).  When neither finds the library, nothing is recorded and
the build goes on silently: that's the "Rust toolchain only" case of G1.
`cargo:rerun-if-env-changed` is set for the variables and
`PKG_CONFIG_PATH`.

**Why this works on NixOS without changing the recipe (G3):**
- nixpkgs' recipe for yb already has `pkg-config`, `libfido2` and (Linux)
  `pcsclite` among its inputs, for linking today.  With this spec they
  serve S2.3 instead: the build records `/nix/store/…-libfido2-…/lib/
  libfido2.so.1` and `/nix/store/…-pcsclite-…-lib/lib/libpcsclite.so.1`.
- Nix finds those store paths in the binary when it scans for references,
  so both libraries stay in the package's run-time closure, as with
  RUNPATH today.
- So r-ryantm's next bump builds a working package with the recipe as it
  is.  The NixOS VM test (`nixosTests.yb`) proves it: it fails if
  either library isn't found.
- Our `default.nix` (its packages and the nix-shell) has the same inputs,
  so `cargo build` in the nix-shell records the paths too.
- A future nixpkgs package of RustPass only needs those three inputs,
  without `patchelf` (the yubiblob README says so, under "Packaging").
- `cargo install yb` on NixOS, outside a nix-shell, records nothing and
  finds nothing at run time.  The error says to set `YB_LIBFIDO2` and
  `YB_LIBPCSCLITE`, or to use nixpkgs' package, or `programs.nix-ld`.

On Debian and the like, with the `-dev` packages installed, the build
records `/usr/lib/<triplet>/libfido2.so.1`; without them, step 3 of S2.2
finds the run-time package's library.  Either way it works.

**What this relies on:** nixpkgs keeping those three inputs in the recipe.
Once yb stops linking, they look unneeded, but removing them breaks the
VM test, and r-ryantm's bumps never change inputs.  S2.6 checks it at
every release.

#### S2.4 libyubiblob and its pkg-config file

- libyubiblob loads the libraries the same way: it's yb-core inside.
  Step 3 uses libyubiblob's own RUNPATH, since it calls `dlopen` itself.
- Its `yubiblob.pc` loses libfido2 and libpcsclite from
  `Requires.private`/`Libs.private`; a static link needs only `-ldl` (on
  older glibc) and libc.

#### S2.5 Checks

- `scripts/check-no-c-links`: `readelf -d` (Linux) and `otool -L` (macOS)
  on the built `yb` and `libyubiblob`.  Allowed: libc, libm, libgcc_s,
  the dynamic loader, libdl and libpthread (older glibc), and on macOS
  libSystem, the PCSC framework and the frameworks Rust's std needs.
  Anything else fails.
- **A bare build:** a Nix derivation that builds yb, the `yubiblob` crate
  and libyubiblob with Rust and cargo-c only: no pkg-config, no
  libfido2, no pcsclite.  It must succeed, and its yb must run `yb
  --version` and `yb self-test` (the simulated device).
- **Missing libraries at run time:** with `YB_LIBFIDO2=/nonexistent`
  and no library otherwise reachable (a test binary built with no
  recorded path):
  - a fetch from a store fails with `LibraryMissing`, naming the places
    tried;
  - listing devices and the legacy store still work (on the simulated
    device: that no FIDO2 call was made).
- **Search order:** unit tests with fake library files: the environment
  first, then the recorded path, then the soname; the environment is
  ignored in secure-execution mode (tested by injecting the secure flag
  in a test build); a library that lacks a symbol is skipped.
- **NixOS:** the VM test passes; `nix-store -q --references` of the
  built package lists libfido2 and pcsclite.
- **Hardware, by hand:** the YubiKey 32283437 (store and legacy store,
  fetch and store with touch); the eToken 605NBN60, **read-only** (list,
  fetch of one encrypted blob with its PIN and a touch), only with the
  user's go and after checking its state.  These show that behavior is
  unchanged.

#### S2.6 The no-recipe-edit rule

Before each release (and in this spec's validation):
- our staged copy of the recipe (`nixpkgs/pkgs/by-name/yb/yb/package.nix`)
  is built from the release with **only** its version, source hash and
  `cargoHash` changed: what r-ryantm's bump will change.  `git diff` of
  the recipe against the previous release must show only those three
  lines;
- `nixpkgs-staging-check` and the yb VM test pass on that build;
- the built package's references include libfido2 and pcsclite.

If a change can't pass this, it doesn't ship as is: it's redesigned, or
it waits for a nixpkgs change the user decides on.  This rule goes into
`nixpkgs/README.md` (the staged recipe's notes) as a standing step.

### Part 3 — A clean interface for yubiblob and libyubiblob

Replaces what spec 0065 first drafted as its Part A: same purpose, but
the C ABI changes, once, to the one meant to last.

#### S3.1 Principles

- **The Rust API is the library;** C is a thin layer.  The `extern "C"`
  functions only convert arguments, call the Rust API and map errors.
  They live in `yubiblob::capi`, built only with the `capi` feature
  (cargo-c turns it on), so a Rust program gets no C symbols; the module
  is `#[doc(hidden)]`, outside the Rust API and its semver.
- **No foreign type in the Rust API:** no yb-core type, so that yb-core
  can change without breaking `yubiblob`'s semver, and no type of another
  crate (`zeroize`, `anyhow`, `p256`), so that their major versions can
  change too.  Secrets have yubiblob's own types (`Pin`, `Secret`), and
  `Error::source()` is `None`, so no yb-core error is reachable through a
  downcast.
- **Room to grow:** fields are private and read through methods; enums
  are `#[non_exhaustive]`; results are structs, not tuples; C types are
  opaque, read through functions.  Adding information is a new function,
  never an ABI break.
- **One naming rule:** C names are `yubiblob_<type>_<method>`, mirroring
  the Rust API (`Session::fetch` is `yubiblob_session_fetch`).
- **The same words everywhere:** "store" and "legacy store" (no other
  names); a serial is text.
- **Thread rules the compiler checks:** `Session` is `Send` (it can move
  to a worker thread), not `Sync` (one thread uses it at a time); every
  other public type is `Send + Sync`.  C states the same rules in words
  (S3.3).
- **Calls block.**  A `Session` call may wait for another call on the
  same device (S3.2, "Threads"), for the card lock, for the touch gate,
  and up to 30 s for each touch it asks (a selection touch, then a
  confirmation).  A GUI makes its calls on a worker thread.  A
  `CancelToken` ends the waits of `open`, `fetch`, `store` and `remove`
  at the points S3.2 lists; the other calls take no token, and their
  wait for the device can't be ended (a later `*_with(options)` can add
  a token without a break).  Reads in a snapshot session and
  `devices()` wait for nothing.

#### S3.2 Rust API (crate root)

```rust
pub fn devices() -> Result<Vec<Device>>;
pub fn touch_cancel_supported() -> bool;   // Linux: true

pub struct Device { .. }                   // Clone, Debug, PartialEq, Eq
impl Device {
    pub fn id(&self) -> &str;              // "yubikey/32283437", "etoken/433RFL61"
    pub fn serial(&self) -> &str;          // "32283437", "433RFL61"
    pub fn family(&self) -> Family;
    pub fn label(&self) -> Option<&str>;
    pub fn firmware(&self) -> &str;
    pub fn has_store(&self) -> bool;
}

pub struct Session { .. }                  // Send, not Sync; Debug: its device's id only
impl Session {
    pub fn open(device: Option<&str>, options: OpenOptions) -> Result<Session>;
    pub fn device(&self) -> &Device;
    pub fn store_info(&self) -> Result<StoreInfo>;
    pub fn list(&self) -> Result<Vec<BlobInfo>>;
    pub fn stat(&self, name: &str) -> Result<BlobInfo>;
    pub fn fetch_unencrypted(&self, name: &str) -> Result<Unencrypted>;
    pub fn fetch(&mut self, name: &str, pin: Option<&Pin>,
                 options: FetchOptions) -> Result<Secret>;
    pub fn store(&mut self, name: &str, data: &[u8], pin: Option<&Pin>,
                 options: StoreOptions) -> Result<()>;
    pub fn remove(&mut self, name: &str, pin: Option<&Pin>,
                  options: RemoveOptions) -> Result<()>;
    pub fn capacity(&self, name: &str, options: &StoreOptions) -> Result<u64>;
    pub fn refresh(&mut self) -> Result<()>;
    pub fn forget_management_key(&mut self);
    pub fn set_touch_observer(&mut self, observer: Option<Box<dyn TouchObserver + Send>>);
}

pub trait TouchObserver {
    fn waiting(&mut self, reason: TouchReason);
    fn done(&mut self);
}

#[derive(Clone, Debug, Default)] pub struct CancelToken { .. }
impl CancelToken {
    pub fn new() -> CancelToken;
    pub fn cancel(&self);
    pub fn is_canceled(&self) -> bool;
}

pub struct Pin { .. }       // zeroized on drop; no Clone, no Display; Debug: "Pin(..)"
impl Pin { pub fn new(pin: impl Into<String>) -> Pin; }

pub struct Secret { .. }    // zeroized on drop; no Clone, no Display; Debug: "Secret(..)"
impl Deref for Secret { type Target = [u8]; }      // and AsRef<[u8]>

pub struct Unencrypted { .. }              // Debug: its length and verdict, no content
impl Unencrypted {
    pub fn data(&self) -> &[u8];
    pub fn into_data(self) -> Vec<u8>;
    pub fn verdict(&self) -> Verdict;
}

// #[non_exhaustive], Clone, Copy, Debug, PartialEq, Eq, Hash:
pub enum Family      { YubiKey, ETokenFusion }
pub enum StoreKind   { Store, Legacy }
pub enum PinKind     { Fido2, Piv }
pub enum Verdict     { Verified, Unsigned, Unverifiable, Corrupted, ChecksumOk }
pub enum TouchReason { Select, Confirm }
pub enum ErrorKind {                       // one variant per C status (S3.3)
    NotFound, StoreFull, CardFull, WrongPin, PinBlocked, NoDevice,
    SeveralDevices, NoStore, CardRemoved, Corrupted, DefaultCredentials,
    InvalidArgument, Internal, Tampered, NoTouch, FewPinAttempts, Replug,
    NoCredential, NoFido2Access, Encrypted, Changed, Library, PinRequired,
    Canceled, Unsupported, Busy,
}
```

- **Opening:** `open(None, …)` opens the only device (two or more:
  `ErrorKind::SeveralDevices`); `open(Some(s), …)` takes a `Device::id()`
  or a bare serial, as KeePassYB's locations do (`yubikey/32283437`); a
  bare serial that matches devices of two families gives
  `SeveralDevices`, an unknown family in an id `InvalidArgument`.  An
  application keeps `id()`, so a new family needs no change in it.
  Opening probes the device and reads its store, under its reader's lock
  like any call (below): it may wait for a call of another session on
  that device, and `OpenOptions::cancel` ends that wait.  The session
  starts with no PIN: the factory PIN yb-core's `Context` preloads
  (`initial_pin`) is cleared at open.
- **Listing:** `devices()` lists afresh each time, and never waits: for
  each reader, it tries its lock; free, it probes the device under the
  lock, and records what it found as the reader's last-seen device;
  busy (a call is running there, so the device is present), it reports
  the last-seen device without sending anything.  A device unplugged or
  replaced is seen at the next listing.
- **Capacity:** `capacity(name, options)` is the largest content that
  `store(name, …, options)` would fit now, in bytes before compression:
  the free room plus what replacing `name` frees, with the family's
  object geometry and the encryption overhead counted.  It reads no
  more than `list()` does.
- **`&self` and `&mut self`:** `&mut self` for every call that may ask
  for a touch or changes the session's state (the management key cache,
  the snapshot, the observer); `&self` for the others.
- **Options:** `OpenOptions`, `FetchOptions`, `StoreOptions` and
  `RemoveOptions` are `Clone + Debug + Default`, with private fields and
  builder methods:
  - `OpenOptions`: `snapshot`, `cache_management_key`,
    `allow_default_credentials`, `allow_low_pin_attempts`,
    `cancel(CancelToken)`;
  - `FetchOptions`: `cancel(CancelToken)`;
  - `StoreOptions`: `encrypt`, `compress`, `if_unchanged`,
    `cancel(CancelToken)`;
  - `RemoveOptions`: `if_unchanged`, `cancel(CancelToken)`.
- **`StoreInfo`** (`Clone + Debug`): `kind()`, `pin_kind()` (which PIN to
  ask for: `Fido2` for a store, `Piv` for a legacy store),
  `object_count()` and `free_objects()` (`u32`).
- **`BlobInfo`** (`Clone + Debug`): `name()`, `size()` and
  `stored_size()` (`u64`), `mtime()` (`SystemTime`), `generation()`
  (`u64`), `encrypted()` and `verdict()`.  The API is 64-bit even where
  today's store format holds 32 bits, so the format can grow without a
  break.
- **`Verdict`:** a blob's signature (legacy store) or checksum (store)
  check, as `yb list` shows it; each variant keeps the number of ABI 3's
  `YUBIBLOB_SIGNATURE_*`.
- **Secrets:** `Secret` holds a fetched blob and `Pin` a PIN; both are
  zeroized on drop, can't be cloned, have no `Display`, and their `Debug`
  shows no content.  `Secret` derefs to `[u8]`: what the application then
  does with the bytes is its own.  (`yubiblob::Pin` is not
  `std::pin::Pin`; import it under another name if both are needed.)

**The PIN.**  It comes with each call that may need it; the application
asks for it when it wants to, and no callback asks from inside the
library.

| Call | Store | Legacy store |
|---|---|---|
| `fetch`, encrypted blob | PIN | PIN |
| `fetch`, unencrypted blob sealed with the management-key salt | PIN, unless the session holds the management key | none |
| `fetch`, unencrypted blob sealed with its own salt (written by yb before 0.9.0) | PIN | none |
| `store`, encrypted | PIN | PIN |
| `store`, unencrypted | PIN, unless the session holds the management key | PIN |
| `remove` | PIN, unless the session holds the management key | PIN |

- **The legacy store** needs the PIV PIN for every write: each blob is
  signed with the slot key (spec 0033), and a YubiKey asks the PIN for
  it; the management key is read with the PIN too (which also repairs an
  interrupted `--protect`, spec 0024).  Reads of unencrypted blobs check
  the signature with the public key, without the PIN.
- **"The session holds the management key":** opened with
  `cache_management_key`, and its cache filled for this store (it
  matches the store's descriptor: yb-core makes that check public).  The
  cache is filled by the session's first call that makes an assertion
  and doesn't end with `Canceled`.  Whether a blob is sealed with the
  management-key salt is read from its trailer, before any assertion
  (yb-core makes that public too).
- **Where the table says "none",** the call makes no FIDO2 traffic at
  all: yb-core opens the FIDO2 device (and asks a selection touch, checks
  the PIN attempts) only when an assertion is needed.  So a write with
  the management key held asks no touch and can't fail on FIDO2.  A PIN
  given there is not used, nor checked.
- **Order of checks:**
  1. arguments: an empty PIN, a PIN with a NUL byte, a NULL where a
     value is needed, a name yb refuses, content larger than the store
     can ever hold: `InvalidArgument`, no try spent;
  2. `Unsupported` (a store on Windows);
  3. a token already canceled: `Canceled`;
  4. the store (the snapshot, or a read);
  5. `NotFound`, `Corrupted` (a fetch), `StoreFull` (a write that can't
     fit), `DefaultCredentials`;
  6. where the table says PIN and none was given: `PinRequired`.

  No PIN try and no touch come before `PinRequired`.  `Changed`
  (`if_unchanged`) is found where spec 0049 finds it, on the read under
  the card lock, so after the PIN and the touch: checking it earlier
  would cost a second whole read of the store per save.  A store
  formatted again since the session read it ends the write with
  `Changed` too (today `Internal`), nothing written, and the snapshot is
  then read again (as spec 0049 does after a failed write), so the next
  write isn't refused for good.
- **PC/SC errors:** no PC/SC service (pcscd not running) gives
  `NoDevice`, naming the service; a reader held by another program
  (`SharingViolation`) gives `Busy` (26).
- **The library uses only the PIN given to the call:** none is kept after
  it, and none is used that the caller didn't give.  A card still on its
  factory PIN gets it from the application like any other PIN
  (`allow_default_credentials` only lifts the refusal of factory
  credentials).
- **What `fetch` checks:** the seal (store) or the signature (legacy
  store); a `Corrupted` blob is refused.  A legacy blob that is
  `Unsigned` or `Unverifiable` is returned, as today; its verdict is in
  `stat()`.  `fetch_unencrypted` is the only call with spec 0044's weaker
  check (no PIN, no touch, checksum only in a store), and the only one
  that fails with `ErrorKind::Encrypted`.

**Errors.**  `Error` (`std::error::Error + Send + Sync + 'static`;
`Debug`; `Display` is the message; `source()` is `None`) with
`kind() -> ErrorKind`, `message()` and `pin_tries() -> Option<u8>`.
`ErrorKind::status()` gives the C code; the codes keep ABI 3's numbers.
New: `Library` (22: libfido2 or libpcsclite missing, S2.2),
`PinRequired` (23), `Canceled` (24), `Unsupported` (25: a store on
Windows, where there is no FIDO2), `Busy` (26: another program holds the
reader).

**Touch.**  `TouchObserver` replaces ABI 3's two callbacks:

- `waiting(reason)` is called when the call starts waiting for a touch:
  `TouchReason::Select` for the selection touch (several keys that can't
  be told apart, spec 0028), `Confirm` for an assertion.  `done()`
  follows every `waiting()`, whatever the outcome: touched, refused,
  timed out, canceled, or failed.  A call whose token is canceled before
  it reaches a touch (at the gate, or earlier) gets neither.
- Both run on the thread making the call, during it, with the gate held
  (below): an observer must not call the library (a call from inside an
  observer fails with `InvalidArgument`: a thread-local flag marks a
  thread that is in a call), and must not wait for a thread that may be
  inside the library.  Showing a prompt, even modally on the GUI thread
  while the call runs on a worker, is fine.  An observer may use a
  `CancelToken` and, in C, read the last error.
- A panic in an observer is caught (with `panic = "unwind"`, the
  default), and the call fails with `ErrorKind::Internal`.  After a
  panic in `waiting()`, `done()` is not called, and nothing is written.
  A panic in `done()` comes after the touch request: the message says
  whether the write was made (`stat()` tells too).  In C, a callback
  must not let a C++ exception or a `longjmp` out: that is undefined
  behavior.

**The gate** (spec 0063 S2, now on every platform).  One touch request at
a time per process: yb-core's gate is taken by every touch request, the
selection touch and pairing's serial probe included, which therefore
also set the process-wide state that `cancel_touch()` (yb's signal
handlers) acts on.  The gate is portable; only spec 0063's timer (the
eToken cycles, ending a pending assertion early) stays Linux-only.
yb-core changes for this:

- `touch_request` and `touch_select` take the observer's two calls and
  the call's `CancelToken`; `waiting()` is called once the gate is held,
  never while queuing behind another session's touch;
- a call holds the gate from its first touch to its last: across a
  selection touch and the confirmation that follows, so no other
  session's prompt comes in between; pairing takes it before it opens
  the candidate FIDO2 devices, so no other session opens a key that is
  waiting for a touch;
- the gate, like the reader locks (below), is a `Mutex<bool>` with a
  `Condvar`: a waiter is woken when it is released, and waits with a
  timeout of 10 ms to look at its token (no fairness beyond that is
  promised); both tolerate poison (a panicking observer unwinds while
  holding them);
- drop guards set the timer's `done` flag and reset the process-wide
  state on every exit, panics included, so a panic neither hangs the
  timer's join nor leaves the state at "pending";
- `touch_select` has no timer thread and blocks no signal: its 50 ms loop
  looks at the token and at the process-wide state, so yb's signal
  handlers end it, and an interrupted poll is read as an interrupt.

**Cancel.**  A `CancelToken` belongs to one operation: the application
makes one (`CancelToken::new()`), passes it in the call's options, and
keeps a clone for its Cancel button, on any thread.  A canceled token
stays canceled.

- The call ends with `ErrorKind::Canceled`, nothing written, at the first
  point where it can stop safely: at its start, while it waits for
  another call on the same device or at the gate, or at a touch.  A
  token canceled before the call starts ends it at its start, so a click
  can't be lost, and a token can't reach another call.
- **When a touch request returns with its token canceled** (the same
  rule on every platform):
  - these errors are returned as they are, since the device answered
    them before any touch and the application must act on them:
    `WrongPin` (with its tries), `PinBlocked`, `FewPinAttempts`,
    `Replug`, `NoCredential`, `NoFido2Access`, `Library`;
  - everything else gives `Canceled`, nothing written: a success (the
    key touched meanwhile), `NoTouch` (refused or timed out), the
    keepalive cancel that `fido_dev_cancel` makes the device return
    (today `Internal`), and any other error.

  So a canceled `remove` never removes, on any platform.  The
  process-wide interrupt (`TouchInterrupted`, yb's signal handlers)
  follows the same rule and gives `Canceled` (today `NoTouch`).
- **Ending the prompt early:** a pending assertion is ended at once
  (after spec 0063's 500 ms hold) by libfido2's `fido_dev_cancel`,
  driven by spec 0063's timer, which yb has on Linux only;
  `touch_cancel_supported()` says whether the prompt ends early (`false`
  elsewhere: the call then ends with `Canceled` when the touch request
  returns, touched or timed out).  The selection touch is yb's own loop,
  so its cancel works on every platform.  macOS needs the timer and a
  hand check on a Mac with a YubiKey (the FIDO2 emulator bypasses
  libfido2's macOS backend), which isn't available; there is no FIDO2
  on Windows.
- A call that asks no touch (a legacy store, a write with the management
  key held) is stopped only before it starts its work.
- A token never affects another call.  The process-wide `cancel_touch()`
  still ends whatever touch is pending, as yb's signal handlers need.

**Threads.**

- `Session: Send`, with no thread of its own: yb-core's `Context` becomes
  `Send`, its four callbacks (`pin_fn`, `fido2_pin_fn`, `on_touch`,
  `on_touched`) gaining `+ Send`.
- **Reader locks:** yb-core keeps one lock per reader, process-wide (PIV
  traffic is addressed by reader), each with the device last seen in
  that reader.  yb-core owns them, since pairing uses them; libyubiblob
  takes them for its calls.
- **Calls on one device are serialized:** each call holds its reader's
  lock from start to end (`open` included), so a second session's call
  on the same device waits for the first (and, with a token, can be
  canceled while it waits).  A call never waits for another reader's
  lock, so two calls can't deadlock; the order is always the reader
  lock, then the card lock or the gate.
- **Other readers, without waiting:** a snapshot session's check that its
  device is still there reads its own reader only.  Pairing counts the
  devices of a family as `devices()` does: it tries each other reader's
  lock, probes it when free, and counts its last-seen device when busy.
  Reads in a snapshot session send nothing and take no lock: the
  session keeps the slot's public key with its snapshot (today `list`,
  `stat` and a legacy `fetch_unencrypted` read it each time).
- **The selection touch** is the one exception: it sends a FIDO2 touch
  request to each candidate YubiKey, including ones another session
  uses, whose card traffic nothing holds back.  That is harmless: an
  eToken is never chosen by touch, and a YubiKey's CCID side keeps
  answering during a touch.
- So invariant 0027 holds for the whole process: no card traffic on a
  device while an assertion on it is pending, from any session, from
  `open()` or from `devices()`.  Calls on different devices run
  concurrently; their touches take turns at the gate.

#### S3.3 C ABI 4

The header is generated by cbindgen from `yubiblob::capi`, as today.

```c
#define YUBIBLOB_ABI_VERSION 4
#define YUBIBLOB_ABI_MINOR   0
uint32_t    yubiblob_abi_version(void);           /* 4 */
uint32_t    yubiblob_abi_minor(void);             /* functions added since 4.0 */
const char *yubiblob_version(void);               /* static */
const char *yubiblob_last_error_message(void);    /* calling thread's */
int32_t     yubiblob_last_error_pin_tries(void);  /* -1: unknown */
bool        yubiblob_touch_cancel_supported(void);

/* Devices */
yubiblob_status_t yubiblob_devices_list(yubiblob_devices_t **out);
size_t            yubiblob_devices_count(const yubiblob_devices_t *);
const yubiblob_device_t *yubiblob_devices_get(const yubiblob_devices_t *, size_t i);
void              yubiblob_devices_free(yubiblob_devices_t *);
const char *yubiblob_device_id(const yubiblob_device_t *);
const char *yubiblob_device_serial(const yubiblob_device_t *);
uint32_t    yubiblob_device_family(const yubiblob_device_t *);
const char *yubiblob_device_label(const yubiblob_device_t *);    /* or NULL */
const char *yubiblob_device_firmware(const yubiblob_device_t *);
bool        yubiblob_device_has_store(const yubiblob_device_t *);

/* Cancel tokens */
yubiblob_status_t yubiblob_cancel_token_new(yubiblob_cancel_token_t **out);
void              yubiblob_cancel_token_cancel(const yubiblob_cancel_token_t *);
bool              yubiblob_cancel_token_is_canceled(const yubiblob_cancel_token_t *);
void              yubiblob_cancel_token_free(yubiblob_cancel_token_t *);

/* Sessions */
typedef void (*yubiblob_touch_waiting_t)(uint32_t reason, void *user);
typedef void (*yubiblob_touch_done_t)(void *user);
yubiblob_status_t yubiblob_session_open(const char *device /* NULL: the only one */,
                      uint32_t flags,
                      const yubiblob_cancel_token_t *cancel,   /* or NULL */
                      yubiblob_session_t **out);
void              yubiblob_session_close(yubiblob_session_t *);
const yubiblob_device_t *yubiblob_session_device(const yubiblob_session_t *);
yubiblob_status_t yubiblob_session_refresh(yubiblob_session_t *);
void              yubiblob_session_forget_management_key(yubiblob_session_t *);
yubiblob_status_t yubiblob_session_set_touch_observer(yubiblob_session_t *,
                      yubiblob_touch_waiting_t waiting,
                      yubiblob_touch_done_t done, void *user);

/* The store */
yubiblob_status_t yubiblob_session_store_info(const yubiblob_session_t *,
                                              yubiblob_store_info_t **out);
uint32_t    yubiblob_store_info_kind(const yubiblob_store_info_t *);
uint32_t    yubiblob_store_info_pin_kind(const yubiblob_store_info_t *);
uint32_t    yubiblob_store_info_object_count(const yubiblob_store_info_t *);
uint32_t    yubiblob_store_info_free_objects(const yubiblob_store_info_t *);
void        yubiblob_store_info_free(yubiblob_store_info_t *);
yubiblob_status_t yubiblob_session_capacity(const yubiblob_session_t *,
                      const char *name, uint32_t flags /* YUBIBLOB_STORE_* */,
                      uint64_t *out);
yubiblob_status_t yubiblob_session_list(const yubiblob_session_t *, yubiblob_blobs_t **out);
yubiblob_status_t yubiblob_session_stat(const yubiblob_session_t *, const char *name,
                                        yubiblob_blobs_t **out);   /* a list of one */
size_t      yubiblob_blobs_count(const yubiblob_blobs_t *);
const yubiblob_blob_t *yubiblob_blobs_get(const yubiblob_blobs_t *, size_t i);
void        yubiblob_blobs_free(yubiblob_blobs_t *);
const char *yubiblob_blob_name(const yubiblob_blob_t *);
uint64_t    yubiblob_blob_size(const yubiblob_blob_t *);
uint64_t    yubiblob_blob_stored_size(const yubiblob_blob_t *);
int64_t     yubiblob_blob_mtime(const yubiblob_blob_t *);       /* Unix seconds */
uint64_t    yubiblob_blob_generation(const yubiblob_blob_t *);
bool        yubiblob_blob_encrypted(const yubiblob_blob_t *);
uint32_t    yubiblob_blob_verdict(const yubiblob_blob_t *);

/* Blobs */
yubiblob_status_t yubiblob_session_fetch_unencrypted(const yubiblob_session_t *,
                      const char *name, yubiblob_unencrypted_t **out);
const uint8_t *yubiblob_unencrypted_data(const yubiblob_unencrypted_t *);
size_t      yubiblob_unencrypted_len(const yubiblob_unencrypted_t *);
uint32_t    yubiblob_unencrypted_verdict(const yubiblob_unencrypted_t *);
void        yubiblob_unencrypted_free(yubiblob_unencrypted_t *);
yubiblob_status_t yubiblob_session_fetch(yubiblob_session_t *, const char *name,
                      uint32_t flags /* none yet: 0 */,
                      const uint8_t *pin, size_t pin_len,
                      const yubiblob_cancel_token_t *cancel,   /* or NULL */
                      yubiblob_buffer_t **out);
yubiblob_status_t yubiblob_session_store(yubiblob_session_t *, const char *name,
                      const uint8_t *data, size_t len, uint32_t flags,
                      const uint8_t *pin, size_t pin_len,
                      const yubiblob_cancel_token_t *cancel);  /* or NULL */
yubiblob_status_t yubiblob_session_remove(yubiblob_session_t *, const char *name,
                      uint32_t flags, const uint8_t *pin, size_t pin_len,
                      const yubiblob_cancel_token_t *cancel);  /* or NULL */
const uint8_t *yubiblob_buffer_data(const yubiblob_buffer_t *);
size_t         yubiblob_buffer_len(const yubiblob_buffer_t *);
void           yubiblob_buffer_free(yubiblob_buffer_t *);           /* zeroizes */
```

- **Conventions:**
  - a function that can fail returns a status, writes its out parameters
    only on success, and sets the calling thread's last error on
    failure; no other function touches the last error, and a success
    doesn't clear it;
  - getters and `void` functions return no status: on a NULL object, or
    an index out of range, getters return NULL, 0, false, or
    `YUBIBLOB_INVALID` (`UINT32_MAX`) for the enum-valued ones (family,
    kinds, verdict), so a NULL never reads as a valid value; `void`
    functions do nothing;
  - out pointers may not be NULL (`YUBIBLOB_ERR_INVALID_ARGUMENT`);
  - each `*_free` accepts NULL;
  - strings are UTF-8 and NUL-terminated;
  - `yubiblob_buffer_data` and `yubiblob_unencrypted_data` are non-NULL
    for any object, even an empty one;
  - unknown flag bits fail with `YUBIBLOB_ERR_INVALID_ARGUMENT`;
  - a panic becomes `YUBIBLOB_ERR_INTERNAL` (in a getter: its NULL, 0,
    false or `YUBIBLOB_INVALID`).
- **Forward compatibility:** within ABI 4, functions, flags, statuses and
  enum values may be added; a caller must accept a status or a value it
  doesn't know.  Each addition raises `YUBIBLOB_ABI_MINOR` (and the
  library's minor version).
- **Values:** the status and flag values keep ABI 3's numbers; new
  statuses as in S3.2 (22–26).  `YUBIBLOB_FAMILY_YUBIKEY` (0) and
  `_ETOKEN_FUSION` (1); `YUBIBLOB_KIND_LEGACY` (0) and `_STORE` (1);
  `YUBIBLOB_PIN_PIV` (0) and `_FIDO2` (1); `YUBIBLOB_VERDICT_*` with the
  numbers of `YUBIBLOB_SIGNATURE_*` (0–4); `YUBIBLOB_TOUCH_SELECT` (0)
  and `_CONFIRM` (1).  Kind 1's old constant name is gone.
- **The PIN:** `pin_len` 0 is the Rust API's `None`, whatever `pin` is
  (an empty `QByteArray` or `std::string` gives a non-NULL pointer);
  NULL with `pin_len` > 0, or a PIN with a NUL byte, is
  `YUBIBLOB_ERR_INVALID_ARGUMENT`; a PIN is UTF-8, not NUL-terminated.
  The table of S3.2 applies.  (In Rust, `Pin::new("")` is the empty PIN,
  refused as `InvalidArgument`.)
- **Cancel tokens:** as `CancelToken`.  Any thread may cancel a token
  while another thread's call uses it; a call keeps its own reference,
  so the application may free its token during the call, but not while
  another of its threads may still cancel it.
- **Touch callbacks:** as `TouchObserver` (`reason` is
  `YUBIBLOB_TOUCH_*`); `done` follows every `waiting`; NULL for both
  removes the observer, and a NULL one of the two is simply not called.
- **`stat`** returns a list of one, so that every blob object is owned by
  a list and freed one way.
- **Removed:** `yubiblob_open` (the `uint32_t` serial), the public
  structs, `yubiblob_set_touch_callback` and
  `yubiblob_set_touched_callback`, `yubiblob_blob_info_clear`; renamed
  under the naming rule: `yubiblob_last_error`, `yubiblob_last_pin_tries`,
  `yubiblob_list_devices`, `yubiblob_open_serial`, `yubiblob_close`,
  `yubiblob_refresh`, `yubiblob_forget_management_key`, `yubiblob_list`,
  `yubiblob_stat`, `yubiblob_store_info`, `yubiblob_fetch`,
  `yubiblob_fetch_unencrypted`, `yubiblob_store`, `yubiblob_remove`.
- **Lifetimes:** strings, the `yubiblob_device_t *` and
  `yubiblob_blob_t *` returned by a getter, and the bytes of
  `yubiblob_unencrypted_data`, live as long as the object they came
  from; a `yubiblob_buffer_t` is always owned, and freed with
  `yubiblob_buffer_free`; `yubiblob_version()`'s
  string is static; `yubiblob_last_error_message()`'s lives until the
  thread's next failing call.
- **Threads:** one session is used from one thread at a time; a cancel
  token from any thread.  Sessions may be used from different threads;
  their calls on one device take turns (S3.2).
- **No quantum wording** in the header, the crate's docs or its README.

#### S3.4 Versions and the move

- **Three versions, each with its own role:**
  - **the ABI**, `YUBIBLOB_ABI_VERSION` 4 and `YUBIBLOB_ABI_MINOR`, the
    numbers a C program checks: at startup, `yubiblob_abi_version()`
    must equal the header's, and `yubiblob_abi_minor()` be at least the
    header's (a library older than the header lacks functions), as
    KeePassYB does for the major today;
  - **the shared library's version** follows the ABI (decided
    2026-12-31): `version = "4.0.0"` in
    `[package.metadata.capi.library]` gives the soname
    `libyubiblob.so.4` (checked with cargo-c on Linux, 2026-12-31;
    macOS: `libyubiblob.4.dylib`), whatever the crate's version.  An
    added function makes it 4.1.0 and `YUBIBLOB_ABI_MINOR` 1; the next
    break, ABI 5, `5.0.0`.  `scripts/check-libyubiblob` checks that its
    major and minor equal the ABI's.  Windows has no versioned name
    (`yubiblob.dll`);
  - **the crate's version**, 0.8.0 (`0.8.0-dev` until the release, like
    the workspace), the Rust API's semver; it is also the pkg-config
    version and `yubiblob_version()`.  cargo-c's own version constants
    are turned off (`emit_version_constants = false`): a
    `YUBIBLOB_MINOR` of 8 beside `YUBIBLOB_ABI_MINOR` would invite
    mistakes, and the committed header then changes only with the ABI.
- **yb-core 0.10.0:** its public types lose `pcsc::Error`; `Context`'s
  callbacks gain `+ Send`; touch requests and the selection touch take
  the observer's calls and a cancel token, behind drop guards; the FIDO2
  device is opened only for an assertion (`PostQuantumProtection` takes
  it lazily); the management key cache's match with a store, and
  whether a blob is sealed with the management-key salt, are public;
  the gate becomes a portable `Mutex` and `Condvar` held across a
  call's touches; reader locks with the last-seen device, and a
  listing that probes free readers only, used by pairing; the simulated
  PIV device asks the PIN for signing and ECDH, as a YubiKey does; with
  `test-fixture`, one simulated backend per fixture path for the process
  (S3.5).  A 0.x minor version may do all of this.
- **yb 0.10.0:** its callbacks become `Send` (e.g. `count_touches` in
  `cli/wizard.rs` takes a `Box<dyn Fn(&str) + Send>`; a test's `Rc<Cell>`
  becomes an atomic); its store, fetch, remove, mount, fsck,
  management-key and format paths follow `PostQuantumProtection`'s lazy
  FIDO2 device.
- **KeePassYB:** its wrapper moves to ABI 4 in one keepassyb commit, and
  its CI's `YB_REV` moves to the yb commit that has it.  The two land
  together: the yb commit first, then keepassyb.
- **The C smoke test** (`yubiblob/tests/c/smoke.c`) and
  `scripts/check-libyubiblob` move to ABI 4.
- **Docs:**
  - the install docs and crate READMEs drop the `-dev` packages from
    the build prerequisites, and keep the run-time ones (libfido2 for
    stores, pcscd);
  - the yubiblob README gets "Packaging" (S2.3) and a Rust example; the
    crate's description and keywords cover Rust as well as C;
  - invariants 0006, 0015, 0019 and 0021 name ABI 4's functions, flags
    and tests; 0027's list of paths drops "libyubiblob's open" (it asks
    no touch);
  - CHANGELOG.

#### S3.5 Tests

- Every existing C-interface test, ported to ABI 4, passes.  The Rust
  tests that call the C functions need the `capi` feature
  (`required-features`); CI's `rust-tests` and `rust-clippy` turn it on
  (`--features yubiblob/capi` beside `yb/self-test,yb/test-fixture`), so
  none is skipped silently, and `yb-fido2-emulator`'s yubiblob tests get
  it through their dev-dependency.
- **The test seam.**  With `test-fixture`, the simulated backend is one
  per fixture path for the process, so two sessions on one simulated
  device share its state, its card lock and its log, as two sessions on
  a real key do (today each open re-reads the file; the tests that
  rely on that change).  `VirtualPiv` gets a log of the commands it
  receives.  A hidden module, `yubiblob::testing` (`#[doc(hidden)]`,
  `test-fixture` only, invariant 0012), reaches a session's log and
  holds its card lock or the gate; it uses no yb-core type in its
  signatures.
- **The PIN, on the simulated device (which asks the PIN for signing and
  ECDH), with the FIDO2 emulator for the store column:**
  - every row of the table, both columns: `None` where a PIN is needed
    gives `PinRequired` with no PIN try and no touch; `None` where none
    is needed succeeds with no FIDO2 traffic (no touch, not even a
    selection touch); a PIN given there is not used;
  - an unencrypted blob sealed with its own salt, with the management key
    held: `PinRequired` without a PIN (yb-core gets a test helper that
    writes such a blob, as yb before 0.9.0 did);
  - `DefaultCredentials` before `PinRequired` (a factory card, no
    `allow_default_credentials`, `None`);
  - `pin_len` 0 with a non-NULL pointer is `None` (C);
  - a card on its factory PIN, opened with `allow_default_credentials`:
    a write with `None` gives `PinRequired`; a PIN given to one call and
    `None` to the next: the second gives `PinRequired`;
  - the order of checks: an empty PIN or one with a NUL byte gives
    `InvalidArgument` with no try spent; a canceled token, `NotFound` and
    `Corrupted` come before `PinRequired`.
- **Other API tests on the simulated device:**
  - a snapshot session; `if_unchanged` giving `Changed`, nothing written;
  - `fetch_unencrypted` without a PIN, and `Encrypted` on an encrypted
    blob;
  - `forget_management_key`;
  - a session opened on one thread and used on another;
  - a call from inside an observer fails with `InvalidArgument`;
  - snapshot reads send nothing (the APDU log);
  - `LibraryMissing` mapped to `ErrorKind::Library` (22);
  - after a failure with status 22–25, a snapshot session's store is the
    one before the call (no re-read); after a store formatted again, the
    write gives `Changed` and the next write works on the new store;
  - `capacity()`: storing exactly that much succeeds, one byte more gives
    `StoreFull`;
  - `devices()` sees a device replaced in its reader.
- **Touch and cancel, with the FIDO2 emulator (Linux).**  A test holds a
  call just before its touch by holding the card lock or the gate.
  - a token canceled from another thread while the call waits for its
    touch: `Canceled`, nothing written;
  - a token canceled before the call starts, and one canceled while the
    call is held before its touch: `Canceled`, nothing written;
  - a token canceled after the last touch: the call succeeds, and the
    next call (another token) is untouched;
  - a call asking no touch (management key held) with a token canceled
    during it: it completes;
  - two sessions on one device: while A waits for its touch, B's read
    and B's `open()` send nothing to the device until A's touch is over
    (the emulator and the log, as `etoken_touch_path_tests.rs` does), and
    B's call with a canceled token ends with `Canceled`; `devices()`
    meanwhile sends nothing to A's device and doesn't wait;
  - the gate, in yb-core with two emulator devices: A waiting for its
    touch, B queued at the gate; canceling B's token ends B with
    `Canceled` and no observer call; A completes on its touch; the gate
    is held across a selection touch and its confirmation (on the
    assembled pieces, `touch_select` then `touch_request`, since the
    emulator hook skips pairing's decision);
  - a wrong PIN with a canceled token gives `WrongPin`; a touch made
    after the token was canceled gives `Canceled`, nothing written; a
    timeout under a canceled token gives `Canceled`;
  - cancel during a touch on both paths: one call (a YubiKey) and the
    cycles (an eToken, `as_etoken_for_tests`), with invariant 0028
    checked (nothing left pending on the emulator);
  - the observer: `done()` after every `waiting()`, on success, wrong
    PIN, timeout and cancel, with the right `TouchReason`; a panicking
    observer gives `Internal`, and the reader lock, the gate and the
    process-wide state are free afterwards;
  - the selection touch (`touch_select` with emulator devices):
    `waiting(Select)`/`done()` pairing, and a cancel ending it;
  - the process-wide interrupt gives `Canceled`;
  - off Linux: `touch_cancel_supported()` is `false`, and a token
    canceled before the call still ends it;
  - status 25 (`Unsupported`) in the Windows job, the only place it can
    happen.
- **C tests:**
  - a cancel token canceled from a second thread (on the emulator, in
    `yb-fido2-emulator`'s yubiblob tests; `scripts/check-libyubiblob`,
    on a legacy store, shows only that the call is safe);
  - every getter on NULL and on an index out of range (enum getters give
    `YUBIBLOB_INVALID`); `_free(NULL)`;
  - out parameters untouched on failure; the last error set on failure
    only, and kept across a success;
  - the PIN convention (NULL with a length, a NUL byte).
- **Mappings:** every `ErrorKind`'s `status()` equals its C constant, and
  every `Verdict`, kind, PIN kind, family and touch reason its C value,
  exhaustively, so the two can't drift.
- **Compile-time:** `Session: Send`; the other public types `Send + Sync`;
  `Error: 'static`.  `Pin` and `Secret`: no `Display` and no `Clone` (doc
  tests that must fail to compile), and `Debug` shows no content.
- **Interface checks (G6):**
  - the generated `yubiblob.h` is kept in the repository
    (`rust/yubiblob/include/yubiblob.h`, signatures and values), and CI
    fails if the generated one differs, so that any ABI change shows in
    review; `scripts/check-libyubiblob` checks that the library exports
    exactly the functions it declares (`nm -D`), and that the library's
    version matches the ABI's;
  - a build without `capi` exports no `yubiblob_` symbol;
  - the public Rust API names no type of yb-core, `zeroize`, `anyhow` or
    `p256` (a check of the crate's public items, e.g. with
    `cargo public-api` or rustdoc's JSON);
  - `grep -i quantum` finds nothing in `yubiblob.h`, the crate's docs
    or its README.
- `cargo semver-checks` against `yubiblob` 0.8.0, in CI once 0.8.0 is
  on crates.io.
- **By hand,** with the user's go, on the YubiKey 32283437 on Linux:
  the premise of the legacy column, that the key refuses a signature
  with its slot key without the PIN; and a fetch and a store canceled
  during their touch.  Not on the eToken.

### Order of work

1. Part 1 (ring): small, separate.
2. Part 2 (loading at run time and NixOS), with its CI checks.
3. Part 3 (the interface), then KeePassYB.

Each part is its own commit series, with local CI green, and GitHub CI
green before the next part is pushed.  One release takes all three: yb
0.10.0, yubiblob 0.8.0.

### Validation criteria

1. `scripts/check-no-c-code` passes; `cargo tree -i ring` finds nothing.
2. The certificate test of S1.1 passes (identical to rcgen's for the six
   recorded subjects).
3. The bare build of S2.5 succeeds, and its yb passes `yb self-test`.
4. `scripts/check-no-c-links` passes on Linux (x86-64 and arm64) and macOS.
5. The tests of missing libraries and of the search order (S2.5) pass.
6. `nixosTests.yb` passes, built from the staged nixpkgs recipe with no
   change other than version and hashes.
7. The built package's references include libfido2 and pcsclite.
8. All yb tests, integration tests and the NixOS VM test pass as before.
9. The hardware runs of S2.5 behave as before; the hand checks of S3.5
   pass on the YubiKey 32283437.
10. Every test of S3.5 passes; the interface checks pass; the soname is
    `libyubiblob.so.4`, and the committed `yubiblob.h` is the generated
    one.
11. KeePassYB's CI passes on Linux and macOS against ABI 4.
12. GitHub CI is green, the Windows check of yb-core and libyubiblob
    included.
13. `reuse lint` is clean; the invariants check passes.

## Invariants

- **New, 0032 — "yb loads only the libraries it names, from the places
  it documents":** libfido2 and libpcsclite, in S2.2's order; the
  environment is ignored in secure-execution mode.  Regression tests:
  the search-order tests of S2.5.  (Done with Part 2.)
- **New, 0033 — "A cancel token ends only the call it was given to,
  and a call that ends with `Canceled` wrote nothing."**  Regression tests: S3.5's
  cancel tests (another thread, before the call, held before the touch,
  at the gate, after the last touch).
- **New, 0034 — "libyubiblob uses a PIN only in the call it was given
  to":** none is kept after the call, and none is used that the caller
  didn't give (the factory PIN included).  Regression tests: S3.5's PIN
  table and factory-PIN tests.
- **New, 0035 — "yubiblob's types never print a PIN or a fetched
  secret":** `Pin` and `Secret` have no `Display` and no `Clone`, and
  their `Debug` shows no content (the bytes a `Secret` derefs to are the
  application's).  Regression tests: S3.5's compile-time and `Debug`
  tests.
- **Reworded, 0027 — "No card connection during a touch":** in
  libyubiblob it holds for the whole process: no session's call, no
  `open()` and no `devices()` sends anything to a device while an
  assertion on it is pending (reader locks; S3.2, "Threads").  The
  selection touch is the named exception (harmless: never an eToken).
  Regression tests: today's, plus S3.5's two-sessions test (B's read and
  B's `open()`, and `devices()`).
- Existing invariants (0001 write ordering, 0002 reads never write, the
  store's and mount's ones) are unchanged: their tests run on the new
  layers.

## Open questions

None left.

Decided 2026-12-30:
- spec 0065's former Parts A and C are this spec's Parts 3 and 2; 0065
  refers to it;
- Part 2 stays without asking Laurent first: RustPass's fork is built
  first and shown to him (spec 0065 G5), and without Part 2 a RustPass
  built with the feature would no longer start without libfido2 and
  libpcsclite;
- PC/SC: the `pcsc` crate's wrapper, vendored, over our loader (S2.1);
- no change may need an edit of the nixpkgs recipe (G3, S2.6);
- the variable names `YB_LIBFIDO2`, `YB_LIBPCSCLITE` (run time) and
  `YB_LIBFIDO2_PATH`, `YB_LIBPCSCLITE_PATH` (build time), as implemented
  in Part 2.

Decided 2026-12-31:
- the PIN comes with each call (S3.2's table), not through a callback as
  spec 0065 first drafted: simpler for both languages, and the
  application keeps control of its dialogs;
- `Session` is `Send` through yb-core's `Context` (its callbacks gain
  `+ Send`), with no thread of its own;
- cancel is a token per operation (`CancelToken`, in the call's
  options; in C, an argument): a canceled token stays canceled, so a
  click before the call isn't lost and can't reach another call; it has
  its own error kind (`Canceled`);
- ending a pending touch is Linux-only for now (`touch_cancel_supported`):
  no Mac is available for the hand check that macOS needs;
- calls are serialized per reader (`open` included, cancelable through
  `OpenOptions`); `devices()` and pairing try each reader's lock and
  report a busy reader's last-seen device without traffic, so nothing is
  stale and nothing waits; invariant 0027 holds for the whole process,
  the selection touch named as its one harmless exception;
- the gate is portable and holds on every platform; only spec 0063's
  timer stays Linux-only;
- `Busy` (26) for a reader held by another program; `capacity()` gives
  the room in bytes;
- `Changed` stays where spec 0049 finds it (after the PIN and the touch),
  rather than a second read per save;
- when a touch request returns with its token canceled, the device's
  PIN and access errors are returned as they are, and everything else
  (a touch, a timeout, the keepalive cancel) gives `Canceled`, on every
  platform;
- the legacy store needs the PIV PIN for every write (each blob is
  signed); the FIDO2 device is opened only for an assertion;
- the shared library's version follows the ABI (soname
  `libyubiblob.so.4`), independent of the crate's version; the crate is
  0.8.0, and 1.0 waits until KeePassYB and RustPass have used ABI 4 for
  a release;
- since ABI 4 is the break meant to last, it is made as good as
  possible, after independent reviews (Fable, 2026-12-31), all
  applied.

## References

- Spec 0028 (FIDO2 stores, libfido2, D9), 0039 (libyubiblob), 0044
  (`fetch_unencrypted`), 0049 (snapshots, `IF_UNCHANGED`), 0056 (eToken
  families, the cached management key), 0062 (`yb mount`), 0063 (touch
  cancel), 0065 (RustPass).
- RustPass's binaries: NEEDED only libc, libm, libgcc_s (checked
  2026-12-30, `readelf -d`).
- Devolutions sspi-rs, `ffi/src/winscard/pcsc_lite/mod.rs`: libpcsclite
  loaded with `dlopen`, `PCSC_LITE_LIB_PATH`.
- `x509-cert` 0.2; `libloading`.
- `pcsc` and `pcsc-sys` (bluetech/pcsc-rust, Ran Benita, MIT): vendored
  wrapper (S2.1); issue 40 (RUNPATH outside the default directories).
- nixpkgs' yb recipe, `pkgs/by-name/yb/yb/package.nix` (inputs
  `pkg-config`, `libfido2`, `pcsclite`).
