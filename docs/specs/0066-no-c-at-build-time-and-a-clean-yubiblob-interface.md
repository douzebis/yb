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
- in yubiblob: `ErrorKind::LibraryMissing`, `YUBIBLOB_ERR_LIBRARY = 22`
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
  (cargo-c turns it on), so a Rust program gets no C symbols.
- **No yb-core type in the Rust API,** so that yb-core can change without
  breaking `yubiblob`'s semver.
- **Room to grow:** Rust structs and enums are `#[non_exhaustive]` and
  read through methods; C types are opaque, read through functions.
  Adding information is a new function, never an ABI break.
- **The same words everywhere:** "store" and "legacy store" (no other
  names); a serial is text.

#### S3.2 Rust API (crate root)

```rust
pub fn devices() -> Result<Vec<Device>>;

#[non_exhaustive] pub struct Device { .. }
impl Device {
    pub fn serial(&self) -> &str;        // "32283437", "433RFL61"
    pub fn family(&self) -> Family;      // YubiKey, ETokenFusion (non_exhaustive)
    pub fn label(&self) -> Option<&str>;
    pub fn firmware(&self) -> &str;
    pub fn has_store(&self) -> bool;
}

pub struct Session { .. }                // Send, not Sync
impl Session {
    pub fn open(serial: Option<&str>, options: OpenOptions) -> Result<Session>;
    pub fn device(&self) -> &Device;
    pub fn store_info(&self) -> Result<StoreInfo>;
    pub fn list(&self) -> Result<Vec<BlobInfo>>;
    pub fn stat(&self, name: &str) -> Result<BlobInfo>;
    pub fn fetch(&self, name: &str, pin: Option<&Pin>) -> Result<Zeroizing<Vec<u8>>>;
    pub fn fetch_unencrypted(&self, name: &str) -> Result<(Vec<u8>, Signature)>;
    pub fn store(&mut self, name: &str, data: &[u8], pin: Option<&Pin>,
                 options: StoreOptions) -> Result<()>;
    pub fn remove(&mut self, name: &str, pin: Option<&Pin>,
                  options: RemoveOptions) -> Result<()>;
    pub fn refresh(&mut self) -> Result<()>;
    pub fn forget_management_key(&mut self);
    pub fn set_touch_observer(&mut self, observer: Option<Box<dyn TouchObserver + Send>>);
    pub fn touch_canceler(&self) -> TouchCanceler;
}

pub trait TouchObserver { fn waiting(&mut self); fn done(&mut self); }
#[derive(Clone)] pub struct TouchCanceler { .. }   // Send + Sync
impl TouchCanceler { pub fn cancel(&self); }

pub struct Pin(Zeroizing<String>);       // no Debug, no Display
impl Pin { pub fn new(pin: String) -> Pin; }
```

- **Options:** `OpenOptions`, `StoreOptions` and `RemoveOptions` are
  `#[non_exhaustive]` structs with `Default`, set through builder methods:
  - `OpenOptions`: `snapshot`, `cache_management_key`,
    `allow_default_credentials`, `allow_low_pin_attempts`;
  - `StoreOptions`: `encrypt`, `compress`, `if_unchanged`;
  - `RemoveOptions`: `if_unchanged`.
- **The PIN comes with each call that may need it.**  `None` where one is
  needed fails with `ErrorKind::Encrypted` (fetch) or `PinRequired` (a
  write), and nothing happens.  The application asks for the PIN when it
  wants to; no callback asks from inside the library.  The
  `store_info().kind()` (`StoreKind::Store`: the FIDO2 PIN;
  `StoreKind::Legacy`: the PIV PIN) says which PIN to ask for.
- **`StoreInfo`:** `kind()`, `object_count()` and `free_objects()`.
- **`BlobInfo`:** `name()`, `size()`, `stored_size()`, `mtime()`,
  `generation()`, `encrypted()` and `signature()`.
- **Errors:** `Error` (`std::error::Error`) with `kind() -> ErrorKind`
  (`#[non_exhaustive]`: one variant per C status), `message()` and
  `pin_tries() -> Option<u8>`.  `ErrorKind::status()` gives the C code.
  The codes keep today's numbers, so the two can't drift.
- **Touch:** `TouchObserver` replaces the two callbacks.  `waiting()` and
  `done()` run on the session's thread, during the call.  `TouchCanceler`
  can be used from any thread (the UI's Cancel button); it ends the
  pending touch through `CTAPHID_CANCEL` (spec 0063), and the call fails
  with `ErrorKind::NoTouch` (nothing written).
- **Threads:** `Session: Send`, so it can move to a worker thread.  Where
  yb-core's device handle isn't `Send` today, the session runs its
  device work on a thread it owns.  Different sessions may be used
  concurrently.

#### S3.3 C ABI 4

The header is generated by cbindgen from `yubiblob::capi`, as today.

```c
uint32_t    yubiblob_abi_version(void);           /* 4 */
const char *yubiblob_version(void);
const char *yubiblob_last_error_message(void);    /* calling thread's */
int32_t     yubiblob_last_error_pin_tries(void);  /* -1: unknown */

/* Devices */
yubiblob_status_t yubiblob_devices_list(yubiblob_devices_t **out);
size_t            yubiblob_devices_count(const yubiblob_devices_t *);
const yubiblob_device_t *yubiblob_devices_get(const yubiblob_devices_t *, size_t i);
void              yubiblob_devices_free(yubiblob_devices_t *);
const char *yubiblob_device_serial(const yubiblob_device_t *);
uint32_t    yubiblob_device_family(const yubiblob_device_t *);
const char *yubiblob_device_label(const yubiblob_device_t *);    /* or NULL */
const char *yubiblob_device_firmware(const yubiblob_device_t *);
bool        yubiblob_device_has_store(const yubiblob_device_t *);

/* Sessions */
yubiblob_status_t yubiblob_session_open(const char *serial /* NULL: the only one */,
                                        uint32_t flags, yubiblob_session_t **out);
void              yubiblob_session_close(yubiblob_session_t *);
const yubiblob_device_t *yubiblob_session_device(const yubiblob_session_t *);
yubiblob_status_t yubiblob_session_refresh(yubiblob_session_t *);
void              yubiblob_session_forget_management_key(yubiblob_session_t *);
yubiblob_status_t yubiblob_session_set_touch_callbacks(yubiblob_session_t *,
                      yubiblob_touch_callback_t waiting,
                      yubiblob_touch_callback_t done, void *user);
void              yubiblob_session_cancel_touch(yubiblob_session_t *); /* any thread */

/* The store */
yubiblob_status_t yubiblob_store_info(yubiblob_session_t *, uint32_t *kind,
                                      uint32_t *object_count, uint32_t *free_objects);
yubiblob_status_t yubiblob_list(yubiblob_session_t *, yubiblob_blobs_t **out);
yubiblob_status_t yubiblob_stat(yubiblob_session_t *, const char *name,
                                yubiblob_blobs_t **out);           /* a list of one */
size_t      yubiblob_blobs_count(const yubiblob_blobs_t *);
const char *yubiblob_blobs_name(const yubiblob_blobs_t *, size_t i);
/* …_size, _stored_size, _mtime, _generation, _encrypted, _signature */
void        yubiblob_blobs_free(yubiblob_blobs_t *);

/* Blobs */
yubiblob_status_t yubiblob_fetch(yubiblob_session_t *, const char *name,
                                 const uint8_t *pin, size_t pin_len,
                                 uint8_t **data, size_t *len);
yubiblob_status_t yubiblob_fetch_unencrypted(yubiblob_session_t *, const char *name,
                                 uint8_t **data, size_t *len, yubiblob_signature_t *);
yubiblob_status_t yubiblob_store(yubiblob_session_t *, const char *name,
                                 const uint8_t *data, size_t len, uint32_t flags,
                                 const uint8_t *pin, size_t pin_len);
yubiblob_status_t yubiblob_remove(yubiblob_session_t *, const char *name, uint32_t flags,
                                  const uint8_t *pin, size_t pin_len);
void              yubiblob_buffer_free(uint8_t *data, size_t len);  /* zeroizes */
```

- **Conventions kept from ABI 3:**
  - each function returns a status, and writes its out parameters only on
    success;
  - each `*_free` accepts NULL;
  - strings are UTF-8 and NUL-terminated;
  - unknown flag bits fail with `YUBIBLOB_ERR_INVALID_ARGUMENT`;
  - a panic becomes `YUBIBLOB_ERR_INTERNAL`.
- **The status and flag values keep their numbers.**  New:
  `YUBIBLOB_ERR_LIBRARY` (22) and `YUBIBLOB_ERR_PIN_REQUIRED` (23).
- **Store kinds:** `YUBIBLOB_KIND_STORE` (1: the FIDO2 PIN) and
  `YUBIBLOB_KIND_LEGACY` (0: the PIV PIN).  Kind 1's old constant name is
  gone.
- **Removed:** `yubiblob_open` (the `uint32_t` serial), the public
  structs, `yubiblob_set_touch_callback` and
  `yubiblob_set_touched_callback`, `yubiblob_blob_info_clear` and
  `yubiblob_last_pin_tries` (renamed).
- **Lifetimes:** strings and the `yubiblob_device_t *` returned by a
  getter live as long as the list or the session they came from.
- **Threads:** one session is used from one thread at a time, except for
  `yubiblob_session_cancel_touch`, which any thread may call while the
  session is open.  Different sessions may be used from different
  threads.

#### S3.4 Versions and the move

- **Versions:** `yubiblob` 0.8.0 (C ABI 4, soname `libyubiblob.so.0.8`,
  given by cargo-c); yb-core 0.10.0 (its public types lose `pcsc::Error`,
  which a 0.x minor version may do); yb 0.10.0.  The header has
  `#define YUBIBLOB_ABI_VERSION 4`; a program should compare it with
  `yubiblob_abi_version()` at startup, as KeePassYB does.
- **KeePassYB:** its wrapper moves to ABI 4 in one keepassyb commit, and
  its CI's `YB_REV` moves to the yb commit that has it.  The two land
  together: the yb commit first, then keepassyb.
- **The C smoke test** (`yubiblob/tests/c/smoke.c`) and
  `scripts/check-libyubiblob` move to ABI 4.
- **Docs:**
  - the install docs and crate READMEs drop the `-dev` packages from
    the build prerequisites, and keep the run-time ones (libfido2 for
    stores, pcscd);
  - the yubiblob README gets "Packaging" (S2.3) and a Rust example;
  - CHANGELOG.

#### S3.5 Tests

- Every existing C-interface test, ported to ABI 4, passes.
- **Rust tests of the API on the simulated device:**
  - a snapshot session;
  - `if_unchanged` giving `ErrorKind::Changed` and writing nothing;
  - `fetch_unencrypted` without a PIN;
  - `fetch` with `None` on an encrypted blob giving `Encrypted`;
  - a write with `None` giving `PinRequired`, nothing written;
  - `forget_management_key`;
  - `TouchCanceler` from another thread ending a pending touch with
    `NoTouch`, nothing written (with the FIDO2 emulator).
- **An ABI test:** `scripts/check-libyubiblob` checks that the library
  exports exactly the functions in the header (`nm -D`), so that one
  can't appear in one without the other.
- `cargo semver-checks` from here on against `yubiblob` 0.8.0.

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
9. The hardware runs of S2.5 behave as before.
10. Every test of S3.5 passes; the ABI test passes.
11. KeePassYB's CI passes on Linux and macOS against ABI 4.
12. GitHub CI is green, the Windows check of yb-core and libyubiblob
    included.
13. `reuse lint` is clean; the invariants check passes.

## Invariants

- **New, 0032 — "yb loads only the libraries it names, from the places
  it documents":** libfido2 and libpcsclite, in S2.2's order; the
  environment is ignored in secure-execution mode.  Regression tests:
  the search-order tests of S2.5.
- Existing invariants (0001 write ordering, 0002 reads never write, the
  store's and mount's ones) are unchanged: their tests run on the new
  layers.

## Open questions

1. **1.0 now?**  ABI 4 is meant to last.  Release it as 0.8.0 and go to
   1.0 once KeePassYB and RustPass have used it for a release, or make
   this release 1.0 (soname `libyubiblob.so.1`)?  Proposed: 0.8.0, then
   1.0.
2. **The variable names:** `YB_LIBFIDO2` and `YB_LIBPCSCLITE` at run time,
   `YB_LIBFIDO2_PATH` and `YB_LIBPCSCLITE_PATH` at build time.  Something
   else?
3. **The PIN per call** (S3.2) instead of the `PinSource` callback spec 0065 first drafted.
   Proposed: per call, simpler for both languages, and the application
   keeps control of its dialogs.
Decided 2026-12-30:
- spec 0065's former Parts A and C are this spec's Parts 3 and 2; 0065
  refers to it;
- Part 2 stays without asking Laurent first: RustPass's fork is built
  first and shown to him (spec 0065 G5), and without Part 2 a RustPass
  built with the feature would no longer start without libfido2 and
  libpcsclite;
- PC/SC: the `pcsc` crate's wrapper, vendored, over our loader (S2.1);
- no change may need an edit of the nixpkgs recipe (G3, S2.6).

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
