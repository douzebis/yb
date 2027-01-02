<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0066 — No C at Build Time, and a Clean yubiblob Interface

**Status:** draft
**App:** yb-core (all parts), yubiblob and libyubiblob (part 3), yb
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

**4. The rules are written twice, and several programs are only partly
ordered.**

- yb's data commands (`yb/src/cli/store.rs`, `fetch.rs`, `remove.rs`)
  and `yubiblob/src/lib.rs` each run their own sequences, with two error
  tables.
- yb, KeePassYB, RustPass and a `yb mount` can use one key at once.
  Today only the card commands are ordered (spec 0048's card lock); a
  touch pending in one program is not protected from another program's
  traffic, nothing orders FIDO2 opens, and nothing keeps `yb format` away
  from an application's open session.  Spec 0063's touch cycles keep an
  eToken alive during yb's own touch, but the outcome of each
  combination is not defined.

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
    that adding information never breaks it again;
  - fit for its three clients: yb (the CLI), KeePassYB and RustPassYB,
    with the rules written once.
- **G6. Checked by CI:** each goal of this spec has a check that fails if it
  regresses.
- **G7. Several programs at once, defined:** when one security key is
  used at the same time by yb (several processes), by applications on
  the libraries and by a `yb mount`, every combination has a defined
  outcome, and so does each program outside yb (S3.9).  An outcome is:
  proceeds; waits, at most 90 s for a library call or a mount's
  operation, and for a yb command until the other program is done or a
  signal ends it; or a named error.  Proved by tests in the style of yb's
  concurrency tests, end to end included (S3.13).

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
- in yubiblob: `ErrorKind::Unavailable`, `YUBIBLOB_ERR_UNAVAILABLE =
  22` in C (S3.10), with ABI 4;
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
the C ABI changes, once, to the one meant to last.  It also defines what
happens when several programs use the same security keys at once
(S3.9).  It was designed for its three clients (yb, KeePassYB,
RustPassYB) after three independent reviews of an earlier design
(Fable, 2026-12-31) and a proposal by the last reviewer.

#### S3.1 Principles

- **The Rust API is the library;** C is a thin layer.  The `extern "C"`
  functions only convert arguments, call the Rust API and map errors.
  They live in `yubiblob::capi`, built only with the `capi` feature
  (cargo-c turns it on), so a Rust program gets no C symbols; the module
  is `#[doc(hidden)]`, outside the Rust API and its semver.
- **The rules are written once,** in a session layer in yb-core
  (`yb_core::session`): the PIN table, the order of checks, cancel, the
  copy of the store.  `yubiblob` translates its types; yb's data
  commands use it directly (S3.3).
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
  (S3.7).
- **Calls block, with a bound.**  A library device call may wait for
  another program (S3.8), at most 90 s, then `Busy`; a `CancelToken`
  ends that wait, and the waits for a touch.  A yb command waits until
  the other program is done, with its notice, or until a signal.
  Answers from the session's copy wait for nothing.  A GUI makes its
  device calls on a worker thread.
- **Every combination of programs has a defined outcome** (S3.9): it
  proceeds, waits with a bound, or gets a named error.  No combination
  is left as a known risk.

#### S3.2 Scope and non-goals

**In the API:**

- finding devices, and whether each is set up for yb;
- a session on one device: its store's kind, which PIN it takes, its
  blobs, the room left;
- reading a blob (with the PIN and a touch where the store asks them), and
  reading an unencrypted blob with no PIN and no touch (spec 0044);
- storing and removing a blob, with `if_unchanged` (spec 0049);
- the touch prompt (an observer) and cancel (a token);
- keeping the management key for a session (spec 0056 S5).

**Not in the API, yb only.**  A call stays out when it is one of these:

| Reason | Commands |
|---|---|
| Destroys or creates the store or its keys | `yb format` (guided or not), key generation, the PIV reset (`yb self-test`) |
| Changes a credential | PIN and PUK changes (the guided format), `yb rotate-management-key`, `yb management-key set` |
| Needs a dialog that only a terminal program can own | the guided format, the device picker with its blinking LED |
| Diagnoses or repairs | `yb fsck` (with `--seals`, `--nvm`), `yb self-test`, `yb list-readers`, `yb select` |
| Is a long-running service with its own rules | `yb mount` (two blobs per touch, renames, its own cache; spec 0062) |

An application that meets a device without a store says "run `yb
format`"; it never formats.

**In this spec, though not in the API:** how yb, the libraries and a
mount behave beside one another (S3.9).  It is yb-core's job, below all
three.

**Non-goals:**

- Calls on different keys running at the same time.  The contract leaves
  room to add it later without a break (S3.8).
- A `devices()` that never waits (S3.8 says why).
- Coordination with another user's programs, or with programs that don't
  use yb-core.  Their outcomes are defined (S3.9.6), not prevented.
- yb's options that no application uses: factory credentials allowed,
  few PIN attempts allowed, an explicit management key, a reader name.
  They are options of the session layer, for yb.
- Symbol versioning; Windows FIDO2; RustPassYB itself.

#### S3.3 Layers, and where yb sits

```
 KeePassYB (C++)     RustPassYB (Rust)            yb (CLI)
       |                   |                         |
   C ABI 4 ---------- yubiblob (Rust API)            |
                           |                         |
                  yb_core::session  <--- ls, fetch, store, rm
                           |                         |
              yb-core: store, PIV, FIDO2  <--- format, keys, fsck, mount
                           |
              the turn, the use lock, the change counter (S3.9)
```

**Decision: yb's four data commands move onto `yb_core::session`; yb does
not depend on `yubiblob`.**

- **Why not on `yubiblob`'s API.**  That API loses things on purpose (no
  yb-core type, no error source, prints nothing, asks nothing), and yb
  needs each of them:
  - errors with their cause, "why" and "fix" lines, and exit statuses
    (`yb/src/cli/util.rs:54-75`);
  - `--debug`, `--reader`, `YB_MANAGEMENT_KEY`, `--allow-defaults`,
    `--allow-low-pin-attempts`;
  - several blobs in one write pass (`yb rm a b c`, `remove.rs`);
  - per-blob details (`yb ls -l`: chunks, old encryption;
    `list.rs:102-125`).

  Adding them would grow the API well beyond what the applications
  need, for one client that lives in the same workspace.
- **Why not leave yb as it is.**  Then the rules exist twice, as today,
  and yb's tests don't exercise what the applications run.
- **What the session layer gives.**  One implementation of the PIN
  table, the order of checks and cancel, and one error table.  yb's
  large test suite runs it; `yubiblob` only translates types.
- **"Fit for yb" then means:** every data operation of yb is an
  operation of the session layer, and `yubiblob` exposes the subset the
  applications need, with the same behavior.
- **The locks sit below the session layer,** so that the mount, `yb
  fsck` and the format commands, which don't use it, take turns too.
- **Order:** the locks, the session layer and `yubiblob` first; yb's
  four commands right after, in the same release if time allows.
  Nothing in ABI 4 depends on that last step.

#### S3.4 The three clients

##### KeePassYB (C ABI)

| What it does today (`DeviceStorage.cpp`) | ABI 4 |
|---|---|
| ABI check at startup (:299) | `yubiblob_abi_version`, `yubiblob_abi_minor` |
| list devices (:310-335) | `yubiblob_devices_list`, the `yubiblob_device_*` getters |
| open a session per device (:526-548) | `yubiblob_session_open(id, YUBIBLOB_OPEN_CACHE_MANAGEMENT_KEY, …)` |
| two touch callbacks (:543-544) | `yubiblob_session_set_touch_observer` |
| refresh (:337-346) | `yubiblob_session_refresh` |
| list blobs (:348-369) | `yubiblob_session_list`, `yubiblob_blob_*` (name, size, mtime, generation, encrypted) |
| store kind (:371-385) | `yubiblob_session_store_kind`, `yubiblob_session_pin_kind` |
| fetch (:387-416) | `yubiblob_session_fetch` |
| fetch unencrypted (:418-437) | `yubiblob_session_fetch_unencrypted` |
| store, with `IF_UNCHANGED`, or encrypted for key files (:439-466) | `yubiblob_session_store` |
| remove (:468-488) | `yubiblob_session_remove` |
| forget the management key (:490-496) | `yubiblob_session_forget_management_key` |
| last error, PIN tries (:565-574) | `yubiblob_last_error_message`, `yubiblob_last_error_pin_tries` |
| close on `NoDevice`, `CardRemoved`, `NoStore`, `SeveralDevices` (:553-563) | same statuses, same numbers |

- New for it: no PIN where none is needed (`pin_len` 0, then ask on
  `PIN_REQUIRED`); a Cancel button (a token; NULL where it has none).
- Its own mutex stays.  It then never waits for itself; it can wait for
  another program (a mount at a touch), up to 90 s, then `BUSY`.
- At quit, it cancels the token of a call still waiting, so it doesn't
  wait up to 90 s; its enum gains statuses 22 to 26.
- While KeePassYB has a session on a key, `yb format` and the key
  commands refuse to run on that key (S3.9.4).

##### RustPassYB (Rust API, spec 0065)

| Spec 0065 | Rust API |
|---|---|
| B1: entries disabled when a library is missing | `devices()` fails with `ErrorKind::Unavailable` without libpcsclite or the PC/SC service; its message says what to install.  With libfido2 alone missing, the entries stay enabled (KDBX 4 reads need no FIDO2), and the first call that needs FIDO2 gives `Unavailable` |
| B3: device picker, vault list | `devices()`, `Session::open(Some(id), …)`, `list()` |
| B3: KDBX 4 with no PIN; KDBX 3.1 with PIN and touch | `fetch_unencrypted()`; `fetch()` |
| B3: a locked key | `PinBlocked`, `Replug`, `FewPinAttempts`, `NoCredential`, `NoFido2Access`, then `fetch_unencrypted()` |
| B4: session on a worker, cancel from the UI | `Session: Send`; `CancelToken` |
| B5: save, size check, nothing written when unchanged | `store()` with `if_unchanged`; `room_for()`; `BlobInfo::generation()` |
| B6: which PIN, the touch modal, forget at lock | `pin_kind()`; `TouchObserver`; `forget_management_key()` |
| B7: changes made elsewhere | `refresh()`; `Changed` |
| B10: key file on the token (phase 2) | `store()` with `encrypt`; `fetch()` |

Spec 0065 changes accordingly:

- no `snapshot` option (every session has it);
- `store_info().pin_kind()` becomes `pin_kind()`;
- `ErrorKind::Library` becomes `Unavailable`;
- B5's size check is `room_for()`, without "plus the blob's current
  size";
- the token is an argument, not an option; `Busy` is a new case to show
  ("another program is using the security keys");
- packaged as a Flatpak, it must share yb's runtime directory (S3.9.3).

##### yb (session layer)

| Command | Where | Use of the device (S3.9) |
|---|---|---|
| `yb ls` | session layer: open, the copy of the store | shared |
| `yb fetch`, `--no-check` | session layer: `fetch`, `fetch_unencrypted` | shared |
| `yb store` | session layer: `put` (its all-or-nothing check over several files uses the layer's room computation) | shared |
| `yb rm` | session layer: `remove` of several names, one write pass | shared |
| the PIN prompt | call with the PIN yb has (`YB_PIN`, `--pin-stdin`) or none; on `PinRequired`, prompt, call again | nothing is held while yb waits for typing |
| `yb fsck`, `yb mount` | yb-core below the session layer, as today | shared |
| `yb format`, `rotate-management-key`, `management-key set`, `self-test` | yb-core below the session layer, as today | alone |
| `yb list-readers`, `yb select` | yb-core | none (turns only) |
| the device picker's blinks | yb-core | none; a blink tries the turn and is skipped when it is busy |
| shell completion | yb-core | none; it tries the turn and offers nothing when it is busy |

#### S3.5 Sessions and the PIN

**A session is its device's store as last read.**

- `open` finds the device, probes it and reads its whole store, once
  (`NoStore` if it has none).  There is no other kind of session: what
  spec 0049 calls a snapshot session is the only one.
- **Answers from the copy:** `device`, `store_kind`, `pin_kind`, `list`,
  `room_for`, `fetch_unencrypted`, and the stored bytes that `fetch`
  opens.  They send nothing and wait for nothing.  They are as of the
  last `open`, `refresh` or write of this session.
- `refresh` reads again, always.  A write reads again under the card
  lock, plans from that read (invariant 0021), and leaves the copy
  current.
- **After a failed call:** the copy is unchanged when nothing was
  written; it is read again after a write that failed midway, and after
  `Changed`.  This changes today's `after_write` (`yubiblob/src/lib.rs:
  286-305`), which keeps the fresh read for a `NotFound` or `StoreFull`
  found under the card lock: keeping the old copy is what makes
  `if_unchanged` exact.
- **Identity:** each device call first checks that the session's reader
  still holds its device (family and serial), reading that reader only;
  if not, `NoDevice`, and no PIN is sent.  (Today only snapshot sessions
  check, before writes, by listing every device: lib.rs:261-277.)
- **The paired FIDO2 node:** a store-kind session remembers the device
  node it paired at its first assertion, as the mount does, and reopens
  it after checking the serial: a selection touch is asked at most once
  per session, and `yb fetch` of several blobs asks one, as today.
- **Use of the device:** from `open` to close, a session holds the
  device's use lock, shared (S3.9).  `open` fails with `Busy` while `yb
  format` or a key command runs on that device.
- **The change counter:** `open` registers the device, so each write of
  the session increments its counter (as lib.rs:1003-1006 does today),
  and a mount sees it.  A session doesn't read the counter (S3.9.7 says
  why `refresh` can't skip its read on it).
- **Two sessions on one device** are two independent copies, in one
  process or two.  Their device calls take turns; `if_unchanged` protects
  their writes.
- **The management key** is kept only with `cache_management_key`:
  filled by the session's first assertion in a call that doesn't end
  with `Canceled`, checked against the card before each use (invariant
  0015), dropped by `forget_management_key` and at close.

**The PIN comes with each call** (checked against the code twice,
2026-12-31):

| Call | Store | Legacy store |
|---|---|---|
| `fetch`, encrypted blob | PIN | PIN |
| `fetch`, unencrypted blob sealed with the management-key salt | PIN, unless the session holds the management key | none |
| `fetch`, unencrypted blob sealed with its own salt (yb before 0.9.0) | PIN | none |
| `store`, encrypted | PIN | PIN |
| `store`, unencrypted | PIN, unless the session holds the management key | PIN |
| `remove` | PIN, unless the session holds the management key | PIN |

- Where the table says PIN and none is given: `PinRequired`, at once,
  with no PIN try, no touch and no device traffic.
- Where it says none: no FIDO2 traffic at all; a PIN given there is not
  used, nor checked.
- **yb alone** may give a legacy store's management key
  (`YB_MANAGEMENT_KEY`): `remove` then needs no PIN, as `yb rm` never
  did.  And when yb has no PIN at all, it tells the session so
  (`go_without_pin`), and a legacy store's call goes as far as the device
  allows, with the device's own error.
- A store asks one touch wherever it uses the PIN (plus a selection
  touch when several YubiKeys can't be told apart); a legacy store asks
  none.
- The library uses only the PIN given to the call, and keeps none.  The
  factory PIN is never used unless the application gives it.
- **Nothing is held while a program waits for typing:** the PIN is in
  hand before a device call starts.  So yb prompts before the FIDO2
  PIN-attempts check, where today the check comes first
  (`yb-core/src/context.rs:435-438`); the check still comes before any
  try.

**Room.**  `room_for(name, options)` is the largest content that
`store(name, …, options)` would fit now, stored as is: it uses the
options' `encrypt` and ignores `compress` (compressed content may fit
more) and `if_unchanged`:

- it counts the free objects, the device family's object sizes, the
  trailer and the encryption overhead;
- replacing a blob needs room for the new copy before the old one is
  freed (invariant 0001), so the blob's current size doesn't count;
- on a device that reports its free memory (an eToken), `store` also
  checks that memory before writing, as `yb store` does today
  (`yb/src/cli/store.rs:266-292`), and `room_for` counts it as of the
  last read.  A library client then gets `StoreFull` before any write,
  not `CardFull` during it.

#### S3.6 Rust API (crate root)

```rust
// --- Device calls: one at a time per user (S3.8, S3.9) ---
// Each waits for its turn at most 90 s (Busy); `cancel` ends the wait (Canceled).
pub fn devices(cancel: Option<&CancelToken>) -> Result<Vec<Device>>;

pub struct Session { .. }                  // Send, not Sync; Debug: its device's id
impl Session {
    pub fn open(device: Option<&str>, options: &OpenOptions,
                cancel: Option<&CancelToken>) -> Result<Session>;
    pub fn refresh(&mut self, cancel: Option<&CancelToken>) -> Result<()>;
    pub fn fetch(&mut self, name: &str, pin: Option<&Pin>,
                 cancel: Option<&CancelToken>) -> Result<Secret>;
    pub fn store(&mut self, name: &str, data: &[u8], pin: Option<&Pin>,
                 options: &StoreOptions, cancel: Option<&CancelToken>) -> Result<()>;
    pub fn remove(&mut self, name: &str, pin: Option<&Pin>,
                  options: &RemoveOptions, cancel: Option<&CancelToken>) -> Result<()>;

    // --- Answers from the session's copy: no device, no wait ---
    pub fn device(&self) -> &Device;
    pub fn store_kind(&self) -> StoreKind;
    pub fn pin_kind(&self) -> PinKind;
    pub fn list(&self) -> Vec<BlobInfo>;                       // sorted by name
    pub fn room_for(&self, name: &str, options: &StoreOptions) -> u64;
    pub fn fetch_unencrypted(&self, name: &str) -> Result<Unencrypted>;

    // --- Settings ---
    pub fn forget_management_key(&mut self);
    pub fn set_touch_observer(&mut self, observer: Option<Box<dyn TouchObserver + Send>>);
}

pub fn touch_cancel_supported() -> bool;   // Linux: true

pub struct Device { .. }                   // Clone, Debug, PartialEq, Eq
impl Device {
    pub fn id(&self) -> &str;              // "yubikey/32283437", "etoken/433RFL61"
    pub fn serial(&self) -> &str;
    pub fn family(&self) -> Family;
    pub fn label(&self) -> Option<&str>;
    pub fn firmware(&self) -> &str;
    pub fn has_store(&self) -> bool;
}

pub struct BlobInfo { .. }                 // Clone, Debug
impl BlobInfo {
    pub fn name(&self) -> &str;
    pub fn size(&self) -> u64;
    pub fn mtime(&self) -> SystemTime;
    pub fn generation(&self) -> u64;       // changes with every write of the blob
    pub fn encrypted(&self) -> bool;
    pub fn verdict(&self) -> Verdict;
}

pub struct Unencrypted { .. }              // Debug: its length and verdict
impl Unencrypted {
    pub fn data(&self) -> &[u8];
    pub fn into_data(self) -> Vec<u8>;
    pub fn verdict(&self) -> Verdict;
}

pub struct Pin { .. }       // zeroized on drop; no Clone, no Display; Debug: "Pin(..)"
impl Pin { pub fn new(pin: impl Into<String>) -> Pin; }
pub struct Secret { .. }    // zeroized on drop; no Clone, no Display; Debug: "Secret(..)"
impl Deref for Secret { type Target = [u8]; }       // and AsRef<[u8]>

#[derive(Clone, Debug, Default)] pub struct CancelToken { .. }
impl CancelToken {
    pub fn new() -> CancelToken;
    pub fn cancel(&self);
    pub fn is_canceled(&self) -> bool;
}

pub trait TouchObserver {
    fn waiting(&mut self, reason: TouchReason);
    fn done(&mut self);
}

// Clone + Debug + Default, private fields, builder methods:
pub struct OpenOptions   { .. }   // cache_management_key
pub struct StoreOptions  { .. }   // encrypt, compress, if_unchanged
pub struct RemoveOptions { .. }   // if_unchanged

// #[non_exhaustive], Clone, Copy, Debug, PartialEq, Eq, Hash:
pub enum Family      { YubiKey, ETokenFusion }
pub enum StoreKind   { Store, Legacy }
pub enum PinKind     { Fido2, Piv }
pub enum Verdict     { Verified, Unsigned, Unverifiable, Corrupted, ChecksumOk }
pub enum TouchReason { Select, Confirm }
pub enum ErrorKind   { /* S3.10 */ }

pub struct Error { .. }     // std::error::Error + Send + Sync + 'static; source() is None
impl Error {
    pub fn kind(&self) -> ErrorKind;
    pub fn message(&self) -> &str;         // also its Display
    pub fn pin_tries(&self) -> Option<u8>; // after WrongPin
}
pub type Result<T> = std::result::Result<T, Error>;
```

- **The `&self` / `&mut self` line is the model:** `&mut self` is a device
  call or a change of the session's settings; `&self` reads the copy.
- **The cancel token is the last argument of the six device calls,** in
  Rust as in C: each of the six can wait for another program, so each
  needs it, and the options stay what `room_for` also reads.
- **`open`:** `None` opens the only device (`NoDevice`, or
  `SeveralDevices`); `Some(s)` takes a `Device::id()` or a bare serial (a
  bare serial matching two families: `SeveralDevices`; an unknown
  family: `InvalidArgument`).
- **Defaults** mirror the C flags at 0: `StoreOptions::default()` stores
  unencrypted and uncompressed, without `if_unchanged`.
- **No foreign type:** no type of yb-core, `zeroize`, `anyhow` or `p256`
  in any signature or trait implementation.
- **The principles of S3.1:** fields private, enums
  `#[non_exhaustive]`, results as structs, every type `Send + Sync`
  except `Session` (`Send`).
- **Not in this API** (ABI 3 had some of them): `stat` (it is
  `list()` and a search, on a copy in memory), `store_info` and its
  object counts (no application reads them; `room_for` answers the real
  question), `stored_size`, the `snapshot` option, `FetchOptions`, the
  two "allow" options.  Each can come back as a new function or option
  without a break.

#### S3.7 C ABI 4

Generated by cbindgen from `yubiblob::capi` (feature `capi`, hidden from
the Rust API).

```c
#define YUBIBLOB_ABI_VERSION 4
#define YUBIBLOB_ABI_MINOR   0
uint32_t    yubiblob_abi_version(void);
uint32_t    yubiblob_abi_minor(void);
const char *yubiblob_version(void);               /* static */
const char *yubiblob_last_error_message(void);    /* calling thread's */
int32_t     yubiblob_last_error_pin_tries(void);  /* -1: unknown */
bool        yubiblob_touch_cancel_supported(void);

/* Devices */
yubiblob_status_t yubiblob_devices_list(
                      const yubiblob_cancel_token_t *cancel,      /* or NULL */
                      yubiblob_devices_t **out);
size_t            yubiblob_devices_count(const yubiblob_devices_t *);
const yubiblob_device_t *yubiblob_devices_get(const yubiblob_devices_t *, size_t i);
void              yubiblob_devices_free(yubiblob_devices_t *);
const char *yubiblob_device_id(const yubiblob_device_t *);
const char *yubiblob_device_serial(const yubiblob_device_t *);
uint32_t    yubiblob_device_family(const yubiblob_device_t *);
const char *yubiblob_device_label(const yubiblob_device_t *);     /* or NULL */
const char *yubiblob_device_firmware(const yubiblob_device_t *);
bool        yubiblob_device_has_store(const yubiblob_device_t *);

/* Cancel tokens */
yubiblob_status_t yubiblob_cancel_token_new(yubiblob_cancel_token_t **out);
void              yubiblob_cancel_token_cancel(const yubiblob_cancel_token_t *);
bool              yubiblob_cancel_token_is_canceled(const yubiblob_cancel_token_t *);
void              yubiblob_cancel_token_free(yubiblob_cancel_token_t *);

/* Sessions: device calls and settings */
typedef void (*yubiblob_touch_waiting_t)(uint32_t reason, void *user);
typedef void (*yubiblob_touch_done_t)(void *user);
yubiblob_status_t yubiblob_session_open(const char *device /* NULL: the only one */,
                      uint32_t flags,
                      const yubiblob_cancel_token_t *cancel,      /* or NULL */
                      yubiblob_session_t **out);
void              yubiblob_session_close(yubiblob_session_t *);
yubiblob_status_t yubiblob_session_refresh(yubiblob_session_t *,
                      const yubiblob_cancel_token_t *cancel);     /* or NULL */
void              yubiblob_session_forget_management_key(yubiblob_session_t *);
yubiblob_status_t yubiblob_session_set_touch_observer(yubiblob_session_t *,
                      yubiblob_touch_waiting_t waiting,
                      yubiblob_touch_done_t done, void *user);

/* Sessions: answers from the copy */
const yubiblob_device_t *yubiblob_session_device(const yubiblob_session_t *);
uint32_t          yubiblob_session_store_kind(const yubiblob_session_t *);
uint32_t          yubiblob_session_pin_kind(const yubiblob_session_t *);
yubiblob_status_t yubiblob_session_room_for(const yubiblob_session_t *,
                      const char *name, uint32_t flags /* YUBIBLOB_STORE_* */,
                      uint64_t *out);
yubiblob_status_t yubiblob_session_list(const yubiblob_session_t *, yubiblob_blobs_t **out);
size_t            yubiblob_blobs_count(const yubiblob_blobs_t *);
const yubiblob_blob_t *yubiblob_blobs_get(const yubiblob_blobs_t *, size_t i);
void              yubiblob_blobs_free(yubiblob_blobs_t *);
const char *yubiblob_blob_name(const yubiblob_blob_t *);
uint64_t    yubiblob_blob_size(const yubiblob_blob_t *);
int64_t     yubiblob_blob_mtime(const yubiblob_blob_t *);         /* Unix seconds */
uint64_t    yubiblob_blob_generation(const yubiblob_blob_t *);
bool        yubiblob_blob_encrypted(const yubiblob_blob_t *);
uint32_t    yubiblob_blob_verdict(const yubiblob_blob_t *);
yubiblob_status_t yubiblob_session_fetch_unencrypted(const yubiblob_session_t *,
                      const char *name, uint32_t *verdict /* or NULL */,
                      yubiblob_buffer_t **out);

/* Content */
yubiblob_status_t yubiblob_session_fetch(yubiblob_session_t *, const char *name,
                      const uint8_t *pin, size_t pin_len,
                      const yubiblob_cancel_token_t *cancel,      /* or NULL */
                      yubiblob_buffer_t **out);
yubiblob_status_t yubiblob_session_store(yubiblob_session_t *, const char *name,
                      const uint8_t *data, size_t len, uint32_t flags,
                      const uint8_t *pin, size_t pin_len,
                      const yubiblob_cancel_token_t *cancel);     /* or NULL */
yubiblob_status_t yubiblob_session_remove(yubiblob_session_t *, const char *name,
                      uint32_t flags, const uint8_t *pin, size_t pin_len,
                      const yubiblob_cancel_token_t *cancel);     /* or NULL */
const uint8_t *yubiblob_buffer_data(const yubiblob_buffer_t *);   /* never NULL */
size_t         yubiblob_buffer_len(const yubiblob_buffer_t *);
void           yubiblob_buffer_free(yubiblob_buffer_t *);         /* zeroizes */
```

- **Names:** Rust `Device` is `yubiblob_device_*`, a list of them
  `yubiblob_devices_*`; `Session` is `yubiblob_session_*`; `BlobInfo` is
  `yubiblob_blob_*`, a list `yubiblob_blobs_*`; `Secret` and an
  unencrypted blob's bytes are a `yubiblob_buffer_t`; `CancelToken` is
  `yubiblob_cancel_token_*`.
- **Ownership, one rule per type:** lists, buffers, tokens and sessions
  are owned and freed by their `_free` (`_close` for a session), which
  accepts NULL.  A `yubiblob_device_t *` or `yubiblob_blob_t *` and
  every string are borrowed, and live as long as the object they came
  from.  A buffer is always owned.
- **Statuses:** `yubiblob_status_t` is an `int32_t`, its values
  `#define`d (0 is success), so a caller may store it in an `int`.  A
  function that can fail returns a status, writes its out parameters
  only on success, and sets the calling thread's last error on failure.
  A success doesn't clear the last error.  The pointer that
  `yubiblob_last_error_message()` returns stays valid until the next
  failing call on that thread.
- **Getters** return no status.  On NULL or an index out of range:
  NULL, 0, false, or `YUBIBLOB_INVALID` (`UINT32_MAX`) for the
  enum-valued ones.
- **The PIN:** `pin_len` 0 is "no PIN", whatever `pin` is; NULL with a
  length, or a NUL byte in the PIN, is
  `YUBIBLOB_ERR_INVALID_ARGUMENT`.  UTF-8, not NUL-terminated.  In Rust,
  "no PIN" is `None`; a call given an empty `Pin` fails with
  `InvalidArgument`.
- **Touch callbacks:** NULL for both removes the observer; one NULL is
  simply not called.
- **Flags and values:**
  - `YUBIBLOB_OPEN_CACHE_MANAGEMENT_KEY` 0x8;
  - `YUBIBLOB_STORE_ENCRYPT` 0x1, `_COMPRESS` 0x2, `_IF_UNCHANGED` 0x4;
  - `YUBIBLOB_REMOVE_IF_UNCHANGED` 0x1;
  - unknown bits: `YUBIBLOB_ERR_INVALID_ARGUMENT` (ABI 3's 0x1, 0x2 and
    0x4 of open included);
  - `YUBIBLOB_FAMILY_YUBIKEY` 0, `_ETOKEN_FUSION` 1;
    `YUBIBLOB_KIND_LEGACY` 0, `_STORE` 1; `YUBIBLOB_PIN_PIV` 0, `_FIDO2`
    1; `YUBIBLOB_VERDICT_*` 0 to 4 as ABI 3's signature values;
    `YUBIBLOB_TOUCH_SELECT` 0, `_CONFIRM` 1.
- **Growth within ABI 4:** functions, flags, statuses and enum values
  may be added; each raises `YUBIBLOB_ABI_MINOR`.  A caller accepts a
  status or a value it doesn't know.  At startup it checks that the
  major is the header's and the minor at least the header's.
- **Versions** (S3.12): the shared library's version follows the ABI
  (soname `libyubiblob.so.4`); the crate is 0.8.0; cargo-c's own version
  constants are off; the header is committed and checked.
- **A panic** in the library becomes `YUBIBLOB_ERR_INTERNAL` (in a
  getter: its NULL or zero value).  A callback must not let a C++
  exception or a `longjmp` out.
- No quantum wording in the header, the crate's docs or the README.

#### S3.8 The turn, threads and cancel

**The turn.**

- **One device call at a time per user:** across the threads of a
  process, across the processes that coordinate (S3.9.3), across keys.
- The six device calls take the turn when they reach their device work,
  and hold it to their end, through their touches and their observer's
  callbacks.
- **What the copy can tell is told first,** before the turn:
  `InvalidArgument`, `NotFound`, `Corrupted`, `StoreFull`,
  `DefaultCredentials`, `PinRequired` (S3.10).  So a call that would fail
  for one of these never waits, and a `fetch` that needs no device (an
  unencrypted blob of a legacy store) doesn't either.
- **Two contracts for waiting:**
  - **a library call or a mount's operation** waits for the turn and the
    card at most 90 s in all.  The wait ends in one of three ways: the
    turn (and the card) come, and the call goes on; the call's token is
    canceled: `Canceled`, nothing done (the token is looked at every
    10 ms); or 90 s pass: `Busy`, nothing done.  The longest lawful hold
    is a selection touch, an assertion and a write: under 90 s.  A longer
    one means a program that is stopped or hangs, or one outside the
    boundary that holds the card (S3.9.6);
  - **a yb command** waits without bound, with its "waiting for another
    program…" notice (`yb/src/main.rs:97-99`), until the holder is done
    or a signal ends yb.  A script bounds it with `timeout`.
- No strict fairness is promised among waiters; the hand-over of S3.9.2
  keeps a program that takes the turn again and again from starving
  them.
- **How it is built** is in S3.9.2: one lock file per user.  On Windows it
  is a mutex inside the process (S3.9.8).

**What the turn gives, with no other mechanism:**

- **Invariant 0027 for all the user's coordinating programs:** while a
  touch request is pending, none of them sends anything else to any
  device.  No exception for the selection touch: nothing else is
  running.
- **One prompt at a time,** on every platform, and none between a
  selection touch and its confirmation.  yb-core's gate (spec 0063 S2)
  stays as it is, Linux only; nothing contends for it any more.
- **Fresh answers:** `devices()`, `open()` and pairing's count list every
  reader each time, as today (`yb-core/src/context.rs:244-249`, :272).
  Nothing is remembered between calls, so nothing is stale.
- **No state shared between sessions** but the locks of S3.9.

**Thread rules.**

- `Session` is `Send`: one thread uses it at a time, any thread.  Every
  other type is `Send + Sync`.  A `CancelToken` is canceled from any
  thread.
- C says the same in words: one session, one thread at a time (answers
  from the copy included); sessions may live on different threads.
- **Calls block.**  An application makes device calls on a worker.

**Why `devices()` waits its turn like the others.**

- A `devices()` that never waits must answer from memory while another
  call runs: a remembered listing (stale by nature, which is what the
  last-seen devices were), or an error the application must handle.
- None of the three clients needs it.  With a token, an application can
  give up the wait when it wants; without one, the wait is 90 s at most.

**What a later version may change without a break.**  The contract is
only this: device calls block and may wait for one another, at most
90 s (a library call); while a touch request is pending, the user's coordinating programs
send nothing else to that device; one session, one thread at a time.  A
turn per key, later, shortens waits and breaks none of it.

**The touch observer** (per session).

- `waiting(reason)` is called before each touch request: `Select` for the
  selection touch, `Confirm` for an assertion.  `done()` follows every
  `waiting()`, whatever the outcome.
- Both run on the calling thread, inside the turn.  An observer may use a
  `CancelToken` and nothing else of the library: a device call from
  inside it fails with `InvalidArgument`.  It must not wait for a thread
  that is waiting for the turn.
- **A panic in an observer** (Rust) unwinds to the caller, like any panic
  in the caller's own code.  Guards release the turn and forget the PIN;
  nothing was written, since every touch comes before the call's writes;
  the session stays usable.  The library catches nothing in Rust; the C
  layer turns a panic into `YUBIBLOB_ERR_INTERNAL`.

**Cancel** (a token per operation).

- The application makes a token, passes it to the call, keeps a clone for
  its Cancel button.  A canceled token stays canceled; a token never
  affects another call.
- **Where the token is looked at:** when the call starts; while it waits
  for the turn; before each touch request; during a selection touch (on
  every platform); when a touch request returns.
- **When a touch request returns under a canceled token:**
  - `WrongPin` (with its tries), `PinBlocked` and `Replug` are returned
    as they are: the PIN's state changed, and the user must know;
  - anything else gives `Canceled`, nothing written: a touch made
    meanwhile, no touch, the answer to yb's own cancel, any other error.
- **Ending the prompt early** is Linux only (spec 0063's timer drives
  `fido_dev_cancel`); `touch_cancel_supported()` says so.  Elsewhere the
  call ends with `Canceled` when the request returns.
- A token canceled after the last touch, or during device work that asks
  no touch, changes nothing: the call completes.  For `devices`, `open`
  and `refresh`, the token only ends the wait for the turn.
- `waiting()` is not called for a touch request that the token stops
  before it starts.

#### S3.9 Several programs at once

##### S3.9.1 The goal

Every combination of these has a defined outcome: several `yb`
commands; several applications on libyubiblob or `yubiblob`; one `yb
mount` per key; one key or two.  "Defined" means one of: proceeds; waits
(at most 90 s for a library call or a mount's operation; for a yb
command, until the other program is done or a signal ends it); a named
error.  It also means saying what each program sees
afterwards.

##### S3.9.2 The mechanism

**yb's runtime directory,** one per user, mode 0700.  It is resolved
only when a real lock is taken (simulated devices take none unless a
test opts in, S3.11):

1. `$XDG_RUNTIME_DIR/yb`, when the variable is set.  Except in a strict
   or devmode snap, whose `XDG_RUNTIME_DIR` is its own
   (`…/snap.$SNAP_INSTANCE_NAME`): there yb uses the parent's,
   `/run/user/<uid>/yb`, and if the snap's confinement refuses it, every
   device call fails with `Unavailable` ("security keys aren't supported
   in this snap");
2. else `/run/user/<uid>/yb`, when `/run/user/<uid>` exists and belongs
   to the user (a cron job or a bare shell joins the user's session);
3. else under the home directory from the password database (not
   `$HOME`, which snaps and builds override):
   `~/Library/Application Support/yb/run` on macOS,
   `~/.local/state/yb/run` elsewhere;
4. else `/tmp/yb-<uid>`, for an account with no usable home (a service).

It must be a directory owned by the user, with no access for others, and
not a symbolic link.  If it can't be made so, every device call that
needs a real lock fails with `Unavailable`, naming the path: yb doesn't
run uncoordinated.  Its files are opened with `O_CLOEXEC`, so an
application's child process doesn't inherit its locks.

**The locks.**  All are `flock`s on files there, except the card lock.
"Admin" is `yb format`, `rotate-management-key`, `management-key set`,
and `yb self-test`'s own device work.

| Lock | File | Shared by | Alone for | Waits? | Job |
|---|---|---|---|---|---|
| **The turn** | `turn` | nobody | whoever talks to a key, any key, for one device call | a library call or a mount's operation: 90 s at most, cancelable; a yb command: until the holder is done, or a signal | no traffic during a touch; one prompt at a time |
| **Waiters' mark** (new) | `turn.next` | the waiters for the turn, while they wait | a taker's check that nobody waits, without waiting | never | hand-over of the turn (below) |
| **Use** (new) | `<family>-<serial>.use` | sessions, a mount, yb's data commands and `yb fsck`, for their life | admin, for its device work | no: refused at once | nobody's store or keys change under an open session |
| **Mount** (today's) | `<family>-<serial>.mount` | nobody | one `yb mount`, for its life | no | one mount per key; names the mount in messages |
| **Changes** (today's) | `<family>-<serial>.changes` | readers of the counter | each increment, briefly | briefly | a mount learns of others' writes |
| **The card lock** (today's, spec 0048) | PC/SC, in pcscd | nobody | each command, whole read and write pass | a library call or a mount's operation: within its 90 s, cancelable (below); a yb command: until the card is free, with its notice | serializable writes; the one lock that programs outside honor |

**Rules for all of yb-core,** not only the session layer:

1. **Everything sent to a device is sent inside the turn.**  The session
   layer's calls and the mount's operations take the turn for their whole
   device work.  Any other code takes it at yb-core's doors to a device:
   - every PC/SC connection, where it takes the card lock
     (`piv/session/transport.rs:274-293`).  This covers `HardwarePiv`,
     the free-memory measure (`nvm.rs:43`) and the eToken's blink;
   - an open FIDO2 device (`fido2/mod.rs:220-247`);
   - eToken recovery (`piv/recovery.rs`, run from discovery,
     `piv/hardware.rs:140-159`, :286);
   - the raw serial probe on a FIDO2 node (`fido2/pairing.rs:77-88`);
   - the blink loops (`piv/hardware.rs:845-915`, :919-930), which run on
     their own threads.

   The turn is reentrant for the thread that holds it, and `Turn` is not
   `Send`.  Two takers never wait: a blink tries the turn and skips that
   blink when it is busy, and shell completion (`yb/src/complete.rs`)
   tries it and offers nothing when it is busy.  PC/SC's reader list is
   not a door: it sends nothing to a card, and the mount reads it every
   idle second.  `yb-core/src/bin/nvm_frag_test.rs` is a development
   tool, outside the boundary.
2. **No FIDO2 device is open outside the turn,** and none while a program
   waits for typing.  A device is opened for an assertion or a selection
   touch, and closed before the turn is given up.  A session remembers
   the device node it paired, as the mount does, and reopens it after
   checking its serial, so a later call asks no selection touch again.
3. **libfido2's own lock** (Linux).  libfido2 1.17 takes an exclusive
   `flock` on the device node when it opens it, retrying for about 21 s,
   and keeps it until it closes the device (`src/hid_linux.c:257-300`;
   checked on 2026-12-31, S3.13.3):
   - yb probes that lock before it opens the FIDO2 side, and before PIV
     work on an eToken (S3.9.6).  It releases its probe before
     `fido_dev_open`, so libfido2 never waits on yb's own probe;
   - an open that loses a race after the probe ends after the retries
     with `FIDO_ERR_INTERNAL`, a code libfido2 also gives for other
     failures.  yb then probes the lock again: held gives `Busy`, free
     gives `Internal`;
   - the nodes probed: the session's node when it is known; during
     pairing, each candidate.  A candidate locked by another program is
     left out; if no candidate is left, the call gives `Busy`;
   - libfido2 opens the node without `O_CLOEXEC`: a child process
     started while a device is open inherits the lock and holds it as
     long as it lives.  Rule 2 keeps that window to one device call
     (S3.14);
   - on macOS libfido2 opens the device exclusively
     (`kIOHIDOptionsTypeSeizeDevice`, `src/hid_osx.c:451`), with no
     `flock`: yb has no probe there, and a second open fails (S3.14).

**How the turn is built.**

- Each taker opens the `turn` file itself and takes an exclusive `flock`
  on its own descriptor.  Locks of different descriptors exclude one
  another even inside one process, so the same lock orders threads and
  processes: **one mechanism for both.**
- It is taken without blocking, every 10 ms, so that the taker can look
  at its token and at its bound.
- After taking it, the taker checks that the path still names the file
  it locked (a cleaner may have removed it), else it starts over.
- The kernel releases it when its holder dies, however it dies.  A
  holder that is stopped or hangs keeps it: a library call or a mount's
  operation behind it gets `Busy` after 90 s; a yb command waits, with
  its notice.
- **Hand-over.**  A waiter holds `turn.next` shared while it polls, and
  releases it once it has the turn.  A taker that released the turn less
  than 50 ms ago first tries `turn.next` alone, without waiting.  If that
  fails, someone waits, and the taker sleeps two poll periods before its
  first try.  So a program that takes the turn again and again (a door
  crossed per exchange, a loop of calls) lets waiters in, and a stopped
  waiter costs it 20 ms and blocks nobody.
- **A touch in progress is recorded.**  While a holder waits for a touch,
  the `turn` file says which device and since when (`CLOCK_MONOTONIC`,
  which processes share); the holder clears it after.  A taker that
  finds a record left by a dead holder waits until 30 s after its start
  before any PIV work on that eToken, so the abandoned request has
  ended; on a YubiKey it goes on at once.

**The card lock, bounded for the libraries and the mount.**  PC/SC has
no timed transaction.  A library call or a mount's operation begins its
transaction on a helper thread, one per reader, and waits for it with
the rest of its 90 s and its token: then `Busy` or `Canceled`.  The
helper sends nothing: it connects, begins the transaction, ends it and
disconnects; a later call on that reader reuses a pending helper.  yb's
commands wait on their own thread, without bound, with their notice.

**The order of locks** is the turn, then the card lock; the counter's
lock inside.  The use lock is only tried, never waited for, so it has no
place in the order.  Nothing waits while holding a lock that comes
later, and inside the boundary the card's holder always holds the turn:
nothing can deadlock.

**The use lock.**

- `open` takes it shared, right after it has found its device and before
  it reads the store; the session keeps it to its close.  A mount takes
  it shared beside its mount lock; yb's data commands and `yb fsck` take
  it shared for their run.
- Admin takes it alone, without waiting, before it changes anything (yb
  lists and probes devices first), and keeps it for its device work.
  `yb self-test` holds it alone only around its own device work (the
  reset and the credentials, the legacy format, the free-memory
  measures, the last reset) and holds nothing while its child processes
  run.  If it can't take it again for the last reset, it stops with its
  "state preserved" message.
- So each side excludes the other, and neither waits:
  - admin finds a user: it refuses, "this security key is in use by
    another program (mounted at ~/yb, or an application): close it
    first".  The message names the mount point when there is one, and
    no serial (invariant 0011);
  - `open` finds admin: `Busy`, "yb is setting this security key up
    (format or key change)", for as long as admin runs.
- A program that dies releases it.  An application that keeps a session
  on a key it no longer sees keeps the lock until it closes the session;
  the message says to close the application.

**A protocol for ABI 4's life.**  The directory's rules, the files'
names and the lock modes above are a protocol between programs released
at different times: yb, the libyubiblob inside KeePassYB, the crate
inside RustPassYB.  They don't change within ABI 4.  Growth keeps
today's takers excluded: a turn per key, for instance, becomes `turn`
taken shared plus `<family>-<serial>.turn` alone, which a taker of `turn`
alone still excludes.  A change that breaks the protocol is a new ABI.

##### S3.9.3 The boundary

**Programs coordinate when they follow the protocol of S3.9.2 (this
release of yb-core or later, within ABI 4) and see the same runtime
directory.**

| Program | Coordinates? | Why |
|---|---|---|
| yb, KeePassYB, RustPassYB, a mount, of one user | yes | same directory |
| The same user's cron job or bare shell | yes | rules 2 to 4 of the directory |
| Another user (`sudo yb …` included) | no | another directory |
| A Flatpak | only if it shares the directory (`--filesystem=xdg-run/yb:create`) | detected: see below |
| A strict or devmode snap | if the confinement lets it use `/run/user/<uid>/yb`; else `Unavailable` | rule 1 of the directory |
| A classic snap | yes | it keeps the user's `XDG_RUNTIME_DIR` |
| Another container | not detected | a private directory looks like the shared one |
| An older yb or libyubiblob | no | it takes no turn and no use lock |
| ykman, SafeNet Authentication Client, OpenSC, gpg, a browser, ssh | no | not yb |

- **A Flatpak is detected** by `/.flatpak-info`, which flatpak writes
  from the sandbox's context.  Whether that file also tells that the
  directory is shared is confirmed during the implementation, by one run
  of `flatpak run --filesystem=xdg-run/yb:create APP cat /.flatpak-info`
  recorded in this spec.  If it does, a Flatpak without the grant gets
  `Unavailable` with the packaging hint; if it doesn't, the row reads
  "not detected", like another container's.
- **Today's packages:** KeePassYB's `snap/snapcraft.yaml` is strict with
  no PC/SC plug, so security keys don't work in that snap anyway; neither
  application has a Flatpak manifest.  The packaging rule goes into the
  yubiblob README.
- `sudo yb` is documented as "run yb as yourself".
- Programs outside the boundary get the outcomes of S3.9.6.

##### S3.9.4 The matrix

A and B are programs inside the boundary: any mix of yb commands,
applications and a mount.  The cell is what happens to B.

"A device call" is any of the six, a yb data command's, or a mount's
operation that reaches the key.  "Admin" is as in S3.9.2.  "Waits"
means: a library call or a mount's operation waits at most 90 s in all
(then `Busy`, or `EBUSY` for a mount) and its token ends the wait; a yb
command waits until A is done, with its notice, or until a signal ends
it.

| A is… | B asks its copy (or a mount serves from memory) | B makes a device call | B starts admin on A's key |
|---|---|---|---|
| **idle, a session open** (answering from its copy) | proceeds | proceeds | refused at once: "in use" |
| **at yb's device picker** (blinking the keys, before any lock) | proceeds | proceeds: a blink holds the turn for one blink, under a second, and is skipped while the turn is busy | proceeds, taking turns |
| **in a whole read** (`devices`, `open`, `refresh`, a mount's re-read) | proceeds | waits, one or two seconds per device read; cancelable | refused at once if A has a session or a mount on that key; else proceeds, taking turns |
| **waiting for the user's PIN** | proceeds | proceeds: A holds no lock but use | refused at once if A has a session or a mount |
| **waiting for a touch** | proceeds | waits for the touch to end: 30 s at most, 60 s if A also asked a selection touch; then proceeds | refused at once (A has a session or a mount) |
| **writing** | proceeds | waits, seconds; then proceeds on the new state (S3.9.5) | refused at once |
| **running admin on the key** | can't happen: A runs only when the key has no session | `open` on that key: `Busy` at once, for as long as A runs.  `devices`: proceeds between A's exchanges (the hand-over, S3.9.2), and may show the key without a store meanwhile | refused at once |

Rules that complete the table:

- **Every wait of a library call or a mount's operation ends within
  90 s,** with `Busy` (`EBUSY`) if the turn or the card didn't come.  A
  yb command's wait ends when the holder is done or a signal ends it;
  without a terminal (cron, a script), the script bounds yb with
  `timeout`, as it already must for the card lock (spec 0048).
- **Ctrl-C during a yb command's wait** takes the signal's default
  action, as during the card wait today (`yb/src/main.rs:61-79`): yb
  ends, having changed nothing, without its "interrupted" line.
- **Two keys:** the first two columns are the same when B works on
  another key, since the turn is one for all keys: B waits for A's touch
  on the other key.  Admin on another key proceeds, taking turns.
- **A is admin, at a touch or in a write:** B's device calls on other
  keys wait for that exchange, as for any holder of the turn.
- **Two threads of one process** are two programs of this table.
- **Nobody waits while holding the turn,** except for the card lock when
  a program outside the boundary holds it (S3.9.6), or for a touch.

##### S3.9.5 What a program sees afterwards

B wrote, or changed something; A has a copy from before.

| B did | A is a session | A is a mount (spec 0062) |
|---|---|---|
| stored or removed a blob | Its copy is old until its next `refresh`, its next write, or a new `open`.  `list` and `fetch` answer from the copy.  A write with `if_unchanged` on that blob: `Changed`, nothing written, the copy read again.  Without it: A's write replaces B's, planned from a fresh read, so nothing else is harmed (spec 0048). | Sees it at its next `open` or `readdir` (the change counter).  A commit of a file B changed: `EIO`, nothing overwritten. |
| removed a blob that A then removes | `NotFound` | `ENOENT` |
| filled the store | `StoreFull` at A's write, found under the card lock, nothing written | `ENOSPC` |
| formatted the store, or changed its management key | Can't happen inside the boundary while A has a session (the use lock).  From outside: S3.9.6. | As for a session. |

A session never learns of a change by itself: it has no thread and
polls nothing.  The application decides when to `refresh`.

##### S3.9.6 Programs outside the boundary

They can't be made to wait.  Each case below is either detected, with a
named error, or documented with its consequence.

| Outside program, and what it does | What yb does | Outcome |
|---|---|---|
| **Holds the card** (a PC/SC transaction: any PC/SC program, another user's yb, OpenSC with a held login) | Waits for the card lock, holding the turn: a library call or a mount's operation on a helper thread (S3.9.2); a yb command on its own thread, saying so after 1 s. | A library call or a mount's operation: proceeds when the card is free, else `Busy` (`EBUSY`) within its 90 s, or `Canceled`.  A yb command: proceeds when the card is free.  Coordinating programs behind the holder of the turn wait as the matrix says. |
| **Holds the reader exclusively** (gpg's scdaemon without sharing) | Detected: PC/SC refuses the connection. | A session's call: `Busy`, nothing written.  `devices()` doesn't list the key (its serial can't be read), and `open` of its id gives `NoDevice`, as today. |
| **Writes store objects** (another user's yb, an older yb, `ykman piv objects import`) | Its writes and yb's are ordered by the card lock.  yb's writes plan from a read under that lock. | A session: as S3.9.5's first row.  A mount: at its next whole read (its own commit, a counted write, or SIGUSR1), since such a writer may not count its writes. |
| **Formats the store** (another user's yb, an older yb) | Detected at the next write, under the card lock. | A session: `Changed`, the copy read again, or `NoStore` if there is none now.  A mount: its commits fail with `EIO`. |
| **Changes the management key** (ykman; another user's `yb management-key set`) | Detected: the card refuses the key the session holds. | A session: `Tampered`, the key dropped.  After `refresh`, a call with the PIN works if the store was rewrapped by yb, and gives `Tampered` again otherwise (a reset, or a key changed without yb).  A mount: writes refused until unmount (spec 0062 S8a). |
| **Changes the PIN** (ykman, SafeNet Authentication Client) | Not preventable. | `WrongPin` for the old PIN, a try spent on a value the user gave.  A mount drops its PIN and asks again (spec 0062 S8a). |
| **Has the FIDO2 side open through libfido2** (ssh, pam-u2f, an older yb for a whole command, an older `yb mount` for its whole life) | Detected on Linux by libfido2's lock (S3.9.2 rule 3): before it opens the FIDO2 side, yb probes that lock on the device node; on an eToken it does so before any PIV exchange too. | `Busy`, nothing written; on an eToken yb then sends no PIV command while such a program may be waiting for a touch. |
| **Waits for a touch without that lock** (a browser's WebAuthn) on a **YubiKey** | Not detected.  PIV traffic is harmless there.  A FIDO2 request of yb's collides with it. | yb's PIV work proceeds.  yb's assertion fails (`NoFido2Access`, `NoTouch`, or `Internal` for a libfido2 code yb doesn't know), nothing written; the browser's request may fail instead. |
| The same on an **eToken** | Not detectable, and not yb's doing: pcscd's own poll locks the token up after a few seconds (spec 0063), with or without yb. | The token is locked up.  yb's next listing recovers it with yb's udev rule, or says `Replug` (spec 0064). |
| **Sends PIV commands during yb's touch** on an eToken (pcscd's poll, SafeNet, another user's yb) | yb's cycles (Linux): each such command is answered within 2.0 s. | No lock-up.  That program is slow for the length of the touch.  Off Linux there are no cycles: unverified, as spec 0063 says. |
| **A yb before 0.8.2 waits for a touch** on an eToken | It has no cycles. | As the browser case: locked up, then spec 0064. |
| **A coordinating process killed during a touch** | The kernel frees its locks; the `turn` file still records the touch (S3.9.2). | The next taker waits until 30 s after the touch began before PIV work on that eToken, then goes on; a YubiKey goes on at once. |
| **Another process killed during a touch** (outside the boundary) | Not detected: the abandoned request ends at the token's 30 s. | On an eToken, a PIV command sent meanwhile can lock the token up; yb's next listing recovers it or says `Replug` (spec 0064).  A YubiKey just goes on. |

##### S3.9.7 `yb mount`

- **Its locks:** the mount lock, as today; the use lock, shared, for its
  life.  So the four admin commands refuse while it runs, as today, and
  the message still names its mount point and process.
- **Serving from memory** takes no turn and waits for nothing.
- **Its start-up** (`yb mount` pairing, asking the PIN, the first whole
  read) is a yb command: it waits without bound, with its notice.
- **Each operation that reaches the key** (a whole read after the counter
  moved, a first read with its touch, a commit) takes the turn for its
  device work.  If the turn or the card doesn't come in 90 s the request
  fails with `EBUSY`.  The mount serves one request at a time, so its other
  requests wait behind that one, as they do behind a touch today.
- **Its PIN prompt** (after a refused PIN, spec 0062 S8a) holds no turn:
  the operation gives its turn up before the mount asks, and takes a new
  one after.
- **Its FIDO2 device** is opened for each assertion, not kept (rule 2).
  It reopens the device it paired at mount time, after its usual check
  of the key's serial.
- **Its cached PIN and management key** stay as they are: they are the
  mount's own, in its memory.
- **The change counter:** every coordinating writer increments it: yb's
  commands, the session layer (so both libraries), the mount itself.
  The mount reads it at `open` and `readdir`, as today.
- **Why a session's `refresh` doesn't skip its read on the counter:** the
  counter only knows this machine's coordinating writers.  A key
  unplugged, written on another machine and plugged back would look
  unchanged.  The mount is safe from that because it unmounts when its
  key is removed; a session has no thread to notice.  A skip could come
  later with a check of the reader's removal count; not in ABI 4.0.

##### S3.9.8 Windows, and platforms without `flock`

- yb-core's runtime files are Unix only today (`yb-core/src/lib.rs:55`).
- On Windows there is no FIDO2 in yb, so no touch, no selection touch
  and no eToken hazard.  The turn is a mutex inside the process; across
  processes the card lock orders the writes, as today.  There is no use
  lock: a format beside an open session gives S3.9.6's "formats the
  store" outcome.

#### S3.10 Errors

`ErrorKind::status()` gives the C number.  Numbers 0 to 21 are ABI 3's.

| # | Kind | When |
|---|---|---|
| 1 | `NotFound` | no blob of that name |
| 2 | `StoreFull` | the content doesn't fit (now, or ever); nothing written |
| 3 | `CardFull` | the device ran out of memory while writing; blobs keep their previous content |
| 4 | `WrongPin` | with the tries left |
| 5 | `PinBlocked` | |
| 6 | `NoDevice` | none connected, none with that id, or the session's device is no longer in its reader |
| 7 | `SeveralDevices` | several and none named, or a bare serial that matches two |
| 8 | `NoStore` | the device isn't set up for yb, or its store can't be read |
| 9 | `CardRemoved` | removed during the call |
| 10 | `Corrupted` | a blob's signature or checksum doesn't verify |
| 11 | `DefaultCredentials` | a write to a legacy store behind a factory PIN or PUK |
| 12 | `InvalidArgument` | a bad argument, a name yb refuses, a device call from inside an observer |
| 13 | `Internal` | anything else |
| 14 | `Tampered` | a seal doesn't verify, or the management key doesn't match |
| 15 | `NoTouch` | not touched in time, or refused |
| 16 | `FewPinAttempts` | 3 FIDO2 PIN attempts or fewer: not tried |
| 17 | `Replug` | the device must be unplugged and replugged |
| 18 | `NoCredential` | the store's FIDO2 credential is gone |
| 19 | `NoFido2Access` | the FIDO2 side can't be found or opened |
| 20 | `Encrypted` | `fetch_unencrypted` on an encrypted blob |
| 21 | `Changed` | `if_unchanged` and the blob changed, or the store was formatted again |
| 22 | `Unavailable` | this machine lacks what yb needs: libfido2, libpcsclite, the PC/SC service, or a usable runtime directory; the message says which and what to do |
| 23 | `PinRequired` | the table of S3.5 says PIN and none was given |
| 24 | `Canceled` | the call's token; nothing written |
| 25 | `Unsupported` | a store (not a legacy one) on Windows |
| 26 | `Busy` | another program is in the way; nothing was written; try again when it is done |

**`Busy` has five causes,** told apart by the message:

- the turn didn't come in 90 s;
- the card didn't come in what was left of the 90 s (a program outside
  holds it);
- `open`: yb is formatting the key or changing its keys;
- a program outside the boundary holds the reader exclusively;
- a program outside the boundary has the key's FIDO2 side open (Linux),
  found by the probe, or by an open that lost the race and a second
  probe.

"Nothing was written": a `Busy` met after the identity check or a touch
comes after traffic, never after a write.

**Order of checks** for `fetch`, `store` and `remove`:

1. arguments: `InvalidArgument`;
2. a token already canceled: `Canceled`;
3. from the copy, at once: `Unsupported`; `NotFound`; `Corrupted` (a
   fetch); `StoreFull` (a store); `DefaultCredentials`; `PinRequired`;
4. the runtime directory, when the call needs a real lock:
   `Unavailable`; then the turn: `Canceled` or `Busy` while waiting;
5. the device: `Unavailable` (no PC/SC library or service); `NoDevice`
   or `CardRemoved`; `Busy` (a program outside);
   then, for a store that needs an assertion, `Unavailable`,
   `NoFido2Access`, `FewPinAttempts`, the touches, `WrongPin` and the
   like, `Tampered`; then, for a write, under the card lock, `Changed`,
   `StoreFull` (filled since), and the writes.

`devices`, `open` and `refresh` start at step 2; `open` adds `Busy` (the
use lock) and `NoStore`.

**Rules:**

- No PIN try, no touch and no device traffic come before
  `PinRequired`.
- `Changed` is found after the PIN and the touch, as spec 0049 has it.
- **`Internal` promises nothing.**  A condition reported as `Internal`
  may get its own kind later; that is not a break.  A condition with its
  own kind keeps it.
- `Unavailable` is one kind on purpose: for an application a missing
  library, a missing service and an unusable directory are one
  case ("security keys can't be used here; show the message").
- Messages are English, for people, and reveal no serial, reader or
  secret (invariant 0011).
- `source()` is `None`: no yb-core error is reachable.

#### S3.11 What changes in yb-core, and in yb

**New: the locks,** in `yb_core::runtime` (beside the two files it has).

```rust
pub fn runtime_dir() -> Result<PathBuf>;           // S3.9.2's four rules, checked
pub struct Turn { .. }                             // released on drop; reentrant per thread; not Send
impl Turn {
    pub fn take(wait: Wait, cancel: Option<&Cancel>) -> Result<Turn>;
        // Wait::Bounded(d): Canceled, or Busy after d (90 s; shorter in tests)
        // Wait::Unbounded: a yb command, with its notice
        // Wait::Never: a blink, shell completion (Busy at once)
    pub fn touch_started(&self, device: &str);     // the record of S3.9.2
    pub fn touch_ended(&self);
}
pub struct Use { .. }                              // released on drop
impl Use {
    pub fn shared(device: &str) -> Result<Use>;    // Busy while admin runs
    pub fn alone(device: &str) -> Result<Use>;     // "in use" while sessions or a mount live
}
```

**New: `yb_core::session`.**  Most of it is today's `yubiblob/src/lib.rs`
moved down, with yb-core's own types.

```rust
pub fn devices(cancel: Option<&Cancel>) -> Result<Vec<DeviceEntry>>;   // DeviceInfo and has_store
pub fn devices_on(piv: &Arc<dyn PivBackend>, cancel: Option<&Cancel>)
    -> Result<Vec<DeviceEntry>>;                                       // tests
pub struct StoreSession { .. }                     // Send
impl StoreSession {
    pub fn open(options: SessionOptions, cancel: Option<&Cancel>) -> Result<Self>;
        // serial or reader, picker, management key, allow_defaults,
        // allow_low_pin_attempts, cache, debug, quiet
    pub fn with_backend(piv: Arc<dyn PivBackend>, options: SessionOptions) -> Result<Self>;
    pub fn store(&self) -> &Store;                 // the copy
    pub fn context(&self) -> &Context;
    pub fn refresh(&mut self, cancel: Option<&Cancel>) -> Result<()>;
    pub fn fetch(&mut self, name: &str, pin: Option<&str>, cancel: Option<&Cancel>)
        -> Result<Zeroizing<Vec<u8>>>;
    pub fn fetch_unencrypted(&self, name: &str) -> Result<(Vec<u8>, SigVerdict)>;
    pub fn put(&mut self, name: &str, data: &[u8], pin: Option<&str>,
               options: PutOptions, cancel: Option<&Cancel>) -> Result<()>;
    pub fn remove(&mut self, names: &[&str], pin: Option<&str>,
                  options: RemoveOptions, cancel: Option<&Cancel>) -> Result<usize>;
    pub fn room_for(&self, name: &str, encrypt: bool) -> u64;
}
pub fn kind_of(error: &anyhow::Error) -> Kind;     // the one error table
```

It holds, once:

- the copy and what happens to it after each call (today's
  `after_write`, lib.rs:282-312);
- the checks from the copy, `PinRequired` included;
- the identity check; the use lock; the device's registration for the
  change counter;
- the sequences for both store kinds (today in lib.rs and in yb's
  commands), each inside one turn, with what surrounds a legacy write
  today: the default-credentials policy (`enforce_default_policy`), the
  slot key's check (`check_slot_key`), the pending repairs under the card
  lock (`complete_pending_repairs`) (`yubiblob/src/lib.rs:1451`,
  :1473-1488);
- the memory check before writing (today in `yb/src/cli/store.rs`), with
  a batch form for `yb store`'s all-or-nothing check over several files
  (`yb/src/cli/store.rs:266-292`);
- the paired FIDO2 node, remembered (S3.5);
- the cancel rule;
- `kind_of`, used for `ErrorKind` and for yb's exit statuses.

**Changes below it:**

| Change | Where | Why |
|---|---|---|
| The runtime directory's four rules and its checks, resolved only when a real lock is taken; files opened `O_CLOEXEC` | `runtime.rs:54-76` | Coordination without `XDG_RUNTIME_DIR` (macOS, cron, snaps); fixture tests need no directory (nixpkgs runs them without one, `nixpkgs/pkgs/by-name/yb/yb/package.nix:38-43`). |
| The doors take the turn: every PC/SC connection where it takes the card lock, an open FIDO2 device, eToken recovery, the raw serial probe, the blink loops (`Wait::Never`) | `piv/session/transport.rs:274-293`; `fido2/mod.rs:220-247`; `piv/recovery.rs`, `piv/hardware.rs:140-159`, :286; `fido2/pairing.rs:77-88`; `piv/hardware.rs:845-930` | Rule 1, for code that isn't rewritten. |
| On simulated devices the turn, the use lock and the counter are off unless the test opts in: in process, by installing the scheduler; across processes, by a variable of `test-fixture` builds with a private `XDG_RUNTIME_DIR` | `runtime.rs`, `piv/lock.rs` | The existing suites run in parallel on one simulated serial, in the developer's own directory: real locks by default would queue them behind the developer's touches. |
| The card lock taken on a helper thread for library calls and the mount, one per reader, bounded and cancelable (S3.9.2) | `piv/session/transport.rs:274-293` | No unbounded wait in a library call. |
| Before opening the FIDO2 side, and before PIV work on an eToken: probe libfido2's lock on the device node (Linux), released before `fido_dev_open`; an open that fails with `FIDO_ERR_INTERNAL` probes again, and maps to `Busy` if the lock is held | `fido2/mod.rs:85` (today `Other`, so `Internal`), `piv/hardware.rs`; the node is found as `piv/recovery.rs` finds it | `Busy` for a program outside that holds it (S3.9.6). |
| Pairing's rules for several candidates, with locked candidates left out, as a pure function with unit tests, as `decide` has | `fido2/pairing.rs:253-261`, :302-343 | S3.9.2 rule 3. |
| `Context`'s FIDO2 session asks the PIN before it opens the device | `context.rs:429-440` | Rule 2: nothing open while waiting for typing. |
| The four callbacks gain `+ Send` | `context.rs:195-208` | `Session: Send`.  The other fields are already `Send` (checked: `PivBackend: Send + Sync`, `piv/mod.rs:139`; `FlashHandle: Send`, :36). |
| A `Protection` over the cached management key alone | `orchestrator/` | No FIDO2 device is opened where the table says "none".  The existing FIDO2 protection type stays. |
| Two questions made public: does the cache match this store; is this blob sealed with the management-key salt | `orchestrator/` (the trailer parser is private today) | `PinRequired` from the copy. |
| A cancel flag for `touch_request` and `touch_select`, next to the process-wide interrupt; a callback after the selection touch | `fido2/touch.rs:231-255`, `fido2/pairing.rs:92-117`, :240-267 | The token; `done()` after `Select`.  The timer looks at both. |
| `PivBackend::device_at(reader)` (default: list and filter) | `piv/mod.rs` | The identity check reads one reader. |
| A typed error for "formatted again" | `orchestrator/mod.rs:199-214` | `Changed`, then the copy read again. |
| PC/SC's sharing violation gets a kind | `errors/mod.rs:109` | `Busy`. |
| The simulated PIV device asks the PIN for signing and ECDH | `piv/virtual_piv.rs:632-680` | The legacy column can be tested. |
| The tests' scheduler also sees the turn, the use lock, FIDO2 exchanges and touches: `CardScheduler` gains provided methods; it is installed by a test | `piv/lock.rs:51-67`; `runtime.rs` | The seeded fuzzer, extended (S3.13.1). |
| A `SimulatedLock` for the virtual eToken, as the virtual YubiKey has | `piv/virtual_etoken.rs`; `piv/lock.rs` | The fuzzer and the shared fixture on both families. |
| The FIDO2 emulator started without a serial goes through `decide`, so the selection touch can be tested | `fido2/pairing.rs:245-248`, :293-300 | `TouchReason::Select`, its `done()`, cancel during it, the 60 s cell. |
| `YB_FIXTURE` shared by several processes at once (today: one after another): one file, locked by each connection | `piv/virtual_piv.rs`, `piv/virtual_etoken.rs`; `test-fixture` only | End-to-end tests with several processes (S3.13.3). |
| An event trace to `YB_TRACE_FILE`: the turn, the use lock, touches, each exchange's kind and time.  No content, serial, reader name or path (devices as ordinals); ignored in secure-execution mode; opened `O_APPEND`, `O_CLOEXEC`, `O_NOFOLLOW`, one write per event; `CLOCK_MONOTONIC` times; "taken" written after taking, "released" before releasing | `runtime.rs`, the doors; a yb-core feature `trace`, turned on by yb's `self-test` (so it ships in yb), off in libyubiblob and `yubiblob` | The end-to-end checker, in CI and on a real key (S3.13.3). |
| The turn's off-switch for the negative end-to-end run | a variable read only in `test-fixture` builds | Never in a released binary (`scripts/check-release-workflow`). |

**What doesn't change:** the gate; the process-wide `cancel_touch()` and
yb's signal handlers; pairing's rules; the store's formats; the card
lock; the mount lock and the change counter's files.  Observers are
still called outside the touch request, as today, so a panic in one
finds no touch state to restore.

**yb:**

- its callbacks become `Send` (`main.rs:198`, :211; `cli/wizard.rs:500`);
- `ls`, `fetch`, `store` and `rm` move onto the session layer (S3.3).
  Their flags, messages and exit statuses stay;
- the admin commands take the use lock alone (`mount_guard`,
  `main.rs:261-284`, which today tries the mount lock only), before they
  change anything; `yb self-test` only around its own device work
  (S3.9.2); `yb fsck` and the data commands take it shared.  Their
  refusal names no serial (invariant 0011; `main.rs:276` names one
  today, and `yb/tests/mount_guard_tests.rs:66` asserts it);
- `yb self-test`'s 30 s limit per child (`cli/self_test.rs:255`) rises
  above the longest lawful wait for another stream's touches;
- `yb mount` takes the use lock shared, starts up as a yb command, takes
  a turn per operation, gives it up before its PIN prompt, and opens its
  FIDO2 device per assertion (`cli/mount/mod.rs:740`, :771;
  `cli/mount/fs.rs:53`, :450);
- shell completion takes the turn with `Wait::Never` and offers nothing
  when it is busy (`complete.rs:24`, :128-135);
- the guided format opens the FIDO2 device per step, not across its
  dialog (`cli/format_pq.rs:192-195`);
- the "waiting for another program" notice (`main.rs:97-99`) also covers
  the wait for the turn;
- `yb self-test` gains `--jobs N`: several streams at once, each with
  its own oracle (S3.13.3).

**yubiblob:** `src/lib.rs` becomes the Rust API (a translation of the
session layer); `src/capi.rs` the C layer.  Its dependencies on `p256`,
`zeroize` and `anyhow` become private details or go.

#### S3.12 Versions and the move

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
- **yb-core 0.10.0 and yb 0.10.0:** the changes of S3.11.  A 0.x minor
  version may make them.
- **One release for all:** yb, yb-core, `yubiblob` and libyubiblob move
  together.  A program left on the previous release is "an older yb" of
  S3.9.6 until it is rebuilt.
- **KeePassYB:** its wrapper moves to ABI 4 in one keepassyb commit, and
  its CI's `YB_REV` moves to the yb commit that has it.  The two land
  together: the yb commit first, then keepassyb.  The move brings it
  inside the boundary of S3.9.3.
- **The C smoke test** (`yubiblob/tests/c/smoke.c`) and
  `scripts/check-libyubiblob` move to ABI 4.
- **Specs amended:** spec 0065 as S3.4 lists; spec 0062 S8a and S9 for
  the mount's changes (S3.9.7), each with a pointer to this spec.
- **Docs:**
  - the install docs and crate READMEs drop the `-dev` packages from
    the build prerequisites, and keep the run-time ones (libfido2 for
    stores, pcscd);
  - the yubiblob README gets "Packaging" (S2.3, and the shared runtime
    directory for sandboxed applications, S3.9.3) and a Rust example;
    the crate's description and keywords cover Rust as well as C;
  - the README documents S3.9's behavior for users: which programs wait
    for which, what "in use" and `Busy` mean, `sudo yb` as "run yb as
    yourself";
  - invariants 0006, 0015, 0019 and 0021 name ABI 4's functions, flags
    and tests;
  - CHANGELOG.

#### S3.13 Tests

The invariants these tests prove are listed under "Invariants" below;
each has its regression tests in S3.13.4.

**The test plan extends the concurrency tests yb has.**  It adds no
separate scheme.

| What yb has | What it proves today | Extended to |
|---|---|---|
| **The seeded fuzzer** (`yb-core/tests/concurrency_tests.rs`).  Clients are threads on one simulated device.  A seeded scheduler picks who runs at each card command and each request for the card lock, and can crash a client.  An oracle replays the operations in lock order on a model and checks every answer and the final store.  A negative test: with the lock off, the fuzzer finds a violation (:724). | Serializable operations (invariant 0020) and snapshot sessions (0021), on a legacy store, PIV only. | Touches, FIDO2, store-kind sessions, the turn, the use lock, the change counter, the mount, admin, a client outside (S3.13.1). |
| **Real PC/SC on a virtual smart card** (`yb-piv-harness/src/bin/hardware_piv_tests.rs`: `t2_exclusive_makes_others_wait`, `t2_concurrent_connections`). | The card lock as pcscd keeps it, threads on separate connections. | The turn's real `flock` beside it; a client outside that holds the card; an exclusive connection (S3.13.2). |
| **`yb self-test`** (`yb/src/cli/self_test.rs`): seeded operations run as `yb` subprocesses and checked against the `ToyFilesystem` oracle (`yb_core::test_utils`); in CI on `YB_FIXTURE` (`yb/tests/self_test_tests.rs`), by hand on a real key.  And `yb_cli_tests`. | End to end, one process at a time. | Several streams at once: yb processes, library clients, a mount (S3.13.3). |
| **The mount's tests** (`yb/tests/mount_fs_tests.rs:295`, `another_program_s_write_is_seen_at_the_next_open`; `yb-fido2-emulator/tests/runtime_files_tests.rs`, `the_counter_and_the_mount_lock`). | The counter and the mount lock, the other writer played inside the test. | The other writer is a session or another process; the turn and the use lock beside the two files (S3.13.1 to S3.13.3). |

##### S3.13.1 The fuzzer, extended (one process, deterministic)

- **Where:** the scheduler and the oracle move to yb-core's test support
  (`test_utils`), so that a second fuzz file, in
  `yb-fido2-emulator/tests/`, runs them with the FIDO2 emulator.
- **First, a prototype** (step 3.2 of the order of work): a seed must
  replay with a client blocked inside libfido2 during a touch.  Today's
  scheduler runs one client at a time and switches at card commands
  (`yb-core/tests/concurrency_tests.rs:95-206`); the emulator's touch
  modes are immediate or wall-clock (`yb-fido2-emulator/src/lib.rs:
  60-73`); yb-core's touch state is process-wide and Linux touch requests
  start timer threads (`yb-core/src/fido2/touch.rs:39-44`, :260-272).
  The scheduler needs a "blocked in a touch" state, a touch it ends
  itself (held, then given), and a wait for the client's next hook.  If
  that can't be made deterministic, the fuzzer's FIDO2 part drives an
  in-process simulated FIDO2 device behind yb-core's FIDO2 door instead
  of libfido2, and libfido2's paths are covered by the end-to-end runs
  (S3.13.3).  Either way the spec's guarantees are checked; the choice is
  recorded here.

  **Outcome (2027-01-01): libfido2 stays in the fuzzer.**  The prototype,
  `yb-fido2-emulator/tests/touch_scheduler_prototype.rs`, replays each of
  12 seeds twice with the same trace and the same answers (two clients
  fetching with a touch, one listing; three runs, no difference):
  - one emulator for every client: the emulator's server, in process,
    which serves one connection at a time, as one device does;
  - the clients' libfido2 talks to it through I/O functions that are the
    FIDO2 hooks.  Each report written is a switching point.  A read finds
    the reply, the request pending for a touch (the client then leaves
    the running set), or the device serving another client (the client
    waits until that connection closes);
  - a pending touch is held (`Touch::Never`).  The scheduler ends it at a
    seeded step with a touch, the token's timeout, or `cancel_touch`,
    waits until the emulator has answered, and resumes the client alone;
  - reads are not switching points: how many keepalives a held request
    gets depends on time, and so does the number of reads.

  The seeds reached a PIV client running during another's touch, a client
  waiting for the device, and the three endings; a fetch succeeded
  exactly when its touch was given.  The one wall-clock wait left is the
  cancel's hold (500 ms, `touch.rs`), which makes cancels slow, not
  nondeterministic; the extended fuzzer shortens it in test builds.
- **The scheduler decides more.**  Today it decides at each card command
  and each request for the card lock.  Added, as provided methods of
  `CardScheduler` (a test installs the scheduler, as it does for the card
  lock; without it, simulated devices take no lock, S3.11):
  - a request for the turn, and its release;
  - a request for the use lock, shared or alone;
  - each FIDO2 exchange;
  - a touch request: the emulator holds it (spec 0063 S4), and the
    scheduler ends it at a seeded step, with a touch, a refusal or a
    timeout;
  - a token canceled at a seeded step;
  - "typing": a client stops at a PIN prompt for some steps;
  - a crash at any of these, which frees the client's locks as the
    kernel would.
- **More kinds of client:**
  - a store-kind session, with or without the management key cache;
  - a yb-style command, which prompts on `PinRequired`;
  - a mount (`StoreFs`, as `mount_fs_tests` drives it);
  - an admin command;
  - a client outside the boundary, which takes the card lock only.
- **Devices,** with one FIDO2 emulator per process:
  - two sessions on one store-kind key: B's FIDO2 open waits for A's
    touch;
  - one store-kind key and one legacy-store key (PIV only): B's PIV work
    on the other key waits for A's touch, since the turn is one for all
    keys;
  - two simulated YubiKeys on the PIV side with the emulator started
    without a serial: the selection touch (`pairing.rs:63-64`);
  - the simulated YubiKey and the simulated eToken (with its new
    `SimulatedLock`).  The eToken's lock-up during live traffic is not
    simulated: invariant 0027 is checked directly (no exchange during a
    pending touch).  Spec 0064's discovery simulation stays as it is.
- **The oracle checks answers,** as today, in lock order, and now also:
  - each session's copy: answers as of its last read; `Changed` exactly
    when the blob changed;
  - the PIN table: `PinRequired` exactly where it says;
  - the touches asked, against the emulator's count;
  - the mount's reads: the new content after a counted write.
- **The scheduler checks the guarantees** at every step, since it sees
  every exchange and every lock:
  - 0027: no exchange by a coordinating client while another's touch is
    pending;
  - 0036: an exchange only by the turn's holder; no FIDO2 device open
    outside the turn; no turn held by a client that is typing;
  - 0037: an admin client runs only alone on its key;
  - 0038: every wait of a library call or a mount's operation ends, and
    with `Busy` when the holder is a client the seed froze; a yb-style
    command behind a frozen holder keeps waiting until the seed thaws it;
  - 0033: after `Canceled`, the model is unchanged, and no other client's
    call ended;
  - 0034: the device sees a PIN only in the call it was given to.
- **Negative tests,** in the style of
  `without_the_lock_the_fuzzer_finds_a_violation`:
  - the turn off: the fuzzer finds an exchange during a touch;
  - the hand-over off: a client that takes the turn again and again
    starves a waiter until `Busy`;
  - the use lock off: an admin beside a session;
  - the counter off: a mount serving old content after a write;
  - a client outside in play: only the outcomes of S3.9.6, nothing worse.
- `fuzz_long`, the scheduled job, covers the new runs with its seeds.

##### S3.13.2 The real locks (threads and processes, no scheduler)

- **`runtime_files_tests.rs`,** beside the counter and the mount lock:
  - the turn and the use lock taken by two threads (two descriptors) and
    by a helper process;
  - a holder killed: the waiter proceeds at once;
  - a holder stopped (SIGSTOP): `Busy` after the bound, shortened for the
    test;
  - the lock file removed under a holder;
  - the directory's four rules, the snap rule; a directory owned by
    someone else, or open to others, gives `Unavailable`; a fixture run
    without any directory works;
  - the hand-over: a tight re-taker beside a waiter; a stopped waiter
    costs the re-taker 20 ms and blocks nobody;
  - the touch record: a holder killed during a touch on an eToken makes
    the next taker wait until 30 s after its start;
  - the lock files not inherited by a child process (`O_CLOEXEC`).
- **`hardware_piv_tests`,** on the virtual smart card, beside
  `t2_exclusive_makes_others_wait`:
  - a client outside (no turn) holds the card: a library call gets
    `Busy` within its bound, or `Canceled` by its token, and the abandoned
    helper ends its transaction once it gets it; a yb command waits,
    with its notice;
  - an exclusive connection gives `Busy`;
  - a transaction begun on the helper thread and used on the calling
    thread, on pcsc-lite (macOS and Windows: by hand, S3.14).

##### S3.13.3 End to end, several processes

- **`yb self-test --jobs N`** extends `yb self-test`: the same seeded
  generator and the same `ToyFilesystem` oracle, with N streams at once:
  - yb streams: `yb` subprocesses, as today;
  - library streams: a small program on `yubiblob` (a session that keeps
    the management key), and the C program of `yubiblob/tests/c`.  They
    are built by the project's scripts, as `scripts/check-libyubiblob`
    builds the C program, and given to `--jobs` by path
    (`--client PATH`).  A line protocol joins them to the parent: the
    parent sends an operation, the client answers; the client keeps its
    session and its management key between operations, and needs no
    generator or oracle;
  - a mount stream: files read and written under a `yb mount`, on a store
    made by `yb format` (`--on-store --mount`: the key's own store, its
    other blobs left alone);
  - an admin stream, which must be refused while the others run: the
    parent holds the use lock shared meanwhile, so that no moment between
    two yb commands lets it through.
- **The oracle, with streams that overlap:**
  - each stream owns its names and has its own `ToyFilesystem`: its
    answers are exact, whatever the others do;
  - a shared counter blob, incremented with `if_unchanged` by the library
    streams, as `yb store` has no such option (for the mount, its commit): at the end its value is the number of successes,
    so no update was lost;
  - a shared blob written without it: every read is a value some stream
    wrote;
  - `StoreFull` is allowed when streams compete for room, and checked to
    have written nothing.
- **The guarantees are checked on an event trace.**  In builds with
  yb-core's `trace` feature (yb's `self-test`; test builds of the
  clients), each process appends to the file named by `YB_TRACE_FILE`
  (its rules in S3.11): the turn taken and released, the use lock, each
  touch's start and end, each exchange (its kind and time, never its
  content).  A checker merges the traces and verifies 0027, 0036, 0037
  and 0038 across processes: no exchange outside its process's turn,
  none during another's touch, no admin beside a session, no wait
  without an end.
- **In CI, on simulated devices:**
  - `YB_FIXTURE` is extended from "one process after another" to
    "several at once".  Its state is one file; each connection locks it
    (the simulated card lock, now across processes), reads it, acts, and
    writes it back.  Both the simulated YubiKey and the simulated eToken.
  - The FIDO2 side is the emulator on its socket (`YB_FIDO2_SOCKET`),
    already shared by processes, its touches scripted: given, refused,
    held, timed out.
  - libfido2's lock has no device node there: a lock file beside the
    socket stands for it, which a helper holds to play "a program
    outside".
  - The boundary is `XDG_RUNTIME_DIR`: one directory for the streams; a
    stream given another one is a client outside.
  - Inside `yb_cli_tests` and `self_test_tests`, which nixpkgs' VM test
    runs with the recipe's own build (`nixpkgs/nixos/tests/yb.nix:45-46`),
    the `--jobs` run has yb streams and the admin stream only: another
    program there would need a recipe edit (G3).  The client and mount
    streams run from the project's scripts.
  - The mount stream needs `/dev/fuse`, which no CI job had (the
    FUSE tests skip, `yb/tests/mount_fuse_tests.rs:28-31`).  A new
    GitHub job on Ubuntu, plain cargo on current Rust, installs `fuse3`
    and sets a variable that turns "skipped" into a failure, as
    `YB_REQUIRE_VSC=1` does for the virtual smart card; the mount tests
    and the mount stream run there.
  - A negative run, with the turn switched off by a variable read only
    in `test-fixture` builds: the checker finds a violation.
- **libfido2's lock (S3.9.2 rule 3), checked on 2026-12-31** with
  libfido2 1.17 from nixpkgs, first on a simulated CTAPHID device (a
  pseudo-terminal), then on the YubiKey 23028855 (firmware 5.4.3), with
  the same results:
  - while a process has the device open, another finds the node locked;
    after `fido_dev_close`, it is free;
  - a second open while the first stays open retries for 21.0 s, then
    fails with `FIDO_ERR_INTERNAL`;
  - a second open while the first closes after 5 s succeeds at 5.5 s;
  - an outside `flock` held 2 s, as yb's probe, delays an open to 2.1 s;
  - a child forked while the parent holds the lock inherits it, so an
    open in the child never succeeds (the node isn't opened
    `O_CLOEXEC`).

  So S3.9.6's rows hold as written.  A `yb store -e` beside a running
  `yb mount` before this change follows from it: the mount keeps its
  FIDO2 device open (`yb/src/cli/mount/mod.rs:736-742`), so the store's
  open fails after 21 s.  It is run live with the checks below.
- **By hand, on a test YubiKey** (32283437 or 23028855), the trace
  checked the same way:
  - `yb self-test --jobs N` on a legacy store: no touch, so the long
    run;
  - a short run on a store, sized to a handful of touches: a mount, a
    library stream that keeps the management key, two yb commands;
  - the checks that need real libfido2: a `yb store -e` beside a running
    `yb mount`, before and after this change; ssh waiting for a touch
    while yb opens the FIDO2 side (`Busy`);
  - a signature without the PIN is refused; a fetch and a store canceled
    during their touch.
- **By hand, on an eToken,** read paths only, and never the last working
  one without the user's say: a second yb command during a touch (it
  waits; the token keeps working); whether the lock probe on its FIDO2
  node ever finds a lock held by SafeNet's client, pcscd or udev (a false
  `Busy`), and whether the node is readable without yb's udev rule.
- **Once, in a Flatpak:** the `/.flatpak-info` check of S3.9.3, its
  output recorded in this spec.

##### S3.13.4 Each guarantee, and where it is tested

| Guarantee | Fuzzer (S3.13.1) | Real locks (S3.13.2) | End to end (S3.13.3) |
|---|---|---|---|
| 0027: nothing sent during a touch | the scheduler's check; negative test | | the trace checker, in CI and by hand |
| 0036: all inside the turn; no FIDO2 device open outside; none while typing | the scheduler's check | | the trace checker; a yb stream stopped at its PIN prompt lets the others proceed |
| 0037: admin alone | the scheduler's check; negative test | the use lock; a killed holder | the admin stream refused; `open` during an admin held at a prompt: `Busy` |
| 0038: every wait of a library call or a mount's operation ends | a frozen holder: `Busy` | SIGSTOP: `Busy`; kill: proceeds; an outside holder of the card: `Busy` or `Canceled` | a stopped stream |
| The hand-over | negative test | a tight re-taker; a stopped waiter | |
| A touch abandoned by a killed holder | | the touch record | |
| 0033: cancel | seeded cancels; the model unchanged | a token canceled while another process holds the turn | by hand, during a touch |
| 0034: the PIN | the PIN table, for each kind of client | | yb streams prompt on `PinRequired` only |
| 0020, 0021: serializable; snapshots | as today, plus store-kind sessions | the card lock on the virtual smart card | per-stream oracles; the counter blob |
| The change counter reaches the mount | the mount client; negative test | the counter's file | the mount stream reads the others' writes |
| S3.9.4, every cell | A and B as two clients, seeded | | A and B as two processes |
| S3.9.6, the rows that need no real device | the client outside | the outside holder | a stream in another directory |
| 0007: only its device | another device put in the reader | | |
| 0035: nothing printed | compile-fail doc tests; `Debug` output | | |
| 0011: no serial in messages | | | the admin refusal and the mount guard's message, each with its regression test |

**Other tests,** in short:

- **The copy:** answers send nothing (command count); after each failing
  status the copy is what S3.5 says; a store formatted again gives
  `Changed` and the next write works.
- **Order of checks:** each check of step 3 comes before the turn (the
  call returns while another thread holds the turn).
- **Room:** storing exactly `room_for` succeeds and one byte more gives
  `StoreFull`, without compression, for a new blob and for a
  replacement, both kinds.
- **Cancel rule:** `WrongPin` under a canceled token stays `WrongPin`; a
  touch, a timeout and the keepalive cancel give `Canceled`.
- **Observer:** `done()` after every `waiting()`, with the right reason; a
  device call from inside one gives `InvalidArgument`; a panic leaves
  the turn free and the session usable.
- **C:** every getter on NULL and out of range; out parameters untouched
  on failure; the last error; `pin_len` 0 with a non-NULL pointer; a
  token canceled from a second thread; `nm -D` against the header.
- **Mappings:** every kind and enum value against its C constant.

**The in-process test seam is `StoreSession::with_backend` and
`devices_on`:** a test owns the backends, and the scheduler sees their
commands (`CardScheduler`, `yb-core/src/piv/virtual_piv.rs:383`).
`yubiblob`'s own tests cover the translation.  No hidden testing module.

#### S3.14 Costs and limits

Each is a chosen behavior, defined above; none is left open.

- **One turn for all keys** (S3.8): a call on one key waits for a touch
  on another, up to about a minute, bounded at 90 s.  A turn per key can
  come later without a break; it needs rules for what touches several
  keys (listing, the selection touch).
- **Waits that didn't exist:** a YubiKey's PIV traffic used to proceed
  during another program's touch; it now waits, up to 30 s (60 s with a
  selection touch).  The gain is one rule for both families.
- **`Busy` after 90 s** can come from a slow but lawful chain of
  waiters; the caller tries again.
- **A yb command waits without bound** for a stopped holder or an outside
  program that keeps the card, with its notice; a script bounds it with
  `timeout` (S3.8).
- **Format and key commands refuse** while an application or a mount
  has a session on the key (S3.9.2): the user closes it first, as with a
  mount today.
- **libfido2's lock on the device node** carries two rows of S3.9.6
  (a program outside holding the FIDO2 side).  It was checked on
  libfido2 1.17 (S3.13.3); another version may change it, and yb's
  probe then finds nothing: those rows read "not detected", like the
  browser's.  Its failure code is `FIDO_ERR_INTERNAL`, hence the second
  probe.
- **libfido2's descriptor is inherited** by a child process that an
  application starts while yb has a FIDO2 device open: the child holds
  the lock until it exits, and a later open gives `Busy` meanwhile.
  yb can't set `O_CLOEXEC` on libfido2's descriptor; rule 2 keeps the
  window to one device call.
- **macOS:** libfido2 opens the device exclusively there, without a
  `flock`; a program outside holding it makes yb's open fail at once,
  which yb reports as `Internal`.  Unverified, as the rest of macOS.
- **A container other than a Flatpak or a snap,** without the shared
  directory, is not detected (S3.9.3); the packaging rule covers it.
- **Not tested:** two store-kind keys asserting at once, and
  `touch_select` over several open FIDO2 devices.  Neither is tested
  today, and neither can be run by hand with one YubiKey; the fuzzer
  runs one FIDO2 emulator per process (S3.13.1).
- **Assumptions off Linux, checked by hand when a Mac is at hand:** that
  PC/SC transactions hold across processes on macOS (spec 0048's
  assumption); that a YubiKey ends a touch request by itself at 30 s
  there (yb sets a timeout only for eTokens, `yb-core/src/fido2/mod.rs:
  251-256`), which the 90 s bound rests on; that a transaction begun on
  the helper thread can be used on another thread with macOS's PCSC and
  WinSCard.  Until then these platforms are documented as unverified for
  several programs at once.
- **Answers are as of the last read,** by design (S3.5); the
  application chooses when to `refresh`.
- **Listing reads each device's whole store** to say `has_store`
  (`yb-core/src/report.rs:82-83`), and other programs wait for it.
  Reading the first object would do; not part of this spec.
- **Options left out of ABI 4.0** (`allow_default_credentials`,
  `allow_low_pin_attempts`): an application's user with few PIN attempts
  left, or a legacy store behind factory credentials, uses yb.  One flag
  each can be added.
- **Off Linux:** no touch cycles and no early end of a touch; an eToken
  there is unverified, as in spec 0063.  Windows has no use lock and an
  in-process turn (S3.9.8).
- **Moving the sequences into the session layer** can regress yb or the
  library.  The existing tests of both run on it, and yb's four commands
  move one at a time.

### Order of work

1. Part 1 (ring): small, separate.
2. Part 2 (loading at run time and NixOS), with its CI checks.
3. Part 3, in this order:
   1. the check of libfido2's lock (S3.13.3): done on 2026-12-31, its
      outcome recorded there;
   2. the fuzzer prototype with the emulator (S3.13.1), then the test
      additions of S3.11: the scheduler and the oracle in
      `yb_core::test_utils::fuzz`, with the FIDO2 hooks; the virtual
      eToken's lock; the emulator without a serial; the shared
      `YB_FIXTURE`; the event trace.  Done on 2027-01-01.  The
      scheduler's hooks for the turn, the use lock and typing come with
      their code, in step 3; so do their trace events;
   3. the locks, the runtime directory and the doors (S3.9.2), with the
      changes they need in the same series: the mount and the guided
      format stop keeping a FIDO2 device open, and the admin commands
      take the use lock (otherwise a real mount would hold the turn for
      its life in between).  Done on 2027-01-01, with the card lock on
      a helper thread and libfido2's lock probed; checked on a YubiKey
      and an eToken.  The scheduler's hooks for the turn and the use
      lock come with the session layer, which takes them on simulated
      devices (step 4); the Flatpak check of S3.9.3 is still to be run
      (until then, a Flatpak is "not detected");
   4. the session layer (S3.11), with the fuzzer extended (S3.13.1).
      In since 2027-01-01: `yb_core::session`; the fuzzer with the turn,
      the use lock, touches, typing, crashes, sessions, an admin client
      a mount, tokens canceled at seeded steps (0033) and a stopped
      holder of the turn (0038), and its negative runs (the turn, the use
      lock and the counter off).  Of S3.13.1, still to add: two keys at
      once, the selection touch and the eToken, a client outside, the
      hand-over's negative run, and the new runs in `fuzz_long`;
   5. `yubiblob`'s Rust API, then C ABI 4;
   6. yb: `ls`, `fetch`, `store` and `rm` onto the session layer, one at
      a time;
   7. RustPass's security-key support (spec 0065), on a git dependency:
      the first program on the Rust API, so that what it finds is fixed
      before the release (moved up on 2027-01-01);
   8. KeePassYB to ABI 4, without legacy stores (decided 2027-01-01): it
      refuses a key that has one, and says how to get its vaults out
      (`yb fetch`).  The library and yb keep reading and writing them.
      (Done 2027-01-02, in one keepassyb commit.  Tried on the simulated
      key: open, save, cancel, a wrong PIN, a legacy store; on YubiKey
      23028855, a read.  CI not run yet);
   9. `yb self-test --jobs N` and the end-to-end runs (S3.13.3).  (Done
      2027-01-02, on a simulated YubiKey and a simulated eToken: the yb,
      library, mount and admin streams, touches that come late, commands
      frozen or killed beside a run, the trace checker, the negative run;
      in CI through `scripts/check-self-test-jobs` and a FUSE job.  It
      found `yb store` exiting with 1, not 3, when another program filled
      the store under it: fixed.  `--on-store` was added for the mount,
      which needs a store made by `yb format`, and for the runs by hand.
      Left: touches refused or timed out within a run; a client outside
      the boundary; the runs by hand.)

**Before the release, found by RustPass's fork (2027-01-01):**
`serde_yaml`, deprecated by its author, comes with yb-core into every
application, and only serves the simulated devices.  It becomes part of
their feature.
`yubiblob`'s messages start with "Error: " and are laid out for a
terminal, which reads badly in a window: they become plain sentences.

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
9. Every test of S3.13 passes, the negative ones included (each lock or
   the counter switched off, a violation found); `fuzz_long` covers the
   new runs.
10. `yb self-test --jobs N` passes in CI on simulated devices, with the
    trace checker, and by hand on a test YubiKey (S3.13.3); the
    mount tests and the mount stream pass in the FUSE job, not skipped.
11. The outcomes of the libfido2 check, the fuzzer prototype and the
    Flatpak check are recorded in this spec, and S3.9.6 matches them.
12. The interface checks pass; the soname is `libyubiblob.so.4`, and the
    committed `yubiblob.h` is the generated one.
13. KeePassYB's CI passes on Linux and macOS against ABI 4.
14. GitHub CI is green, the Windows check of yb-core and libyubiblob
    included.
15. `reuse lint` is clean; the invariants check passes.

## Invariants

- **New, 0032 — "yb loads only the libraries it names, from the places
  it documents":** libfido2 and libpcsclite, in S2.2's order; the
  environment is ignored in secure-execution mode.  Regression tests:
  the search-order tests of S2.5.  (Done with Part 2.)
- **New, 0033 — "A cancel token ends only the call it was given to, and
  a call that ends with `Canceled` wrote nothing."**
- **New, 0034 — "libyubiblob uses a PIN only in the call it was given
  to,** and the factory PIN only if given."
- **New, 0035 — "yubiblob's types never print a PIN or a fetched
  secret":** `Pin` and `Secret` have no `Display` and no `Clone`, and
  their `Debug` shows no content.
- **New, 0036 — "Everything yb sends to a security key is sent inside
  the turn;** no FIDO2 device is open outside it; no turn is held while a
  program waits for typing."
- **New, 0037 — "Admin device work (a format, a key command,
  `yb self-test`'s own resets) runs only when no session, no mount and
  no yb data command uses the device,** and none starts during it."
- **New, 0038 — "A library call or a mount's operation never waits
  more than 90 s** for another program: its wait ends with the turn and
  the card, with `Canceled`, or with `Busy`."
- **Reworded, 0027 — "No card connection during a touch":** among the
  programs of one user that coordinate (S3.9.3), while a touch request
  is pending, none sends anything else to any security key.  No
  exception for the selection touch.
- **Extended, 0007 — "Commands act only on the selected YubiKey":** a
  session's device calls act only on its device (the identity check of
  S3.5).
- The regression tests of each are in S3.13.4.  Existing invariants
  (0001 write ordering, 0002 reads never write, 0020 and 0021, the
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
- the PIN comes with each call (S3.5's table), not through a callback as
  spec 0065 first drafted: simpler for both languages, and the
  application keeps control of its dialogs;
- `Session` is `Send` through yb-core's `Context` (its callbacks gain
  `+ Send`), with no thread of its own;
- cancel is a token per operation (`CancelToken`), the last argument of
  the six device calls: a canceled token stays canceled, so a click
  before the call isn't lost and can't reach another call; it has its
  own error kind (`Canceled`);
- when a touch request returns with its token canceled, `WrongPin`,
  `PinBlocked` and `Replug` are returned as they are (the PIN's state
  changed), and everything else gives `Canceled`;
- ending a pending touch is Linux-only for now (`touch_cancel_supported`):
  no Mac is available for the hand check that macOS needs;
- the legacy store needs the PIV PIN for every write (each blob is
  signed); the FIDO2 device is opened only for an assertion;
- `Changed` stays where spec 0049 finds it (after the PIN and the touch),
  rather than a second read per save;
- the shared library's version follows the ABI (soname
  `libyubiblob.so.4`), independent of the crate's version; the crate is
  0.8.0, and 1.0 waits until KeePassYB and RustPass have used ABI 4 for
  a release;
- since ABI 4 is the break meant to last, it is made as good as
  possible, after independent reviews (Fable, 2026-12-31);
- the earlier design (reader locks with last-seen devices, a portable
  gate, pairing across sessions, a hidden testing module) is replaced by
  the design of S3.2 to S3.14, which defines several programs at once;
- yb's data commands sit on the session layer, not on `yubiblob` (S3.3);
- every session is a snapshot: its device's store as last read (S3.5);
- one turn per user, for all keys, across processes, 90 s at most, then
  `Busy` (S3.8, S3.9);
- format and key commands refuse while an application or a mount uses
  the key, and `open` refuses during them (the use lock, S3.9.2);
- `devices()` waits its turn like the other device calls (S3.8);
- left out of ABI 4.0: the two "allow" options, `stat`, `store_info` and
  the object counts (S3.6);
- `Unavailable` (22) and `Busy` (26) as names (S3.10);
- the mount and the guided format stop keeping a FIDO2 device open
  (S3.11);
- the tests first gain the scheduler's hooks, a `YB_FIXTURE` that
  several processes share, and the event trace (S3.13).
- after a fourth review (Fable, 2026-12-31) and the challenges to it:
  two contracts for waiting (a library call or a mount's operation at
  most 90 s, with a token; a yb command until the holder is done or a
  signal); the card lock bounded for the libraries by a helper thread;
  doors on every path to a device (every PC/SC connection, recovery, the
  serial probe, the blinks); the hand-over of the turn through a
  waiters' mark; a touch recorded in the `turn` file; the use lock held
  by `yb self-test` only around its own device work; the runtime
  directory's fourth rule under the home directory, and the snap and
  Flatpak rules; one FIDO2 emulator per process in the fuzzer, no
  simulated eToken lock-up, and a prototype first; the trace shipped in
  yb (opt-in, no content), the turn's off-switch in test builds only; a
  FUSE job in CI; the lock files a protocol for ABI 4's life.

## References

- Spec 0014 (operation generator), 0015 and 0032 (`yb self-test`), 0028
  (FIDO2 stores, libfido2, D9), 0039 (libyubiblob), 0044
  (`fetch_unencrypted`), 0048 (the card lock), 0049 (snapshots,
  `IF_UNCHANGED`), 0056 (eToken families, the cached management key),
  0062 (`yb mount`, the mount lock, the change counter), 0063 (touch
  cancel, cycles), 0064 (eToken recovery), 0065 (RustPass).
- yb's concurrency tests: `yb-core/tests/concurrency_tests.rs`,
  `yb-piv-harness/src/bin/hardware_piv_tests.rs`,
  `yb-fido2-emulator/tests/runtime_files_tests.rs`,
  `yb/tests/mount_fs_tests.rs`.
- RustPass's binaries: NEEDED only libc, libm, libgcc_s (checked
  2026-12-30, `readelf -d`).
- Devolutions sspi-rs, `ffi/src/winscard/pcsc_lite/mod.rs`: libpcsclite
  loaded with `dlopen`, `PCSC_LITE_LIB_PATH`.
- `x509-cert` 0.2; `libloading`.
- `pcsc` and `pcsc-sys` (bluetech/pcsc-rust, Ran Benita, MIT): vendored
  wrapper (S2.1); issue 40 (RUNPATH outside the default directories).
- nixpkgs' yb recipe, `pkgs/by-name/yb/yb/package.nix` (inputs
  `pkg-config`, `libfido2`, `pcsclite`).
- libfido2 1.17: `flock` on the device node, `src/hid_linux.c:257-300`
  (source from nixpkgs' `libfido2.src`; binary checked with `nm -D` and
  `strings`; behavior checked on 2026-12-31, S3.13.3).
