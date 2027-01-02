<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0065 — RustPass: Vaults on a Security Key

**Status:** draft
**App:** RustPass (a fork of `laurentvv/RustPass`); needs yb's spec 0066
**Implemented in:** <!-- YYYY-MM-DD, fill after implementation -->

## Problem

KeePassYB (specs 0046 to 0056) keeps a KeePass vault on a YubiKey 5 or a
Thales eToken Fusion, through libyubiblob.  It is a fork of KeePassXC: a
large C++ code base, Qt, and a fork that upstream will not merge.

RustPass (https://github.com/laurentvv/RustPass, MIT, by Laurent Volff) is
a KeePass-compatible password manager written in Rust:
- an egui desktop app, a CLI (`rustpass-cli`, `rp`) and a browser proxy;
- its own KDBX 3.1 and 4 code;
- small and active (v0.3.5, 2026-12-28), and it takes outside pull
  requests.

Its KDBX layer already works on bytes in memory
(`Database::from_kdbx_bytes`, `Database::to_kdbx_bytes`,
`src/kdbx/mod.rs`).  It has no security key support: its `PORTING.md`
excludes "Hardware YubiKey USB HID Challenge-Response" to stay
"self-contained, auditable, and free of hardware/driver dependencies",
and its README promises "zero external runtime dependencies".

What stands in the way:

1. **yb's side:** yb's vault logic is reachable only through C, and yb
   needs two C libraries to build (libfido2, libpcsclite) and C code
   compiled from `ring`.  Spec 0066 fixes all three.  With it, RustPass
   needs no C library to build, and still starts and works without
   libfido2 or pcscd.
2. **RustPass's side:** a security key is not a file system.  It is slow
   (seconds per read or write), it asks for touches, its flash wears, it
   holds tens of KB at most, its PINs have try counters, and it can be
   unplugged or swapped.  RustPass assumes a file everywhere:
   - `VaultSession.path: Option<PathBuf>`, `BackgroundVaultOp`,
     `AppSettings.recent_databases: Vec<PathBuf>`, CLI sessions;
   - atomic saves through a `.tmp` file, conflict backup files, a
     2-second poll for external changes;
   - a synchronous save before the automatic lock.

   An acceptable UX needs these assumptions changed throughout, not a
   storage backend added on the side.

## Goals

- G1. **RustPass opens, creates, saves and locks a vault kept on a
  security key** as KeePassYB does: one blob per vault, written
  unencrypted, read without a PIN when it is KDBX 4, with the same
  conflict and save rules.
- G2. **The UX follows the key's constraints** (B2 to B8): no blocking of
  the UI, touches announced and cancelable, no needless writes, sizes
  checked before writing, PINs handled with care, no copy on disk.
- G3. **RustPass's promises hold:**
  - no C library to build, with or without the feature;
  - a RustPass built with the feature starts and works with vault files
    on a machine with no libfido2, no libpcsclite and no pcscd; only the
    security key entries are disabled, with a message saying why.
- G4. **The same user model as KeePassYB:** the same location form
  (`yb:<family>/<serial>/<vault>.kdbx`), the same prompts (PIN named,
  touch announced with its purpose), the same device naming.
- G5. **Shown to Laurent working, with its reasons:**
  1. implemented and tested locally;
  2. published as a public fork, `douzebis/RustPass`;
  3. explained in a document in the fork (B12): why the change is this
     disruptive, what it costs, and how it could be merged in steps;
  4. presented to Laurent by an **email from the user**, in the user's own
     words, pointing to the fork and the document.  Nothing is sent by
     Claude.
- G6. **Mergeable if he wants it:** the fork follows RustPass's
  `AGENTS.md`, and its commits form a series of scoped steps (B11), the
  first of which change nothing for users.
- G7. **Order of work:** yb's spec 0066 up to the Rust API and yb's own
  commands on the session layer (its steps 1 to 6 of Part 3), then this
  spec's fork on a git dependency, then the rest of 0066 and the release
  of yb; the fork then moves to the published crate.  (Decided
  2027-01-01: the fork is the first program on the Rust API, and what it
  finds is fixed before the release.)

## Non-goals

- HMAC-SHA1 challenge-response (the KeePassXC "YubiKey slot" method).
  RustPass's exclusion of it stands.
- Windows: yb has no FIDO2 there for now (spec 0043, paused), so the
  feature is built for Linux and macOS only.  The document (B12) says so
  as a known gap.
- Syncing a vault between several keys, partial reads, large vaults
  (attachments, long histories): as for KeePassYB (spec 0030).
- Any copy of a key vault on disk: no `.tmp` file, no conflict backup
  file, no cache (spec 0030).
- Cancelling a touch from the browser proxy.
- A key file on the token (`<vault>.keyx`, spec 0056): phase 2 (B10).
- Opening an issue or a pull request on `laurentvv/RustPass` before
  Laurent has answered the email.

## Specification

### B0. Where it is built

In a public fork, `douzebis/RustPass`, on a `feat/security-key` branch,
rebased on Laurent's `main` while the work goes on.  It is published only
once the validation contract (B13) passes locally.

### B1. Build

- Cargo feature `security-key = ["dep:yubiblob"]`, off by default, and
  only on `cfg(any(target_os = "linux", target_os = "macos"))`.  Without
  it, nothing of this spec is compiled, and every `yb:` location is
  refused with "This build of RustPass has no security key support."
- `yubiblob` is a git dependency on yb until its release, then a
  crates.io one, version 0.8 or later (spec 0066:
  the Rust API, no C library to build, libfido2 and libpcsclite loaded at
  run time).
- **Without the libraries at run time** (G3), the security key entries
  are shown disabled, with yubiblob's message (which library is missing,
  how to install it) as their tooltip and in the status bar.  Vault
  files work as usual.  `devices()` reports a missing libpcsclite or
  PC/SC service; with libfido2 alone missing, the entries stay enabled
  (KDBX 4 vaults read without FIDO2), and the first operation that needs
  FIDO2 shows the same message (spec 0066 S3.4).
- The README's build section gains the feature, the run-time needs
  (libfido2 for stores, pcscd on Linux), and the Linux udev note for the
  eToken (yb's `contrib/udev/70-yb-etoken.rules`).  A sandboxed package
  (a Flatpak) must share yb's runtime directory
  (`--filesystem=xdg-run/yb:create`), or it doesn't coordinate with yb's
  other programs (spec 0066 S3.9.3).

### B2. Locations and their properties

A new type, `VaultLocation`, replaces `PathBuf` wherever a vault is named.
**The UI asks a location what it needs, instead of testing which kind it
is:**

```rust
pub enum VaultLocation {
    File(PathBuf),
    #[cfg(feature = "security-key")]
    SecurityKey { family: Family, serial: String, vault: String },
}

pub struct LocationProperties {
    /// Reads and writes may take seconds: always on a worker thread,
    /// with a progress indication.
    pub slow: bool,
    /// An operation may wait for a touch: the touch prompt (B6) can show.
    pub may_need_touch: bool,
    /// Room for the vault, in bytes, if limited: checked before writing.
    pub capacity: Option<u64>,
    /// Writes wear the medium: skip unchanged saves, debounce (B5).
    pub costly_writes: bool,
    /// Copies on disk allowed (`.tmp`, conflict backups).
    pub disk_copies: bool,
    /// How external changes are seen: `Poll` (files) or `AtSave` (the
    /// key's `if_unchanged`, B7).
    pub change_detection: ChangeDetection,
    /// Default history limit when a vault is first saved there.
    pub history_limit: Option<u32>,
}

impl VaultLocation {
    pub fn properties(&self) -> LocationProperties;
}
```

- **Each property comes with the step that first uses it** (B11), so that
  no step has code that does nothing yet.
- A `File` location has today's properties (fast, no touch, no limit,
  disk copies, `Poll`, no history change), so code that reads properties
  behaves exactly as today for files.
- **Textual form:** `yb:<family>/<serial>/<vault>.kdbx`, `<family>` being
  `yubikey` or `etoken`, exactly as KeePassYB (spec 0056 S1), so a
  location can be copied between the two apps.
- **Where it replaces `PathBuf`:** `VaultSession.path`, the
  `BackgroundVaultOp` variants, `AppSettings.recent_databases`,
  `GuiCliArgs.database`, CLI sessions (`session.rs`), and the Windows
  Hello seal binding (`biometric/mod.rs`: unchanged in practice, as the
  feature isn't built on Windows).
- **Settings compatibility:** a recent entry is stored as a string.  Old
  `settings.json` files (plain paths) read as `File`; a string starting
  with `yb:` reads as `SecurityKey`, or is dropped with a status message
  when the feature is absent.
- **Display:** the tab and status bar show `vault.kdbx on YubiKey
  32283437` / `vault.kdbx on eToken Fusion 433RFL61` (plus the device's
  label when it has one); the tooltip shows the `yb:` form.

### B3. Opening

- **As built (2027-01-01):** the keys are read only when the user asks.
  "Open from a security key…" is always shown in a build with the
  feature; it opens one dialog that lists every connected key by name
  with its vaults, so there is no device picker, with one key or several.
  No key, or a missing library, is said there.  This replaces the
  entries named after the device, and the disabled ones, below.
- **Welcome screen and menu:** the choice between the disk and the
  security keys is always offered, beside "Open a vault file…":
  - **one device connected:** "Open from YubiKey 32283437…" (or
    "eToken Fusion 433RFL61", with its label), which goes straight to its
    vaults: no device picker (decided 2026-12-30);
  - **several devices:** "Open from a security key…", then a device
    picker (`yubiblob::devices()`): `YubiKey 32283437`, `eToken Fusion
    433RFL61`, with labels;
  - **none:** the entry is shown disabled, with "Connect a security key"
    as its tooltip (or the missing library's message, B1).

  Then:
  1. a list of the vaults on the device: blobs ending in `.kdbx`, with
     their size and date; `.keyx` blobs are hidden;
  2. the usual unlock form (password, optional key file), with the
     location shown.
- **Reading:** a session (`OpenOptions` `cache_management_key`; every
  session is a snapshot, spec 0066 S3.5) per device for the whole run,
  as KeePassYB (spec 0050).
  - KDBX 4 vaults are read with `fetch_unencrypted`: no PIN, no touch;
    KDBX 4's per-block HMAC detects any change (spec 0044, spec 0047 S4).
  - KDBX 3.1 vaults and encrypted blobs are read with `fetch`: PIN and
    touch.
  - The bytes go to `Database::from_kdbx_bytes`.  They are never written
    to disk.
- **A locked key** (`PinBlocked`, `Replug`, `FewPinAttempts`,
  `NoCredential`, `NoFido2Access`): RustPass offers to open the vault
  anyway with `fetch_unencrypted`, with KeePassYB's wording (spec 0046
  S2), and the stronger warning for KDBX 3.1.  The vault then opens, and
  saving to the key fails until the key is unlocked; Save As a file stays
  possible.
- **Recent files and `--database yb:…`** go through the same path.

### B4. Threads

- Every operation on a `slow` location runs on a worker thread through
  the existing `bg_op` mechanism, with RustPass's busy indication.
  **None runs on the UI thread.**
- This includes the save before an automatic lock: today
  `sync_conflict::save_vault_for_auto_lock` runs synchronously.  For a
  `slow` location, the automatic lock saves in the background and locks
  when the save succeeds.  If it fails, the vault stays unlocked, with the
  error and Retry / Save As a file.
- The `yubiblob::Session` lives on the worker side (it is `Send`); the UI
  keeps a clone of the operation's `CancelToken` (B6), given as the last
  argument of the device call.
- **Other programs** (spec 0066 S3.9): a device call may wait for another
  program using the security keys (yb, KeePassYB, a `yb mount`), at most
  90 s.  The busy indication shows meanwhile, and its Cancel ends the
  wait.  `Busy` is shown as "Another program is using the security keys;
  try again when it is done."  While RustPass has a session on a key,
  `yb format` and the key commands refuse to run on it.

### B5. Saving

- **What is written:** `Database::to_kdbx_bytes`, stored whole as
  `<vault>.kdbx`, **unencrypted and uncompressed** (`StoreOptions`
  `encrypt: false`, `compress: false`, `if_unchanged: true`), as KeePassYB
  (spec 0046 S2).
- **No disk** (`disk_copies: false`): the atomic `.tmp` + rename of
  `save_atomic_with_fingerprint` is replaced by the store itself, which
  yb makes atomic (the store never holds half a vault).
- **Nothing to save, nothing written** (`costly_writes`): RustPass
  computes a hash of the vault's content that leaves out:
  - what changes on every save (seeds, salts, IVs);
  - what is presentation only (view state, access times, usage counts),
    as spec 0047 S2 and spec 0052 define it.

  If it equals the last stored content, no write happens.  This spares
  touches and the key's flash.
- **Size** (`room_for`): before writing, the vault's size is checked
  against the room a store of it has now.  Replacing a blob doesn't free
  its old copy first (spec 0066 S3.5), so the blob's current size doesn't
  count.  If it
  doesn't fit, nothing is written, and RustPass says how much room is
  missing.
- **Smaller vaults** (`history_limit: Some(0)`, spec 0051 S3): when a
  vault is first saved to a key, its history limit is set to 0 and old
  versions are dropped, and RustPass says so; the user may raise it
  again.
- **When:** RustPass's own rules apply (explicit Save; automatic save on
  change when `auto_save_on_change` is on; save on lock).  For a
  `costly_writes` location, the automatic save waits for 0.25 s of quiet
  after the last change, so a burst of edits makes one write (spec 0051
  S1).

### B6. PIN and touch

- **The PIN** is asked when first needed (usually the first save), named
  ("FIDO2 PIN of eToken Fusion 433RFL61", "PIV PIN of YubiKey
  32283437"; `pin_kind()` says which).  It is kept in memory as
  a `yubiblob::Pin` while the vault is unlocked, and passed with each call
  that needs it.  It is forgotten at lock, after a wrong PIN, or when the
  device goes away.  It is never written to settings, sessions or logs.
  A wrong PIN shows the tries left.
- **The touch prompt** is a modal shown when the key starts waiting
  (`TouchObserver::waiting`) and closed when the wait ends (`done`).  It
  names the device and the purpose: "Touch your YubiKey to save
  vault.kdbx." / "Touch the eToken to read vault.kdbx." (spec 0051 S5,
  spec 0056 S2).  On an eToken it adds "If your touch isn't taken, touch
  again." (spec 0063).
- **Cancel:** the modal has a Cancel button, which calls
  `CancelToken::cancel()` on the token given to the operation (spec 0066
  S3.8; a pending touch is ended on Linux only,
  `touch_cancel_supported()`).  The operation then fails with "Canceled:
  nothing was changed."
- **The cached management key:** with `cache_management_key`, saves of
  unencrypted vaults take no touch while the device's session lives (spec
  0056 S5).  At lock, `forget_management_key` is called, which drops it
  for every vault open on that device.

### B7. Changes made elsewhere

- **No polling of the key** (`change_detection: AtSave`): RustPass's
  2-second external-change poll (`poll_external_changes`) skips these
  locations (spec 0050: no polling).  The snapshot is refreshed at "Open
  from a security key…", at the unlock form, at Save As, and after
  `Changed` or `NotFound`.
- **At save,** `if_unchanged` makes a write fail with `Changed`, writing
  nothing, if the blob changed since the snapshot (another RustPass,
  KeePassYB, `yb store`, a `yb mount`).  RustPass then shows its existing
  conflict modal (`PendingSyncConflict`):
  - merge and save (reads the key's copy, `merge_from`, saves with
    `if_unchanged` again);
  - reload;
  - or cancel.

  Its sibling backup file (`<stem>.conflict-<ts>.kdbx`) is never written
  for these locations (`disk_copies: false`).

### B8. Creating and Save As

- **"Save to a security key…"** (Save As), beside "Save as a file…", with
  the same device rule as opening (one device: "Save to YubiKey
  32283437…", no picker); then a vault name (`<name>.kdbx`, checked
  against the existing blobs, with confirmation before replacing one).
- A new vault can be created directly on a key the same way.
- After the save, the session's location becomes the key location, and
  the recent files are updated.

### B9. CLI and proxy

- `rustpass-cli` and `rp` accept a `yb:` location wherever they accept a
  vault path, for reading commands and writes, with the same rules:
  - no PIN for KDBX 4 reads;
  - a PIN prompt on the terminal for writes;
  - the touch message on standard error.

  `--yubikey` keeps being refused (challenge-response is a non-goal).
- `unlock` sessions record the `yb:` location instead of a canonical
  path.
- The browser proxy relays to the running app and needs nothing.  Its
  standalone test mode refuses `yb:` locations.

### B10. A key file on the token (decided 2027-01-01: in the first version)

As KeePassYB (spec 0056 S3 to S6), on stores (not legacy stores):
`<vault>.keyx`, a standard KeePassXC 2.0 key file stored **encrypted** on
the token, read with the FIDO2 PIN and a touch, written before the vault,
with a required recovery copy.  This needs RustPass's key file to come
from bytes as well as from a path (`MasterCredentials.keyfile_key`
exists).  Specified in detail in a later spec.

### B11. The fork as a series of steps

The branch's commits are grouped into steps that Laurent could merge one
at a time, each passing `cargo test`, `cargo fmt --check` and `cargo
clippy --all-targets -- -D warnings` on its own:

1. **`VaultLocation` with `File` only:** no change for users.  The CLI
   keeps its paths until step 7.
2. **No I/O of a `slow` location on the UI thread,** the automatic
   lock's save included (B4).  Useful on its own for vaults
   on slow network shares.
3. **Skip saves of unchanged content** (B5's hash): useful on its own,
   for files too (fewer rewrites, fewer sync conflicts with cloud
   folders).
4. **The `security-key` feature:** `yubiblob`, the `SecurityKey`
   location, listing and opening (B1, B3); the vaults are read-only, as
   saving needs the PIN.
5. **Saving, with PIN and touch** (B5, B6, B7).
6. **Creating and Save As** (B8).
7. **CLI** (B9).

**State (2027-01-02):** the seven steps and B10 are committed, rebased on
Laurent's `main`, and published on the branch `rustpassyb` of the fork
`douzebis/RustPass`, with a Nix package that builds from GitHub.  Tried
by hand: on YubiKey 23028855, open, save, save again without a touch,
cancel, and create a vault with a key file on the key (the PIN once, one
touch, no recovery copy); on eToken 605NBN60, a vault of KeePassYB's
opened with its key file, the PIN and one touch, nothing written.  The
document (B12) is written, for the user to review.  Left: a trial of the recovery copy's file dialog; a build
and a trial on macOS; a save on an eToken.  Later: B3's way around a
locked key for a KDBX 3.1 vault, and changing how a vault on a key is
unlocked.

Steps 1 to 3 add no dependency and no feature.  Whether 2 and 3 apply to
files is Laurent's call; in the fork they apply only to locations that
ask for them, so file behavior is unchanged.

### B12. The document: why it is disruptive

`docs/security-key.md` in the fork, in English, written for Laurent and
reviewed by the user before the fork is published:

- **What it adds** for users, in a few lines, with screenshots.
- **Why a storage backend on the side isn't enough:** each constraint of
  a security key (slow, touches, wear, size, PIN tries, unplugging, no
  disk copy) and what it requires in RustPass's UI, as a table.
- **What it changes in his code:** the modules touched (`src/app.rs`,
  `src/app/sync_conflict.rs`, `src/settings.rs`, the CLI sessions,
  `bg_op`), and why each.
- **What it costs him:**
  - dependencies: `yubiblob` and what it brings, behind the feature; no C
    library to build;
  - at run time: libfido2 and libpcsclite are loaded only when a key is
    used, so a RustPass without a key, or without those libraries, has
    no new run-time dependency ("zero external runtime dependencies"
    still holds);
  - auditability: the C code that runs when a key is used (libfido2,
    pcsclite), and that it's behind the feature.
- **What stays the same** for users without a key.
- **Known gaps:** Windows; phase 2.
- **How it could be merged:** the steps of B11, and that steps 1 to 3
  stand on their own.
- **How to try it:** build with the feature, the expendable-key advice,
  yb's simulated device for testing without hardware.

### B13. Validation contract

Frozen before code, as `AGENTS.md` §3 asks.  Each is executed, not
assumed.

1. The default build (no feature) builds, passes its tests, and has no
   new dependency in `Cargo.lock`'s default graph.
2. The build with the feature needs no C library: it succeeds in an
   environment with Rust only (no pkg-config, no `-dev` package).
3. Built with the feature, on a machine without libfido2, libpcsclite
   and pcscd, RustPass starts, opens and saves vault files, and shows the
   security key entries disabled with the missing library's message.
4. `readelf -d` of the binary built with the feature lists no library
   beyond what the default build lists.
5. With the feature, `cargo clippy --all-targets --features security-key
   -- -D warnings` is clean.
6. A `yb:` location without the feature is refused with its message.
7. Old `settings.json` recent files still open.
8. With one device connected, the open and save choices name it and skip
   the picker; with two (a YubiKey and an eToken), the picker lists both
   with family, serial and label; the file choice is always there.
9. A KDBX 4 vault on a key opens with no PIN and no touch.
10. A KDBX 3.1 vault on a key asks for the PIN and a touch.
11. A saved vault is unencrypted on the key (`yb ls -l` shows it so).
12. Saving an unchanged vault writes nothing (the blob's generation
    doesn't change).
13. A presentation-only change isn't saved automatically.
14. A vault too big for the store is refused before any write, with the
    room missing.
15. A burst of edits with automatic saves makes one write.
16. A blob changed by `yb store` meanwhile makes the save fail with the
    conflict modal, and nothing is written.
17. Merge and save, after a conflict, keeps both sides' entries.
18. No file is created on disk by opening, saving or a conflict of a key
    vault (checked in a temporary home directory).
19. The PIN is asked once per unlock, named, and forgotten at lock.
20. A wrong PIN shows the tries left and isn't kept.
21. The touch prompt appears and disappears with the key's wait, and
    names the device and the purpose.
22. Cancel during a touch fails the operation, changes nothing, and
    leaves the app usable.
23. With the cached management key, a second save takes no touch.
24. A locked key offers the read without PIN, with the KDBX 3.1 warning
    when relevant.
25. Removing the key during a save fails it cleanly; the vault stays
    unlocked and modified.
26. The automatic lock never blocks the UI thread on a key vault.
27. `rustpass-cli` reads an entry from a `yb:` vault, and writes one.
28. English and French catalogs have every new key.
29. Each step of B11 passes `cargo test`, `cargo fmt --check` and clippy
    on its own; after steps 1 to 3, file vaults behave exactly as before
    (RustPass's existing tests pass unchanged).

Criteria 8 to 26 run against yb's simulated device (`YB_FIXTURE`) in
tests where possible, and by hand on the expendable YubiKey 32283437.  On
the eToken 605NBN60, only reads, and only with the user's go after
checking its state.

### B14. The email

- Written and sent by the user, in the user's own words.
- Claude may prepare a list of points for it: who we are (yb,
  KeePassYB), what the fork does, the link to the fork and to
  `docs/security-key.md`, that the series can be taken in steps or not at
  all, and that we're happy to adapt it to his conventions.
- To laurentvv@gmail.com, the address of his commits.
- Only once the fork is published and the document reviewed.

## Invariants

- **RustPass** (tested in its suites; RustPass has no invariants
  directory):
  - a vault saved to a security key is stored unencrypted;
  - opening, saving or a conflict of a key vault writes nothing to disk;
  - the PIN is never written to settings, sessions or logs;
  - with `if_unchanged`, a changed blob is never overwritten without the
    user's choice;
  - file vaults behave as before the fork (steps 1 to 3 of B11).
- **yb:** spec 0066's.

## Open questions

None.

Decided 2027-01-01:
- **Automatic saves:** RustPass's `auto_save_on_change` keeps its default
  (off) for key vaults too; when it is on, a burst of edits makes one
  write (B5);
- **The fork's identity:** it keeps the name RustPass, in the code and in
  the window: a branch to try, not a product.  "RustPassYB" is only our
  name for it.

- **No legacy stores:** RustPass refuses a key that has one, and says how
  to get its vaults out (`yb fetch`) before making a new store.  So there
  is one PIN, the FIDO2 one: what B3, B6 and B10 say of the PIV PIN and of
  legacy stores is void.
- **The key file on the key (B10) is part of the first version,** ahead
  of changing a master password: it is how KeePassYB's vaults are
  unlocked (spec 0056 S3 to S6), and without it RustPass can't open them.

Decided 2026-12-30:
- yb's side moves to spec 0066 (a safe Rust API in `yubiblob`, the C
  functions as thin wrappers; no C library to build; libfido2 and
  libpcsclite loaded at run time; no `ring`), done first;
- with one device, no picker, but the file-or-key choice stays;
- RustPass's UX changes follow the key's constraints, through location
  properties;
- implement on a public fork, explain the disruption in a document, then
  an email from the user (no issue, no PR first).

## References

- yb: [0066](0066-no-c-at-build-time-and-a-clean-yubiblob-interface.md)
  (the API and the libraries), [0030](0030-keepassxc-integration.md)
  (storage model), [0044](0044-reading-unencrypted-blobs-without-the-pin.md),
  [0048](0048-one-writer-at-a-time.md), [0049](0049-snapshots.md),
  [0063](0063-etoken-touch-lock-up.md) (touch cancellation).
- KeePassYB: [0046](0046-keepassyb.md), [0047](0047-keepassyb-and-a-slow-yubikey.md),
  [0050](0050-keepassyb-snapshots-and-automatic-saves.md),
  [0051](0051-keepassyb-prompt-saves-and-smaller-vaults.md),
  [0052](0052-keepassyb-presentation-changes.md),
  [0056](0056-keepassyb-etoken-and-key-file-on-the-token.md).
- RustPass: https://github.com/laurentvv/RustPass (`AGENTS.md`,
  `PORTING.md` §3, `README.md`, `src/kdbx/mod.rs`, `src/app.rs`,
  `src/app/sync_conflict.rs`, `src/settings.rs`).
