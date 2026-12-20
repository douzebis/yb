<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0056 — KeePassYB: eTokens, and a Key File Kept on the Security Key

**Status:** draft
**App:** KeePassYB (douzebis/keepassyb), libyubiblob, yb
**Implemented in:** <!-- YYYY-MM-DD, fill after implementation -->

## Problem

1. **eTokens.**  yb supports the Thales eToken Fusion (spec 0054), and
   libyubiblob 0.6 lists and opens it; KeePassYB 27c0be91 opens sessions
   by the serial as text, so `yubikey:433RFL61/vault.kdbx` already works.
   But KeePassYB still presents every device as a YubiKey: the
   `yubikey:` scheme, "YubiKey" in dialogs, menus and messages, the
   device picker's labels, "Touch your YubiKey".
2. **Unlocking.**  A vault on a security key opens with its master
   password.  Spec 0046 S3's "Remember the master password on this
   YubiKey" (`<vault>.passwd`) lets the FIDO2 PIN replace it, but it is a
   KeePassYB-only format holding the password text, offered only at the
   second opening, and it costs a second touch at each opening.
3. **Touches.**  In a post-quantum store, every write needs the store's
   management key, unwrapped by FIDO2 with a touch (invariant 0015).
   KeePassYB writes the vault back to the security key at each save, and
   with automatic saves (spec 0050) that means a touch every few edits.

## Goals

- KeePassYB works with an eToken as with a YubiKey; its texts name the
  device (family and serial) or say "security key".
- A vault location names the device unambiguously: its family and
  serial, under one vendor-neutral scheme.
- A vault can be unlocked by the security key alone: its KeePass key is
  a standard key file, kept on the security key and protected by FIDO2;
  opening takes the FIDO2 PIN and **one touch**.
- Saving takes **no touch** for as long as the vault stays unlocked: the
  management key, unwrapped at opening, is kept in protected memory.
- Everything stays standard KeePass: a copy of the vault opens in any
  KeePass client with a copy of its key file.

## Non-goals

- Legacy stores: their blobs use classical encryption (P-256 ECDH), and
  their objects are readable by anyone holding the device; a key file
  there could be recovered by a future quantum computer.  Vaults in
  legacy stores keep the master password.
- Combining the key file with a master password (both required): a later
  option, easy on this design.
- Vaults kept in files with their key file on a security key.
- Windows, until post-quantum stores work there (spec 0041 phase 2).

## Specification

### S1. Locations and device identifiers

- **A location is `yb:<family>/<serial>/<vault>.kdbx`**, e.g.
  `yb:yubikey/32283437/vault.kdbx`, `yb:etoken/433RFL61/vault.kdbx`.
  - `<family>`: `yubikey` or `etoken` (lowercase; from libyubiblob's
    `Device.family`, S7).
  - `<serial>`: the serial as yb shows it (a YubiKey's number, an eToken's
    printed serial; spec 0054 S10).
  - The family is part of the identity: a YubiKey and an eToken may show
    the same serial (an eToken's printed serial isn't guaranteed to be
    alphanumeric), and both may be plugged in.  Slashes separate the
    parts unambiguously, since no family, serial or vault name contains
    one.
- **`yubikey:` is dropped**, not kept as an alias.  An old `yubikey:`
  location (recent files, configuration, the CLI) gets one clear message
  ("This location uses the old `yubikey:` form; open the vault again from
  the security key") and is removed from recent files; nothing is
  migrated silently.
- **The same qualified identifier in yb** (amends spec 0054 S10):
  - `yb --serial` accepts `<family>/<serial>` (`etoken/433RFL61`) as well
    as a bare serial; a bare serial still works when one device shows
    it; when two do, the error names them in the qualified form.
  - libyubiblob's `yubiblob_open_serial` accepts the same strings.
  - `yb select` and `yb list-readers` show the qualified form when two
    connected devices share a serial.
- **Two devices of the same family with the same serial** (only an eToken
  whose printed serial was rewritten): still refused, naming the readers,
  as spec 0054 S10 says; the location can't tell them apart.

### S2. Device presentation

- **Picker and dialogs** show the device from libyubiblob's `Device`:
  family and printed serial, e.g. `YubiKey 32283437`, `eToken Fusion
  433RFL61`, and its label when it has one.
- **Generic texts** say "security key": menus ("Open from a security
  key…", "Save to a security key…"), the unlock choice (S3), errors.
- **Device-specific texts** name the family: "Touch your YubiKey" / "Touch
  the tip of the eToken", the device in a vault's tooltip and title.

### S3. A vault unlocked by the security key

**What is stored.**  For a vault `<vault>.kdbx` unlocked this way:

- **its KeePass key is a key file only**, no master password: a standard
  KeePassXC key file (`.keyx`, KeePass key file format 2.0: 32 random
  bytes and their hash), generated by KeePassXC's own code
  (`FileKey::create`);
- **the key file is a blob `<vault>.keyx`**, stored **encrypted** in the
  same post-quantum store: reading it takes the FIDO2 PIN and a touch
  (`hmac-secret`, spec 0028);
- **the vault is the blob `<vault>.kdbx`**, stored **unencrypted** for yb:
  KeePass encrypts it with the key file (AES-256 or ChaCha20, KDBX 4), so
  a second layer would add nothing.  yb still checks it (checksum, spec
  0028) before KeePass reads it.

Someone holding the security key without the FIDO2 PIN can read the
vault blob, which is KDBX ciphertext under a 256-bit random key, and
nothing else; the key file is protected by FIDO2.

**At creation.**  When a new vault is first saved to a security key
whose store is post-quantum (and not on Windows), the save dialog asks:

```
How will this vault be unlocked?
  ● With this security key (FIDO2 PIN and a touch)
    A key file kept on the security key replaces the master password.
  ○ With a master password
```

With the first choice:

1. KeePassYB generates the key file and sets it as the vault's only key
   (removing a master password typed earlier in the "new database"
   wizard, after saying so).
2. **Recovery copy, before anything is written:** "Without a copy of the
   key file, losing or resetting this security key loses the vault.
   Save a recovery copy now." — a file dialog (USB stick, another
   machine), and an option to show the key as hexadecimal to write down.
   Skipping needs an explicit confirmation ("I understand the vault is
   lost without the security key").
3. KeePassYB writes `<vault>.keyx` (encrypted), then `<vault>.kdbx`
   (unencrypted, encrypted by KeePass with the key file): the key file
   first, so that a vault never exists on the device without its key.
   Touches: S5 (the first write unwraps the management key; it is then
   cached).

A legacy store offers only the master password; the choice isn't shown.

### S4. Opening

- KeePassYB sees `<vault>.keyx` next to `<vault>.kdbx` in the store and
  shows:

  ```
  vault.kdbx on eToken Fusion 433RFL61
  FIDO2 PIN: [••••••]    [Unlock]
  ```

- **One FIDO2 assertion, one touch**, gives both `hmac-secret` outputs
  KeePassYB needs (spec 0028's two salts): the key file's key, and the
  store's management key, unwrapped and cached (S5).  Then the vault blob
  is read without FIDO2 (unencrypted), and KeePass opens it with the key
  file.
- The touch prompt names the device: "Touch the tip of the eToken now…".
- **No `<vault>.keyx`:** the vault opens with its master password, as
  today.
- **A recovery copy** of the key file opens a backup copy of the vault in
  any KeePass client; KeePassYB's open dialog keeps KeePassXC's "key
  file" field for that.

### S5. The management key, cached for the session

- **At opening**, the management key is unwrapped in the same assertion
  as the key file (S4); for a vault opened with a master password, at
  the first write.
- **It is kept in protected memory** for the session: zeroized when
  dropped (as invariant 0013 requires), locked against swapping where
  the platform allows (`mlock` on Unix, `VirtualLock` on Windows), and
  never written to disk or logs.
- **Every write still checks it against the card** (invariant 0015): the
  cached key is authenticated before each write; a mismatch (a PIV reset,
  another device in the reader) stops the write and drops the key.
  Only the *unwrapping* is once per session instead of once per write.
- **It is dropped**, zeroized, when:
  - the vault is locked (manually, or by KeePassXC's idle lock or screen
    lock settings) or closed;
  - the security key is removed, or the snapshot session sees another
    device (spec 0049);
  - KeePassYB quits.
  Unlocking again takes the PIN and one touch, as opening does.
- **So saves take no touch** while the vault is unlocked: the vault is
  unencrypted for yb (S3), so writing it needs only the management key.
  A vault stored encrypted (master-password vaults in a post-quantum
  store) still needs one touch per save for its blob key.
- The cache lives in libyubiblob's session (S7), so the key never
  crosses into KeePassYB's code.

### S6. Keeping it right

- **Database settings → Security** for a vault unlocked by the security
  key: "Save a recovery copy of the key file…" (again, at any time), and
  "Unlock with a master password instead" (sets a master password,
  re-encrypts the vault, deletes `<vault>.keyx` after the vault is saved
  with the new key).  For a master-password vault in a post-quantum
  store: "Unlock with this security key instead" (S3's steps 1–3).
- **Changing the key file** ("New key file"): the new `<vault>.keyx` is
  written before the vault re-encrypted with it; the old key file is
  replaced only once both are written.  A recovery copy is asked for
  again.
- **Removing the vault** from the device removes `<vault>.keyx` too.
- KeePassYB's vault lists don't show `.keyx` blobs.
- **Spec 0046 S3 is withdrawn:** KeePassYB no longer writes or reads
  `<vault>.passwd`.  When it finds one next to a vault, it says once:
  "`vault.passwd` (a stored master password from an earlier KeePassYB)
  is no longer used.  Delete it?"

### S7. libyubiblob and yb

- `Device` gains `family` (`YUBIBLOB_FAMILY_YUBIKEY = 0`,
  `YUBIBLOB_FAMILY_ETOKEN_FUSION = 1`) and `label` (`char *`, NULL when
  none; freed with the list).
- `yubiblob_open_serial` accepts `<family>/<serial>` (S1).
- **Session-cached management key:** a flag
  `YUBIBLOB_OPEN_CACHE_MANAGEMENT_KEY`; with it, the session keeps the
  unwrapped key as S5 says, and `yubiblob_forget_management_key(session)`
  drops it (KeePassYB calls it when locking).
- **Reading a blob and unwrapping the management key in one assertion:**
  `yubiblob_fetch` with a flag `YUBIBLOB_FETCH_UNWRAP_MANAGEMENT_KEY`,
  using the assertion's second `hmac-secret` output.
- These change `Device`'s layout and add calls: libyubiblob 0.7.0, ABI
  version 3 (spec 0039 G7).
- yb: `--serial` with the qualified form (S1).  The cached key is a
  library feature; the `yb` command keeps unwrapping per command.

### S8. Tests

- KeePassYB's `DeviceStorage` tests (stand-in backend):
  - a location's family and serial select the right device when a
    YubiKey and an eToken show the same serial; an old `yubikey:`
    location is refused with its message;
  - creating a vault unlocked by the security key writes `.keyx` before
    `.kdbx`, the vault unencrypted, the key file encrypted, and refuses
    to go on without a recovery copy or the explicit confirmation;
  - opening reads both with one assertion; saving afterwards takes no
    assertion; locking drops the cached key, and the next save needs a
    new assertion;
  - changing the key file and switching to a master password keep a
    vault openable at every step (interrupted at each write);
  - a `.passwd` gets its notice and is never read.
- libyubiblob's API tests (FIDO2 emulator, virtual YubiKey and virtual
  eToken): `family` and `label`; `yubiblob_open_serial` qualified and
  bare; the cached key: writes without assertions, still authenticated
  each time (a card whose key was changed refuses the write and drops the
  cache), dropped by `yubiblob_forget_management_key` and at close.
- yb's tests: `--serial etoken/…` and the ambiguous bare serial, on a
  backend exposing a virtual YubiKey and a virtual eToken with the same
  serial.
- By hand: create, open, save repeatedly (no touch), lock, unlock, on the
  test eToken and the test YubiKey.

## Invariants

- **0015 (the management key is checked before every write and fetch),
  amended:** in a libyubiblob session with the cached key, the key is
  unwrapped once (one touch) and still authenticated to the card before
  every write; a mismatch stops the write and drops the key.  The `yb`
  command is unchanged (unwraps per command).  New regression tests:
  S8's cached-key tests.
- **0013 (the management key is held in zeroizing memory), extended:**
  the session's cached key is zeroized when dropped (lock, close,
  removal, quit), and locked in memory where the platform allows.
- **New: a vault on a device never exists without its key file.**  The
  key file is written before the vault it unlocks, and replaced only once
  the vault re-encrypted with the new one is written.  Regression tests:
  S8's interrupted-write tests.

## Open questions

1. **How long the cache may live:** S5 ties it to the vault's unlock
   state (KeePassXC's lock settings).  Should KeePassYB add its own limit
   (e.g. drop the key after N minutes without a save, while the vault
   stays open)?
2. **A recovery copy on paper:** the 32-byte key as 64 hex digits (or a
   word list); KeePassXC can import a key file from hex.  Is the hex
   display enough, or should KeePassYB also offer a printable page?

## References

- Specs 0013 and 0015 (invariants), 0028 (post-quantum stores; the two
  salts), 0039 (libyubiblob), 0041 (Windows), 0044 (unencrypted blobs),
  0046 (KeePassYB; S3 withdrawn), 0049 (snapshots), 0050–0052
  (KeePassYB), 0054 (eToken Fusion; S10 serials).
- KeePassXC: `src/keys/FileKey.{h,cpp}` (key files, `.keyx` format 2.0),
  `src/keys/CompositeKey`, Quick Unlock (`src/quickunlock/`).
- KeePassYB: `src/core/DeviceStorage.{h,cpp}`,
  `src/gui/DatabaseOpenWidget.cpp`, `src/gui/DatabaseWidget.cpp`,
  `src/gui/DatabaseTabWidget.cpp`; `KEEPASSYB.md`.
