<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0054 — Thales eToken Fusion Support

**Status:** implemented
**App:** yb-core, yb, yubiblob (C API), contrib/keepassxc
**Implemented in:** 2026-12-19

## Problem

yb only works with YubiKeys.  Thales (CDI division) is interested in yb
on its SafeNet eToken Fusion NFC PIV tokens (FIDO2 + PIV, USB-A and
USB-C), and gave us two stock devices.  On such a token, yb fails before
doing anything, then would fail at each YubiKey-specific step:

- **The token is invisible.**  `list_devices`
  (`rust/yb-core/src/piv/hardware.rs:131`) keeps only readers that answer
  Yubico's GET SERIAL (`00 F8`, `piv/session/info.rs:34`).  The eToken
  answers `6D00`, so `yb list-readers`, `yb select` and the device picker
  never show it.
- **FIDO2 pairing rejects it.**  `fido2/pairing.rs:71` keeps devices with
  vendor ID `0x1050` (Yubico) and matches them by serial with a Yubico
  HID command; the eToken's vendor ID is `0x08e6`.
- **Management key:** yb reads the algorithm with Yubico's GET METADATA
  (`F7`) and falls back to 3DES on `6D00` (`piv/session/auth.rs:85`); the
  eToken's key is AES-128.  yb's default key is the 24-byte YubiKey
  default; the eToken's is 16 bytes.  yb authenticates with the SP 800-73
  witness flow (tag `80`, `auth.rs:125`); the eToken is only known to
  accept the challenge flow (tags `81`/`82`).  yb changes the key with
  Yubico's `INS FF` (`piv/hardware.rs:260`), which the eToken lacks.
- **Default credentials:** guided `yb format`, `yb fsck` and the health
  report learn whether the PIN, PUK and management key are still factory
  defaults from `F7`'s is-default flag (`auxiliaries.rs:198`).  The
  eToken has no such flag.
- **Health report and memory:** `report.rs:195` uses `F7`; `nvm.rs` and
  `yb fsck --nvm` scan `0x5F0000`–`0x5F00FF` and assume
  `YUBIKEY_NVM_BYTES` (51,200).
- **Objects:** yb's store lives in `0x5F0000`–`0x5F0020`
  (`store/constants.rs:32`), absent on a stock eToken (`6A82`).  Objects
  are capped at `OBJECT_MAX_SIZE` = 3,063 bytes (`constants.rs:23`,
  enforced at `store/mod.rs:74` and `:274`; `piv/tlv.rs:34` only has an
  `unreachable!` above `0xFFFF`, with a stale "3,052" comment).  The
  count of 32 objects is a constant too (`DEFAULT_OBJECT_COUNT`,
  `format.rs:165`, `format_pq.rs:102`, `guided.rs:430`).
- **Absent objects:** an empty eToken object answers `6A80`, but yb
  treats only `6A82` as absent (`is_absent`, `store/mod.rs:413`, used at
  `:445` for "no store" and at `:472` for an object lost to a refused
  write; `try_get_data_size`, `objects.rs:53`; `report.rs:84`), so an
  unformatted eToken would raise a card error instead of "run
  `yb format`".
- **Certificate:** yb finds its public key in the slot's certificate
  (`Context::get_public_key`, `context.rs:711`, and six direct readers:
  `orchestrator/mod.rs:464`, `fsck.rs:131`, `list.rs:55`, `fetch.rs:99`,
  `yubiblob/src/lib.rs:565`, `report.rs:534`); `check_slot_key`
  (`context.rs:675`) checks the key against it.
- **Key slot:** yb generates its key in slot `0x82`; the eToken
  generates keys only in 9A, 9C and 9D (retired slots accept imports
  only).
- **Reset:** `reset_piv(&self, reader)` (`piv/mod.rs:222`) blocks PIN
  and PUK with wrong values, then sends Yubico's `INS FB`
  (`reset_blocked_piv`, `piv/hardware.rs:178`).  On an eToken, blocking
  the PIN and PUK is unrecoverable (a blocked PUK needs Thales).
- **PIN-protected management key** (`--protect`) relies on ADMIN DATA
  `0x5FFF00`, absent on the eToken.
- **Logical channels:** yb speaks to channel 0 only; the eToken's admin
  applet, needed for metadata and free memory, is on channel 1.
- **LED:** yb blinks a YubiKey's LED by alternating SELECT and
  UnpowerCard (`piv/hardware.rs:379`); the eToken's LED doesn't follow
  card power.
- **Naming:** the C API, KeePassYB (`yubikey:` locations, prompts), the
  CLI's messages, man pages and documentation say "YubiKey".

### What we know about the eToken Fusion

Measured on a stock token (2026-12-18), from Thales's SafeNet
Authentication Client (SAC) 10.9 documentation, its FIPS 140-3 security
policies, and a static analysis of SAC's PIV library done with the CDI
product manager's permission.  Details and sources:
`/mnt/experiment/idapro/work/docs/etoken-fusion/README.md`,
`/mnt/experiment/idapro/work/notes/etoken-fusion-re-report.md`.
"Tested" means confirmed on the real token.

- **Identity:** USB `08e6:34d2`; PC/SC reader "SafeNet eToken Fusion
  (…)"; applet IDPrime PIV 4.0 on IDCore 3230.  FIDO2 AAGUID
  `c3f47802-de73-4dfc-ba22-671fe3304f90` (NFC PIV Enterprise).  Label
  object `5FFF12`; serial-like object `5FFF13` (ASCII, "433RFL61").
- **Transport (tested):** short APDUs with command chaining and `61xx`
  responses work; extended-length APDUs fail at the transport level.
- **Admin applet (tested):** AID `A0 00 00 03 08 00 00 10 00 02 00`,
  selected on logical channel 1 with `01 A4 04 00 0B <AID> 00`; the
  channel opens implicitly (no MANAGE CHANNEL; SAC never closes it).
  Proprietary commands use `CLA 81`:
  - version: `81 CB DF 30 08` → `DF 30 05 "v4.00"`;
  - free memory: `81 CB DF 39 04` → 4 bytes, big-endian (110,788 on the
    stock token).  The first use of a feature allocates once and for
    good (first FIDO2 PIN 12 bytes, first credential 12, first P-384
    operation 112, first key-container read or PIN logout 316, …);
    repeating it costs nothing, and both tokens settle at 110,316 bytes.
    Free memory also moves transiently during operations (tested);
  - object lists: `81 CB DF 34 00` (data objects, internal tags
    `FFF3xx`), `81 CB DF 35 00` (key containers `FF90xx`, `FF840B`…);
    each reply is a plain concatenation of 3-byte internal tags, no TLV
    (e.g. `FF F3 44 FF F3 43 …`, `FF 90 23 FF 90 22 …`; tested).  `DF35`
    lists `FF900A`, `FF900C`, `FF900D`, `FF900E`, `FF9010`–`FF9023` (the
    PIV key slots), and `FF9004`, `FF840B` (9B), `FF840E` (not PIV key
    slots);
  - metadata: `81 CB 3F FF 05 4D 03 <internal tag> 00` → template `E2`
    with `84` = real tag, `80` = maximum size, `8A` = state (`03` empty,
    `05` holds data, `04` deactivated; tested on PRINTED and key
    containers), `81` = size of the last write (exact while `8A` = `05`;
    unchanged by a clear, so meaningless when `8A` = `03`; tested); for
    `FF8180` (PIN), `FF8181` (PUK), `FF840B` (9B): `9A` = maximum tries,
    `9B` = remaining tries; `FF840B`'s `80` = key algorithm; `91` (20
    bytes, on `FF8180` and `FF8181`) = PIN/PUK policy: byte 1 minimum
    length, 2 maximum length, 3 allowed character sets (mask: `01`
    digits, `02` upper case, `04` lower case, `08` other ASCII, `10`
    non-ASCII), 4 one character of each allowed set required (`55` yes,
    `AA` no), 5 mandatory sets (same mask), 6 distinct characters
    allowed twice or more, 7 occurrences of one character, 8 adjacent
    repeats allowed (`55`/`AA`), 9 history length, 11 longest sequence,
    12 longest adjacent repeat; other bytes unknown (`gemkey-guide.md`
    §6.2).  Stock token: PIN 6–8 **digits only** (`06 08 01`), PUK
    exactly 8, any characters (`08 08 00`).  No tag says whether a
    credential is still the factory default (tested 2026-12-19: the PIN,
    PUK and 9B metadata are byte-identical before and after each is
    changed and restored, and between a token whose credentials were
    changed and one whose never were; SAC hard-codes "PIN must be
    changed" to false for IDPrime PIV, and its user guide says that
    option is disabled for these tokens; FIPS SP #5532 and SP 800-73-5
    define no indicator).
- **Management key (9B), tested:** AES only; default AES-128
  `01020304050607080102030405060708`; 16 tries.
  `00 87 08 9B 04 7C 02 81 00 00` → `7C 12 81 10 <challenge>`, then
  `00 87 08 9B 14 7C 12 82 10 <AES-ECB-encrypt(key, challenge)> 00` →
  `9000`.  A failure (`6985`) costs a try; a success resets the counter.
  Change (tested): PUT DATA
  `00 DB 3F FF 1D 5C 03 FF 84 0B 7F 4A 15 80 01 08 90 10 <key>` after
  authenticating → `9000`; the new key works at once in the same
  session; tries unaffected.  Same algorithm and length only (from SAC).
- **PIN/PUK:** defaults `123456` / `12345678`; standard VERIFY (`20`),
  CHANGE REFERENCE DATA (`24`), RESET RETRY COUNTER (`2C`), values padded
  with `FF` to 8 bytes.  PIN 5 tries, PUK 5.
- **Objects (tested):** empty objects answer GET DATA `6A80`; unknown
  ones `6A82`.  Writable with the management key: the 34 standard
  containers `5FC101`–`5FC123` and vendor objects, among them **20
  contiguous empty objects `5FFF20`–`5FFF33`**.  One object holds up to
  **32,763 bytes**; the whole token about **110,600 bytes** (`6A84`
  beyond), shared with FIDO2 credentials.  Clearing = `53 00`.  `5FC103`,
  `5FC108`, `5FC109` (PRINTED) can't be read without the PIN (`6982`).
  **Refused and interrupted writes (tested 2026-12-19):** a PUT DATA
  refused with `6A84` leaves the object empty (`6A80`): its old content
  is lost, as on a YubiKey (spec 0038).  A chained PUT DATA cut after its
  first chunk (the card then reset) also leaves the object empty.
- **PIV AID:** the eToken refuses SELECT with the short AID
  `A0 00 00 03 08` (`6A82`); it needs the whole one,
  `A0 00 00 03 08 00 00 10 00 01 00` (tested).
- **Label (`5FFF12`, tested):** a record, a 9-byte header then entries
  `80 00 11 <id> <len> <text>`: `01` the product name ("eToken Fusion
  NFC PIV"), `02` the part number ("FUSANPIV40F21" on the USB-A token,
  "FUSCNPIV40F21" on the USB-C one), `59` "G322".
- **ECDH** returns the shared secret's x-coordinate (32 bytes), as a
  YubiKey does (tested).
- **Memory after rewrites (tested 2026-12-19):** an object keeps its
  largest allocation (its largest content plus 12 bytes) until it is
  deleted: rewriting it smaller frees nothing, rewriting it up to that
  size reuses the allocation, growing it allocates the difference, and
  deleting it (`53 00`) gives everything back.  So, on an eToken, yb
  deletes an object it empties before writing its 9-byte sentinel (the
  layout's `release_on_empty`), except object 0, whose absence would hide
  the store; interrupted between the two, the object is absent, read as
  empty and rewritten (spec 0038).  Tested: a 20 KB blob stored then
  removed gives its memory back exactly.  yb's memory check still counts
  old copies as occupied (an upper bound).
- **Keys (tested in 9D, P-256 and P-384):** on-card generation only in
  9A/9C/9D (GENERATE in retired slot 82 → `6982`).  Generation needs the
  curve's domain parameters loaded first (without them: `6A80`): six PUT
  DATA `00 DB 3F FF Lc 5C 03 FF 90 0D 7F 49 L1 80 01 <alg> <T> L2
  <value> 00`, T = `81` p, `82` a, `83` b, `84` G (`04‖x‖y`), `85` n,
  `87` cofactor `00 01` (SEC2 values), then the standard
  `00 47 00 9D 05 AC 03 80 01 <11|14> 00` → `7F49 {86 <point>}`.  ECDH
  (`00 87 <alg> 9D … 7C {82 00, 85 <point>}`) and ECDSA signing (`81
  <hash>`) work after VERIFY PIN.  Delete a key: PUT DATA
  `5C 03 <FF90xx> 7F 48 00`, then `… 7F 49 00` → the slot refuses
  GENERAL AUTHENTICATE (`6A86`).  Container state (metadata `8A`): `03`
  empty, `05` key present (`04` after a rejected GENERATE, back to `03`
  after delete).  The curve parameters go with the key: a GENERATE after
  a delete needs them loaded again (else `6A80`); loading them twice
  reserves memory once (688 bytes for P-256).  **The public key can be
  read back at any time, without PIN or management key:**
  `00 CB 3F FF 05 5C 03 FF 90 0D 00` → `7F49 {86 <point>}` (tested).
  PIN logout `00 20 FF 80` → `9000`; the key then refuses ECDH (`6982`);
  the PIN's tries are unaffected (tested).
- **No reset command.**  SAC's "Initialize Token" authenticates with the
  management key, deletes data objects and key containers one by one,
  then sets PIN and PUK.  **SAC's list omits `FF900E`: the 9E private key
  survives SAC's reset** (also reported in piv-go issue #26).
- **FIDO2 (tested):** CTAP 2.1, `hmac-secret`, `credProtect`, ES256
  only; our token has `alwaysUv` on, minimum PIN length 6, 8 tries, 100
  resident credentials; caps `nowink`.  With a FIDO2 PIN set (test PIN),
  a non-resident ES256 credential with `hmac-secret` and `credProtect`
  (UV required) is created, and two assertions with the same salt return
  the same 32-byte `hmac-secret` output: what yb's post-quantum stores
  need.  One touch on the tip per operation.
- **LEDs (observed):** two blue LEDs.
  - Near the connector: a power indicator, steady while the token is
    powered (also on a second, unused token), with a short dip when the
    chip resets (attach, ATR) and a flicker with PIV traffic.  SAC has no
    LED control.
  - At the tip (the touch area): blinks when the FIDO2 side waits for a
    touch.  PIV operations never ask for a touch.

## Goals

- `yb list-readers`, `yb select` and the device picker list an eToken
  Fusion next to YubiKeys, with its family, serial and version.
- On an eToken Fusion, every yb command works as on a YubiKey: `format`
  (guided, flags, `--plan`, `--protect`, `--post-quantum`), `store`,
  `fetch`, `list`, `remove`, `fsck` (with `--nvm`, `--seals`,
  `--check-key`),
  `rotate-management-key`, `management-key`, `self-test`.  Same safety
  guarantees (invariant 0001: an interrupted write keeps the previous
  version; 0020: operations are serializable).
- Post-quantum stores work on an eToken Fusion (FIDO2 pairing with its
  PIV reader).
- yb's reset of an eToken Fusion removes every private key, 9E included.
- libyubiblob and KeePassYB work with an eToken Fusion.
- The YubiKey path is unchanged: same APDUs, same defaults, same store
  format, same tests.
- A virtual eToken (at the APDU level, S13.7) runs in the tier-1 tests;
  hardware tests run on a real eToken when one is present.
- Every platform yb supports works with an eToken: Linux, macOS and
  Windows (legacy stores, as for YubiKeys on Windows today, spec 0043;
  post-quantum stores when spec 0041 lands).  Platform differences
  (CCID driver, how the USB serial is read for FIDO2 pairing, Windows'
  own smart-card stack and Thales's minidriver) are handled per
  platform.  **Linux first:** the implementation targets and tests Linux;
  macOS and Windows are checked (PIV, then FIDO2 pairing) before the
  release that announces eToken support.

## Non-goals

- P-384 for yb's key (a separate spec; the eToken supports it, the
  design here must not prevent it).
- Other Thales tokens (eToken 5110, IDPrime cards, Fusion without PIV),
  and other vendors.  The design leaves room for them (device profiles)
  but doesn't implement them.
- Provisioning objects through Thales's PIV Admin applet (DOCP, secure
  channel with Thales's keys): out of reach and not ours to do.
- Recovering a lost eToken management key (SAC's challenge-response
  "reinitialization", which needs Thales's or a CMS's keys).
- FIDO2 Enterprise management (admin PIN, managed mode).
- Renaming the project, the crates or libyubiblob.
- NFC (contactless) use, for the eToken and the YubiKey alike: a
  follow-up spec, after this one (an NFC reader usually has a single
  token in its field, which simplifies device selection and FIDO2
  pairing).

## Specification

### S1. Device profiles

A **device profile** groups what differs between token families.  It's
chosen once per session, after SELECT PIV:

| Item | YubiKey | eToken Fusion |
|---|---|---|
| Detection | answers `F8` (GET SERIAL) | admin applet on channel 1 answers `81 CB DF 30` with `DF 30 …` |
| Serial | `F8`, u32 | `5FFF13` (ASCII, the serial printed on the token; e.g. "433RFL61") |
| PIV/FIDO2 pairing | serial (HID `YK_READ_CONFIG`) | USB serial (reader name, sysfs) |
| Version | `FD` | admin applet `DF30` ("v4.00") |
| Free memory | NVM scan, 51,200 budget | admin applet `DF39` |
| Management key algorithm | `F7 9B` | metadata `FF840B`, tag `80` |
| Default management key | `0102…08` × 3 (24 bytes) | `0102…08` × 2 (AES-128) |
| Management key authentication | witness, mutual (tag `80`) | challenge (tags `81`/`82`) |
| Set management key | `INS FF` | PUT DATA `FF840B` |
| PIN/PUK tries | `F7 80`/`F7 81` | metadata `FF8180`/`FF8181` |
| Default credentials | `F7` is-default flag | S8 |
| PIN policy | 6–8 characters | 6–8 digits (metadata `91`) |
| Store objects | `0x5F0000`… (≤ 32, ≤ 3,063 B) | S5 |
| Absent object | `6A82` | `6A80` (empty) or `6A82` (unknown) |
| Default key slot | `0x82` | `0x9D` |
| Reset | block PIN/PUK, `INS FB` | delete list (S7) |
| PIN-protected key marker | ADMIN DATA `5FFF00` | S6 |
| FIDO2 vendor ID | `0x1050` | `0x08e6` |
| LED blink | SELECT / UnpowerCard | S9 |

- The profile is a `DeviceFamily` enum with a per-family data table and
  two behavior modules; how it is detected, carried and used is phase
  2's architecture (S13).
- Detection order: YubiKey first (`F8`), then eToken.  A reader that
  matches no profile is ignored, as today.
- Detection must not cost tries or write anything: only SELECT and GET
  DATA-class commands.
- `DeviceInfo` gains the profile, displayed by `yb list-readers` and the
  picker ("YubiKey 5.7.1", "eToken Fusion v4.00").

### S2. Logical channels

- yb's transport gains logical channels: a command is sent with the CLA
  of its channel (channel 1: `CLA 01` for SELECT, `81` for the admin
  applet's commands; chaining sets bit `0x10` as on channel 0).
- Channel 1 opens implicitly with SELECT; yb doesn't send MANAGE CHANNEL
  and doesn't need to close it (the card session's end does).
- The PIV applet stays on channel 0 throughout: selecting the admin
  applet on channel 1 doesn't affect channel 0's security state (tested:
  management key authentication survives it).
- GET RESPONSE after `61xx` is sent on the command's channel
  (`01 C0` on channel 1); `transmit_check` hardcodes `00 C0` today
  (`transport.rs:115`).
- Read-only commands, for the one-writer rule, snapshots and the
  disposition at close (specs 0048, 0049): `READ_ONLY_INS`
  (`transport.rs:146`) matches on INS alone, so the admin applet's `CB`
  commands already count.  `81 26` (PIN-refusal reason, S8) doesn't: the
  list gains it, matched on CLA `81` and INS `26` together (INS `26` has
  no other use in yb), so asking why a PIN was refused doesn't reset the
  card at close.

### S2b. Coexistence with SAC

From the static analysis of SAC 10.9 (claude-ida; `gemkey-guide.md`
§12), partly confirmed at runtime (2026-12-19: SAC 10.9 for Linux in a
container, `pkcs11-tool` listing and one login on a token; SAC's traces
show connect, transactions, disconnect, no reconnect or reset, reads
only, and a PIN logout after the session; lock files
`/tmp/eToken.lock/<reader name>.lock`; one cache file per token in
`/var/tmp/eToken.cache/`; the token was unchanged afterwards; SAC labels
the token with its printed serial, "IDPrime PIV #433RFL61"):

- SAC's libraries, inside each PKCS#11 client, connect **shared** and
  stay connected; each operation takes a file lock
  (`/tmp/eToken.lock/<reader name>.lock`) and a PC/SC transaction.  `SACSrv`
  itself makes no PC/SC calls (a socket server for cache markers).
- yb already connects shared and holds a transaction for its whole
  session (`piv/session/transport.rs:33`, `:208`), which serializes with
  SAC.  The eToken's `start_flash` (S9) also connects shared, with a
  transaction (YubiKey's uses exclusive mode, which would fail while a
  SAC client holds the token).
- The token's security state is card-wide: SAC's logout, its PIN
  "logout" (`00 20 FF 80`) or a reset can drop yb's PIN or management-key
  rights between yb's sessions.  yb re-authenticates in each session (as
  today) and handles `SCARD_W_RESET_CARD` (as today).
- The other way round: yb resets the card when it closes a session in
  which it used the PIN or the management key (`PcscSession`'s
  `secured`, `transport.rs`).  That also drops a SAC tool's PIN login,
  which may then ask the user for the PIN again; expected, harmless.
- Logical channels keep SAC's mapping: channel 0 = PIV, 1 = admin
  applet, 2 = issuer domain.
- SAC caches object and key state, in each process and in
  `/var/tmp/eToken.cache/`, and detects changes by a marker: by default
  an MD5 over CHUID and the certificate and key-history objects.  yb's
  writes to its store, PRINTED and key containers don't change it, and
  SAC doesn't use those objects either.  yb writes no certificate on an
  eToken (S11), so SAC never lists yb's key: a stale SAC cache can't
  mislead about it.
- **Management key rotation:** a SAC process logged in with the old key
  would spend a 9B try on its next admin operation.  yb's
  `rotate-management-key` and `format` on an eToken **always** warn the
  user to close SAC's tools first, before changing the key (yb doesn't
  try to detect SAC).
- SAC never reads or writes `5FFF20`–`5FFF33`, `5FFF40`–`5FFF44` or
  PRINTED (no constant for them in its code, on any platform).
- Windows: the installer registers the token's ATR twice, for
  Microsoft's inbox PIV minidriver (`msclmd.dll`, read-only for PIV
  cards: it reads CHUID, certificates and discovery) and for SAC's own
  CSP/KSP (the same PIV engine as on Linux).  Neither holds the reader
  exclusively (inferred).  Windows identifies the card by its CHUID, so
  two tokens carrying SAC's fixed CHUID template may be confused by
  Windows' smart-card cache (not yb's concern: yb leaves the CHUID alone).
- macOS: SAC's CryptoTokenKit extensions are a read-only keychain view
  over SAC's PKCS#11 library; Apple's built-in PIV token driver may also
  claim the token.  Both read on insertion; neither writes.
- SAC's reset omits the 9E key (`FF900E`) on all three platforms (S7):
  to report to Thales.

### S3. FIDO2 pairing

- Accept vendor IDs `0x1050` and `0x08e6`.
- Pair a FIDO2 device with a PIV reader by serial where the family allows
  it.  eToken: by **USB serial number** (tested with two tokens): the
  PC/SC reader name contains it ("SafeNet eToken Fusion
  (130017000BH0S 37K) 00 00"), and the FIDO2 hidraw device's USB parent
  carries the same `serial` in sysfs (one USB device, two interfaces).
  On platforms where it can't be read, when exactly one FIDO2 device and
  one PIV reader of the same family are present, pair them; otherwise
  fail with an error asking to unplug the other tokens of that family.
- The eToken's `alwaysUv` (every assertion needs the FIDO2 PIN) and
  minimum PIN length 6 fit yb's post-quantum flow (it already uses the
  PIN for `hmac-secret`); a FIDO2 PIN must be set first, as on a
  YubiKey.  Our two tokens differ (USB-A: `alwaysUv`, minimum 6; USB-C:
  Thales's defaults, `alwaysUv` off, minimum 4); yb works with both.
- Managed (Enterprise) tokens, whose FIDO2 administrator can restrict
  services, PIN rules and reset (decided): no special path.  When a
  FIDO2 operation is refused, yb's error names the likely cause ("this
  key's administrator may not allow yb", "a PIN change is required").
- Post-quantum descriptor: `MGMT_ALGO` records AES-128 and
  `MGMT_WRAPPED` holds its 16 bytes (the field's length already varies
  with the algorithm); no format change.

### S4. Management key

- eToken: algorithm from metadata `FF840B`; authentication with the
  **challenge flow only** (decided: SAC never uses the witness flow; it's
  untested on the token and a failure costs a try); default key AES-128.
- Ending authentication: re-select the PIV applet or reset the card.
  Never imitate SAC's "logout" (a deliberately malformed GENERAL
  AUTHENTICATE, which may cost a try).
- Rotation (`yb rotate-management-key`, `yb format`) uses PUT DATA
  `FF840B` with a new key of the same algorithm and length.
- Every failed authentication costs one of 16 tries, and a success
  resets the counter (tested).  A management key blocked after 16
  failures can only be recovered through Thales's "Reinit" (SAC SDK,
  with Thales's or an administrator's keys); the token can't be reset by
  its owner the way a YubiKey can.  Hence the resolver and the guard
  below.
- **Guard:** yb reads the remaining tries (`FF840B`, tag `9B`, no try
  spent) before every authentication and refuses to try when 3 or fewer
  remain (the same threshold as the FIDO2 PIN, invariant 0017), saying
  why, unless `--allow-low-management-key-attempts` is given (a global
  option, like `--allow-low-pin-attempts`): a user who knows the right
  key can then authenticate, which resets the counter.
- **Resolver on an eToken** (`Context::resolve_management_key`,
  `context.rs:454`; today: `YB_MANAGEMENT_KEY`, else PRINTED `89`, then
  `8A`, then the factory default, each tried in turn):
  1. `YB_MANAGEMENT_KEY` if set: tried alone; on failure, stop (as
     today).
  2. Else, if PRINTED holds a key record (S6): tag `89`; if refused,
     tag `8A` (the previous key, present only after an interrupted
     switch, invariant 0009).  `8A` costs at most one try, which its
     success regains; the guard applies before each.
  3. Else the factory default, **only when `FF840B` shows all tries
     left** (16/16): a failure then costs one try, and the default isn't
     tried again until a success restores the counter, so the default
     costs at most one try in the token's life between two successful
     authentications.  This covers non-guided `yb format`,
     `rotate-management-key` and self-test right after its own reset
     (S7) on a fresh token, which find the key this way today.
  4. Else stop with today's error ("set YB_MANAGEMENT_KEY").  yb has no
     prompt for the management key (S6's "not protected" case gives the
     same error).
- Each candidate is tried at most once per command, and a refusal from
  a candidate yb didn't pick by itself (`YB_MANAGEMENT_KEY`, a
  post-quantum store's unwrapped key) ends the command.  In a
  post-quantum command (invariant 0015), a rejected key costs one try
  per command; the error says so and shows the tries left, and the
  guard stops it at 3.
- The PUK's retry counter can't be changed, and a blocked PUK needs
  Thales's challenge-response unlock (SAC documentation).
- `yb management-key` (post-quantum stores) is unchanged.

### S5. Store objects on an eToken

- Object base, count and maximum size become properties of the profile,
  not constants (S13.5): YubiKey `0x5F0000`, up to 32, up to 3,063 bytes
  (unchanged).
- **Absent objects:** the eToken session maps `6A80` from GET DATA on a
  store object to the same "absent" outcome as `6A82` (one place, below
  `is_absent` and `try_get_data_size`, so the store, `fsck` and the
  report need no family test).  A YubiKey's `6A80` keeps its meaning
  (an error).
- **Refused and interrupted writes:** an object whose PUT DATA was
  refused (`6A84`) or interrupted is empty afterwards (measured, "What we
  know"), as yb already assumes on a YubiKey (spec 0038): it reads as
  absent and is rewritten.  The write path never overwrites the only
  copy of a blob (invariant 0001), so nothing is lost.
- eToken base and count (decided for now): **`0x5FFF20`–`0x5FFF33`** (20
  objects, tested).  The user is asking CDI whether these are free for
  applications or whether Thales would rather provision `0x5F0000`…
  (open question 1); the profile keeps the range configurable.
- The chosen objects must be readable without the PIN (spec 0044:
  unencrypted blobs readable without any PIN), so `5FC103`, `5FC108` and
  `5FC109` are excluded.
- Object size: eToken maximum 32,763 bytes.  The store format already
  takes an object's size from its length and stores blob sizes on 24
  bits, so larger objects need no format change, only:
  - `OBJECT_MAX_SIZE` becomes the profile's maximum (parsing at
    `store/mod.rs:74`, capacity at `:274`; the other users:
    `fsck.rs:210`, `report.rs:84`, `orchestrator/post_quantum.rs:449`);
  - `piv/tlv.rs:34` keeps its `unreachable!` for lengths above `0xFFFF`
    (32,763 is below), and its stale "3,052" comment is fixed;
  - `guided.rs:425`'s "~3 KB each" names the profile's size;
  - `docs/YBLOB_FORMAT.md` states the limit per device family.
- Count and size of a new eToken store (decided): **every object
  available** (20 in `5FFF20`–`5FFF33`, or what Thales provisions), and
  chunks up to the profile's maximum (32,763 bytes).  yb writes objects
  at the exact size of their content (an empty one is 9 bytes), so this
  reserves nothing: the token's free memory bounds the total.  The count
  bounds the number of blobs (one object at least per blob).
- Per-kind limits are explicit in the profile (S13.5), not derived:
  `legacy_max` (YubiKey 32, eToken 20) and `pq_max_chunks` (YubiKey 32,
  eToken 19: spec 0028's layout puts the descriptor in object 0 and
  chunks from object 1).  They are also the default counts of
  `yb format` and the guided flow (today `DEFAULT_OBJECT_COUNT` = 32,
  `format.rs:165`, `format_pq.rs:102`, `guided.rs:430`), which offer
  and check 1 to the limit (today 1–32, `format.rs:166`,
  `format_pq.rs:103`, `guided.rs:437`).
- **Memory check (eToken):** before its first write, `yb store` reads
  the free memory (`DF39`, outside any operation) and refuses, writing
  nothing (exit status 3, as for a full store), when the new copies of
  the blobs (with their trailers, the old copies still in place) plus a
  margin of **1,024 bytes** exceed it, old copies still counted as
  occupied (see "Memory after rewrites").  The margin covers the
  transient and one-time allocations measured on the token (up to 316
  bytes, see "What we know").  Invariant 0004 is extended: on a family that reports
  its free memory, card memory is counted.  A YubiKey keeps today's
  behavior (memory not counted).
- No change to either store format or magic number (both registered in
  `file(1)`'s database): no new field, no borrowed bit.
- `yb fsck --nvm` and the report on an eToken: free memory from `DF39`,
  objects and sizes from `DF34` and metadata, instead of the NVM scan.
- Existing YubiKey stores are read and written exactly as today.

### S6. PIN-protected management key

- The eToken's PRINTED (`5FC109`) is writable with the management key
  and unreadable without the PIN (tested), so the YubiKey scheme works:
  the random management key is stored in PRINTED, in ykman's format.
- Marker (decided): ADMIN DATA doesn't exist on the eToken, and yb adds
  nothing to its store formats.  yb reads PRINTED's metadata (internal
  tag `FFF309`), which needs neither PIN nor management key (tested):
  - `8A` = `03`: PRINTED is empty → not protected (management key
    resolved as in S4: `YB_MANAGEMENT_KEY`, else the factory default
    under S4's condition);
  - `8A` = `05` and `81` = the size of a management-key record for the
    key's algorithm (`88 L {89 n <key> [8A n <previous key>]}`: 4 + n or
    6 + 2n bytes; AES-128: 20 or 38, tested) → probably protected: yb asks
    for the PIN, reads PRINTED and confirms by decoding the key;
  - `8A` = `05` with another size → something else wrote PRINTED
    (e.g. a card-management system's printed information): not
    protected, with a warning; yb never overwrites it without asking.
- `ProtectionState` (S13.4), family-neutral, maps onto today's
  `ProtectionMode` (`auxiliaries.rs:238`):
  - eToken PRINTED empty → `None`;
  - eToken PRINTED holding a key record (by size; confirmed on use) →
    `Standard`;
  - eToken PRINTED holding something else → `None`, plus a
    `foreign_printed` flag for the warning;
  - `LegacyOrPukBlocked`, `Derived` and `Invalid` come from ADMIN DATA
    flags and salt, so they never occur on an eToken.
- **ADMIN DATA writes are skipped on an eToken:** `--protect`, rotation
  and the repairs (`admin_data_with_stored_key`, `auxiliaries.rs:378`,
  `Repairs::flags`, `context.rs`) write `0x5FFF00` only on a family
  that has it (a profile flag); on an eToken they write PRINTED only.
  The `flags` repair never applies there.
- **Where the warning shows:** `probe_card` runs for every command,
  completion included, so it only records the state.  The warning about
  a foreign PRINTED is printed by the commands that need the management
  key (`format`, `store`, `remove`, `rotate-management-key`, the
  reset), by `yb fsck` and by the report; never during completion or a
  read-only command that needs no key.

### S6b. Post-quantum stores on an eToken

A post-quantum store's management key is wrapped in its descriptor and
unwrapped through FIDO2 (spec 0028); PRINTED isn't involved after
format.  On an eToken:

- `yb format --post-quantum` refuses the eToken's factory default key
  (`0102…08` × 2, AES-128), as it refuses the YubiKey's (spec 0028): the
  user changes the key first, with yb (PUT DATA `FF840B`, S4) or with
  SAC ("Administrator Password").
- It reads the key's algorithm from metadata `FF840B` instead of `F7`,
  and checks the key with the challenge flow (S4).
- It offers to read a management key kept in PRINTED (S6's detection)
  instead of asking for it, as on a YubiKey.
- `yb management-key set`, after the user changes the key with another
  tool: its messages and documentation name SAC or yb, not ykman, on an
  eToken.

### S7. Reset

- **Signature:** `reset_piv(&self, reader, credentials: &ResetCredentials)`
  with `ResetCredentials { management_key: Option<Zeroizing<String>>,
  puk: Option<Zeroizing<String>> }`.  A YubiKey ignores them (block,
  then `INS FB`, as today); an eToken requires both and fails before
  sending anything when one is missing.  The trait's default
  (`piv/mod.rs:222`, blocking PIN and PUK with wrong values, then
  `reset_blocked_piv`) is **unreachable for an eToken**: the eToken
  path overrides `reset_piv`, and `reset_blocked_piv` refuses on an
  eToken without sending anything.  A regression test checks that no
  VERIFY with a wrong value reaches a virtual eToken during a reset.
- eToken reset, in this order (each step fails before the next; the
  first two change nothing on failure but a spent try):
  1. Authenticate with the management key (S4's guard applies).
  2. **Check the PUK first:** RESET RETRY COUNTER (`00 2C 00 80`, PUK ‖
     default PIN `123456`) sets the PIN back to its default and proves
     the PUK.  A wrong PUK costs one try and leaves the token unchanged;
     the error shows the PUK's tries left.  Then CHANGE REFERENCE DATA
     sets the PUK to `12345678` (skipped when the PUK given is already
     it).
  3. Data objects: list them with `DF34`, read each one's metadata
     (`84` real tag, `8A` state), and clear (PUT DATA `53 00` on the real
     tag) every object in state `05` that is a standard container
     (`5FC101`–`5FC123`) other than the CHUID (`5FC102`, internal
     `FFF302`: yb leaves it alone) and PRINTED (step 5), or one of yb's
     store objects.  Thales's vendor objects outside the store range
     (`5FFF01`–`5FFF14` with the label `5FFF12` and serial `5FFF13`,
     `5FFF40`–`5FFF44`, `5FFF9A`–`5FFF9E`) are left alone.  Unlike SAC's
     fixed list, this also clears what SAC omits (e.g. the 9E
     certificate, `FFF301`).
  4. Keys: list the containers with `DF35` and delete (PUT DATA `7F48 00`,
     then `7F49 00`) each PIV key slot in state `05`: `FF900A`, `FF900C`,
     `FF900D`, **`FF900E`**, `FF9010`–`FF9023`.  Never `FF9004`,
     `FF840B` or `FF840E` (not PIV key slots).
  5. Set the management key back to the factory default (PUT DATA
     `FF840B`, AES-128 `0102…08` × 2).  The token only accepts a key of
     the current algorithm and length (S4): if the current key isn't
     AES-128 (set by another tool), yb keeps it and says so.
  6. Clear PRINTED (`5FC109`) **after** step 5, never before: it may
     hold the only copy of the current key (S6, invariant 0009).
- An interrupted reset is completed by running it again: after step 2
  the PUK is the default (`YB_PUK=12345678`), and steps 3–6 skip what is
  already empty or default.
- So that, as on a YubiKey, a reset leaves factory state: no key, no
  standard object but the CHUID, the token's own objects untouched,
  default PIN, PUK and management key.
- Tested: deleting a 9D key makes the slot refuse ECDH (`6A86`);
  deleting the empty 9E container is accepted; RESET RETRY COUNTER
  (`00 2C 00 80`, PUK ‖ new PIN) sets the PIN.
- It needs the management key and the PUK; with a lost management key,
  yb can't reset an eToken (reported clearly; non-goal).
- Only `yb self-test` resets the PIV application today
  (`yb/src/cli/self_test.rs:310`, `:440`).  On an eToken it needs the
  PUK, and yb can't tell whether the PUK is still the default without
  trying it (S8; open question 4, for Thales).  So, before any change,
  self-test on an eToken takes the PUK from a new `YB_PUK` environment
  variable (read like `YB_MANAGEMENT_KEY`), or else asks the user to
  confirm that the PUK is the factory default (`12345678`), saying that
  a wrong confirmation costs one of the PUK's 5 tries.  Without either,
  it stops before touching the token.  The management key is resolved
  as for any write.
- After a reset, every key slot must fail a GENERAL AUTHENTICATE.

### S8. Default credentials

The eToken can't tell whether a credential is still the factory default,
and checking costs a try when it isn't.

- **Management key:** yb tries the default key only when `FF840B` shows
  all tries left (S4's resolver, step 3); a failure costs one try,
  regained at the next successful authentication (tested), and the
  default isn't tried again until then.
- **PIN and PUK:** yb never tries the defaults by itself.  Guided
  `yb format` asks the user whether the PIN and PUK were changed, and
  offers to change them (CHANGE REFERENCE DATA needs the current value
  anyway, so a wrong answer costs one try, shown before asking).
- `yb fsck` and the report show "unknown" for default status on an
  eToken, with the remaining tries from metadata.
- **Unknown is not default** for the policy: `DefaultCredentials`
  (`auxiliaries.rs:181`) becomes three `Option<bool>` (from
  `CredentialStatus`, S13.4), and `default_policy` (`policy.rs`) refuses
  `yb store` only on a known factory PIN or PUK.  On an eToken,
  `yb store` therefore writes without `--allow-defaults`; invariant 0010
  gains this limit ("only where the device reports default status"),
  and guided `yb format` (above) is where the eToken's credentials get
  changed.
- **No automatic factory PIN:** `initial_pin` (`context.rs:743`) fills
  in the factory PIN only when the PIN is known to be the default; on an
  eToken it never does, and yb asks for the PIN as for a changed one.
- New PINs and PUKs must follow the token's policy (metadata `91` of
  `FF8180` and `FF8181`): on the stock token, the PIN is 6–8 digits and
  the PUK **exactly 8 characters**, any characters.  yb reads the policy
  and checks a new value before sending it (guided `yb format` changes
  both), so a policy refusal never costs a try.  If the token still
  refuses a new PIN (`6A80`, which costs no try: tested), yb asks why
  with `81 26 00 00 00` on the admin applet (no authentication; tested:
  a PIN of letters gives `03`): one byte, `01` too short, `02` too long, `03` characters,
  `04` mandatory character set, `05`/`06` complexity, `07` adjacent
  repeats, `08` history, `09` sequence, `0A` number of adjacent
  characters, `0B` try limit; and says so in its error message.

### S9. Touch and LED

- The eToken has two LEDs: the connector LED (steady when idle, flickers
  with PIV traffic, dips at a chip reset) and the touch LED at the tip
  (blinks when FIDO2 waits for a touch).  SAC controls neither.
- FIDO2 touches (post-quantum stores) need nothing from yb: the touch
  LED blinks by itself (tested).
- Identifying a token (picker, self-test confirmation) uses the
  connector LED.  A stream of cheap read-only commands makes it blink
  visibly (tested:
  GET DATA on an empty object every 50 ms, and every 250 ms).  That's the
  eToken's `start_flash` (used by the picker and the self-test's
  confirmation): GET DATA on an empty object every **250 ms** (it reads
  better than 50 ms), until stopped.
- FIDO2 touch prompts (`on_touch`) are unchanged.

### S10. Commands, libraries and naming

- `yb list-readers`, the picker: family, serial, version, label
  (`5FFF12`).  The eToken's serial is the printed one (`5FFF13`); the
  USB serial is internal (pairing only).
- If `5FFF13` is absent, empty or not printable ASCII, the eToken's
  serial is its USB serial (from the reader name), and `list-readers`
  says so.  `5FFF13` may be writable with the management key, so it
  isn't guaranteed unique: when two connected devices show the same
  serial, `yb list-readers` marks both, and selecting by that serial
  (`--serial`, `yb select`, libyubiblob) fails with an error naming the
  readers, instead of picking one (invariant 0007: commands act only on
  the selected device).
- **Serials become strings** (decided): a YubiKey's serial is its
  decimal number as text ("32283437"), an eToken's the printed `5FFF13`
  ("433RFL61").
  - yb-core: `DeviceInfo::serial`, `ContextOptions::serial`, the report
    (`report.rs:167`), FIDO2 pairing (`fido2/pairing.rs:48`) and the
    emulated and virtual PIVs take a `String`.
  - CLI: `--serial`/`-s` (`yb/src/lib.rs:24`) takes any text; a YubiKey
    serial given as a number works as before.  Completion
    (`complete.rs`), `yb select`, `yb list-readers`, the picker and the
    confirmations (`format.rs`, `format_pq.rs`, `guided.rs`,
    `self_test.rs`) print it as text.  Matching is exact (no case or
    space folding).
  - libyubiblob (spec 0039) **0.6.0**, a breaking release (a 0.x minor):
    `Device` gains `char *serial_text` (freed with the list); its
    `uint32_t serial` stays, set for YubiKeys and 0 for other families;
    new `yubiblob_open_serial(const char *serial, uint32_t flags,
    Session **)` (NULL: the only device connected); `yubiblob_open(uint32_t,
    …)` stays, for YubiKeys.  Adding a field changes `Device`'s size, and
    `yubiblob_list_devices` returns an array of them: hence 0.6.0, not
    0.5.x, and `YUBIBLOB_ABI_VERSION` (`yubiblob/src/lib.rs:48`, spec
    0039 G7) goes from 1 to 2, so a client built for 1 refuses the new
    library.  KeePassYB moves to 0.6 and uses `serial_text`.
- `yb self-test`: runs on an eToken; its destructive confirmation uses
  S9's blink or the serial.
- KeePassYB: `yubikey:` locations keep their name (compatibility) and
  work with an eToken; the dialogs say "security key" where the device
  may be either.
- yb's messages, man pages and documentation say "YubiKey" only where
  the statement is YubiKey-specific, and "security key" (or the family)
  otherwise.
- Installation documentation (README, crate READMEs): on Linux, the
  eToken's FIDO2 interface needs a udev rule, since libfido2's rules
  don't list Thales's vendor ID (`08e6:34d2`).  The docs give the rule
  (tested on the VM):
  `KERNEL=="hidraw*", SUBSYSTEM=="hidraw", ATTRS{idVendor}=="08e6",
  ATTRS{idProduct}=="34d2", TAG+="uaccess", GROUP="plugdev", MODE="0660"`,
  its NixOS form (`services.udev.extraRules`), and note that the CCID
  driver must be 1.5.1 or later.

### S11. Key slot and key generation

- eToken default slot `0x9D` (Key Management, the standard ECDH slot).
  `yb format -k` refuses a slot where the eToken can't generate a key
  (retired slots, 9E) when `--generate` is given; without `--generate`,
  an existing key there is used as today.
- Curve P-256, as today (P-384: non-goal, but tested on the eToken).
- eToken generation loads the curve's six domain parameters into the
  slot's key container (9D: `FF900D`) before GENERATE, every time (as
  SAC does); ECDH and signing are unchanged (standard GENERAL
  AUTHENTICATE, after VERIFY PIN).
- **Certificate (decided): on an eToken, yb writes no
  certificate for its key.**  On a YubiKey, yb keeps writing its
  self-signed certificate (`CN=YBLOB ECCP256`), as today: PIV has no
  standard command to read a public key back, so the certificate is
  where yb finds it.
  - On an eToken, the key container returns the public key at any time,
    without PIN or management key (tested):
    `00 CB 3F FF 05 5C 03 FF 90 0D 00` → `7F49 {86 <point>}`.  yb reads it
    there to encrypt blobs.
  - Every reader of yb's public key goes through
    `PivBackend::read_public_key` (S13.4): `Context::get_public_key`
    and the six direct certificate readers (`orchestrator/mod.rs:464`,
    `fsck.rs:131`, `list.rs:55`, `fetch.rs:99`,
    `yubiblob/src/lib.rs:565`, `report.rs:534`).
  - `check_slot_key` (`context.rs:675`; `yb fsck --check-key`, `format`,
    `store`) signs a random digest with the slot's key and verifies it
    against `read_public_key`.  On an eToken that public key comes from
    the key itself, so the check proves the key works and is P-256, and
    `NoCertificate` becomes `NoKey` (the slot is empty: metadata `8A` =
    `03`), handled as `NoCertificate` is today (`format.rs:411`,
    `guided.rs:351`, `store.rs:124`, `report.rs:246`).
  - Invariant 0008 is restated family-neutrally: "a key that does not
    match the public key yb encrypts for" (the certificate's on a
    YubiKey, the container's on an eToken, where a mismatch can't
    occur).
  - The report's slot lines read each key's metadata with Yubico's GET
    METADATA (`00 F7 00 <slot> 00`, `piv/mgmt.rs:23`); on an eToken they
    come from the key container's metadata (`8A` state, `80` algorithm),
    and the yb slot line shows "key (no certificate)" instead of the
    certificate.
  - Why: SAC's PKCS#11 library exposes a PIV private key to applications
    only when its certificate container holds a real certificate
    (claude-ida, `gemkey-guide.md` §12.6).  Without a certificate, yb's
    key stays out of the certificate pickers of browsers, VPN clients,
    Windows and Outlook, where the same token's login and VPN
    certificates live.
  - The certificate container (9D: `5FC10B`) is left untouched; if it
    holds something, yb doesn't overwrite or delete it.
- A rejected GENERATE leaves the container in state `04`; yb deletes the
  key (`7F48`, `7F49`) before retrying, which brings it back to `03`.

### S12. Tests

- Tier 1: a **virtual eToken at the APDU level** (S13.7), under
  `PcscSession`, so the tests run yb's real eToken code (channels,
  `admin.rs`, challenge flow, PUT DATA `FF840B`, curve parameters, the
  reset), not a model of it.  It answers: `6D00` for
  `F7`/`F8`/`FD`/`FB`/`FF`; the admin applet on channel 1 (`DF30`,
  `DF34`, `DF35`, `DF39`, `4D` metadata incl. tries and PIN policy,
  `81 26`); challenge authentication with the AES-128 default and a
  16-try counter; objects up to 32,763 bytes, `6A80` when empty, and
  `6A84` beyond a memory budget; PRINTED PIN-protected; key generation
  only in 9A/9C/9D, after curve parameters; the public key from the key
  container; `7F48`/`7F49` deletion; PIN/PUK with policy and tries;
  chaining and `61xx`.  The store, protection, orchestrator and CLI test
  suites run against it as well as the virtual YubiKey.
- Tier-1 post-quantum tests on an eToken: the FIDO2 emulator
  (`open_emulator(serial: u32)`) takes the selected `DeviceInfo` (string
  serial, USB serial, family) and reports the family's vendor ID
  (`0x08e6`), so pairing by USB serial (S13.6) is exercised too.
- Hardware: `#[ignore]` tests on a real eToken (format, store, fetch,
  fsck, protect, rotate, reset, post-quantum), run by hand on the
  designated test token: the USB-A eToken Fusion NFC PIV Enterprise,
  serial `433RFL61` (USB serial `130017000BH0S 37K`).  The tests check
  the serial and refuse any other eToken; the USB-C token stays a
  reference.

### S13. Architecture (phase 2)

How yb's code makes room for a second token family.  Today every
device-specific choice assumes a YubiKey (constants, `F7`, `INS FF`),
but the code already has the seams: APDUs are built only in
`PcscSession`'s modules (`piv/session/`), devices are discovered only in
`HardwarePiv::list_devices` (`piv/hardware.rs:131`), device facts are
gathered once per command in `Context::probe_card` (`context.rs:729`)
and `CardReport::build` (`report.rs:190`), and the PIV and FIDO2 sides
meet only in `Context::post_quantum_session` (`context.rs:374`).

#### S13.1 `DeviceFamily`: an enum

```rust
pub enum DeviceFamily { YubiKey, ETokenFusion }
```

- An enum, not a trait: the set is closed (a third family is a
  deliberate change to yb), the differences are mostly data, and a
  `match` makes the compiler list every place a new family must handle.
  A trait would add `dyn` indirection for two implementations and
  spread one family's behavior across trait impls and call sites.
- **Data** goes in a per-family table, `DeviceFamily::profile() ->
  &'static FamilyProfile`: object layout (base, maximum count, maximum
  object size), default management key and algorithm, default key slot,
  slots where keys can be generated, FIDO2 vendor IDs, display name, and
  whether the family needs a certificate for its key (S11).
- **Behavior** goes in two modules, `piv/family/yubikey.rs` and
  `piv/family/etoken.rs`, one function per operation that differs; the
  session's code matches on the family and calls them.  The YubiKey
  module is today's code, moved, not rewritten.

#### S13.2 Detection and how the family travels

- Detected once, in `list_devices`, on the short discovery connection
  (after SELECT PIV): GET SERIAL `F8` answers → YubiKey; otherwise the
  admin applet on channel 1 answers `DF30` → eToken Fusion; otherwise the
  reader is ignored, as today.  Only SELECT and GET DATA-class commands
  (S1).
- `DeviceInfo` (`piv/mod.rs:41`) becomes `{ family, serial: String,
  version, reader, usb_serial: Option<String> }` (S10's string serial;
  `usb_serial` from the reader name, for FIDO2 pairing, S3).
- `HardwarePiv` remembers each reader's family from discovery and opens
  every `PcscSession` with it (`PcscSession::open(reader, family)`);
  a reader never listed is detected on first use.
- `Context` keeps the `DeviceInfo` it selected (instead of separate
  `serial` and `firmware` fields), so every layer above can ask for the
  family.

#### S13.3 The session: where APDUs differ

`PcscSession` keeps its modules; each function that differs dispatches
on `self.family`:

| Session function | YubiKey | eToken (`family/etoken.rs`) |
|---|---|---|
| `management_key_algorithm` (`auth.rs:62`) | `F7 9B` | metadata `FF840B` |
| `authenticate_management_key` (`auth.rs:100`) | witness, mutual | challenge (S4), after checking tries (S4) |
| `set_management_key` (`hardware.rs:260`) | `INS FF` | PUT DATA `FF840B` |
| `generate_key` (`crypto.rs:68`) | GENERATE | curve parameters, then GENERATE (S11) |
| `read_public_key` (new) | — (certificate, above) | GET DATA on the key container (S11) |
| `credential_status` (new) | `F7 80/81/9B` | metadata `FF8180/81`, `FF840B` |
| `object_state` (new) | GET DATA size | metadata `8A`/`81` |
| `free_memory` (new) | — (NVM scan, above) | admin `DF39` |
| `reset_piv` / `reset_blocked_piv` (`mod.rs:222`, `hardware.rs:178`) | block, `INS FB` | PUK first, then `DF34`/`DF35` enumeration (S7) |
| flash (`hardware.rs:379`) | SELECT/UnpowerCard, exclusive | GET DATA every 250 ms, shared (S9, S2b) |

- A new `piv/session/admin.rs` holds the eToken admin applet's commands
  (channel 1: SELECT, `DF30`, `DF34`, `DF35`, `DF39`, `4D` metadata,
  `81 26`); the transport gains the channel's CLA, GET RESPONSE on the
  command's channel, and `81 26` in the read-only list (S2).
- **Transport trait:** `PcscSession` sends APDUs through a
  `CardTransport` (`transmit(&mut self, apdu) -> Result<Vec<u8>>`, and
  `close(reset: bool)` for the disposition) instead of holding a
  `pcsc::Card` (`transport.rs:17`).  The production implementation wraps
  `pcsc::Card` (connection, transaction, reset handling as today); the
  virtual eToken (S13.7) is the other.  Nothing above the trait changes.

#### S13.4 The backend: a few family-neutral methods

`PivBackend` (`piv/mod.rs:74`) gains methods whose meaning doesn't
depend on the family, so that `Context`, the store, the orchestrator and
the report never match on it:

- `read_public_key(reader, slot) -> Result<Vec<u8>>`: the default reads
  and parses the certificate (today's `Context::get_public_key`,
  `context.rs:711`); the eToken reads the key container.
- `credential_status(reader) -> CredentialStatus { pin, puk, mgmt }`,
  each with `tries: Option<(left, maximum)>` and `is_default:
  Option<bool>`: a YubiKey gives PIN/PUK tries and every is-default
  flag but no tries for its management key (it has no retry counter);
  an eToken gives every try counter and no is-default flag (S8).  It
  replaces the direct `F7` calls in `auxiliaries.rs:197` and
  `report.rs:190`.
- `protection_state(reader) -> ProtectionState` (ADMIN DATA on a
  YubiKey, PRINTED's metadata on an eToken, S6), replacing
  `detect_protection_mode` (`auxiliaries.rs:353`).
- `memory(reader) -> Option<MemoryReport>` (free bytes and budget;
  YubiKey: today's scan, `nvm.rs`; eToken: `DF39`).
- `reset_piv` gets a new signature, `reset_piv(reader, &ResetCredentials)`
  (S7); its only caller, self-test (`self_test.rs:310`, `:440`), fills
  it from the resolved management key and `YB_PUK` (or the confirmed
  default).
- The other existing hooks (`management_key_algorithm`,
  `set_management_key`, `change_reference`, `start_flash`) keep their
  signatures and dispatch through the session.
- These methods are implemented in `HardwarePiv` (through the session)
  and in `VirtualPiv` (YubiKey semantics); the eToken has no
  `VirtualPiv` arm, since its tier-1 tests run `HardwarePiv` over the
  virtual eToken (S13.7).

#### S13.5 The store: a layout value

- `StoreLayout { base: u32, objects: u8, legacy_max: u8,
  pq_max_chunks: u8, max_object_size: usize }`, from the family's
  profile, replaces `OBJECT_ID_ZERO`, `LAST_YB_OBJECT_ID`,
  `OBJECT_MAX_SIZE` and `DEFAULT_OBJECT_COUNT` in `Store`, `nvm.rs`,
  the format commands, the guided flow and the other users listed in
  S5.  `objects` is the number of PIV objects in the range (YubiKey 33,
  `0x5F0000`–`0x5F0020`; eToken 20, `0x5FFF20`–`0x5FFF33`), for scans
  and `fsck`; `legacy_max` (32 / 20) and `pq_max_chunks` (32 / 19) are
  the per-kind limits and default counts (S5).  `Store` carries it next
  to its `reader` and `object_size`.  The YubiKey layout equals today's
  constants, so YubiKey stores are unchanged (no format change, S5).

#### S13.6 FIDO2 pairing

- `fido2/pairing.rs` takes the selected `DeviceInfo` instead of a u32
  serial: the vendor IDs come from the family's profile; the match is by
  serial through `YK_READ_CONFIG` (YubiKey) or by USB serial (eToken: the
  hidraw device's USB parent in sysfs on Linux, the platform's HID API
  elsewhere), with the single-candidate fallback (S3).

#### S13.7 The virtual eToken: below the session

- `VirtualPiv` (`piv/virtual_piv.rs`) implements `PivBackend`, above
  `PcscSession`, where the eToken code isn't (S13.3), so it stays the
  virtual **YubiKey**, unchanged.
- The virtual eToken is a new `piv/virtual_etoken.rs`: a `CardTransport`
  (S13.3) that parses APDUs and answers as the token does (S12's list),
  from a state struct (objects by internal and real tag, key containers
  with curve parameters, PIN/PUK/9B tries and policies, free memory, the
  channel-1 selection, the PIN and 9B security state, reset on close).
  `HardwarePiv` opens it instead of a PC/SC reader for a reader name it
  was given at construction, so tier-1 tests run the real
  `HardwarePiv`/`PcscSession` eToken code.
- Like the virtual YubiKey, it exists only in builds with the
  `test-fixture` feature (invariant 0012), and its state is kept in the
  fixture file (`family: etoken`), so the CLI tests can run yb against
  it across commands.  Faults (a refused `6A84`, a write cut midway, a
  lost reply) are injected at the APDU level, as the virtual YubiKey's
  are.
- The store, protection, orchestrator and CLI test suites run against
  both (parameterized), as S12 asks.

#### S13.8 Implementation order

Each step leaves the tests green on YubiKeys:

1. **Groundwork, no change in device behavior:** `DeviceFamily` and the
   YubiKey profile; `DeviceInfo` with family and string serial (CLI,
   completion, picker, libyubiblob 0.6.0 with ABI version 2: these
   change interfaces, not what yb does with a YubiKey); `StoreLayout`;
   `CardTransport` under `PcscSession`; `read_public_key`,
   `credential_status` (with `Option` default flags), `protection_state`,
   `memory` over today's YubiKey code; the new `reset_piv` signature;
   the YubiKey code moved into `family/yubikey.rs`.  KeePassYB's move to
   libyubiblob 0.6 is a separate change in its own repository.
2. **eToken PIV:** channels and `admin.rs`; detection; the `6A80`
   absent rule; management key (algorithm, challenge flow, change, the
   resolver and the guard, S4); metadata, free memory, public key read;
   key generation with curve parameters; the virtual eToken.  Test on
   the test token, before relying on them: the PIN-refusal reason
   (`81 26`, S8), and an object's state after a refused `6A84` write and
   after an interrupted chained write (S5); record the results in "What
   we know".
3. **eToken store and administration:** layout `5FFF20`–`5FFF33`;
   the memory check; protection from PRINTED's metadata; the reset
   (S7); default credentials and PIN/PUK policies; report, `fsck`,
   `--nvm`, `--check-key`.
4. **FIDO2:** pairing by USB serial; post-quantum format on an eToken
   (S6b).
5. **Surface:** "YubiKey" wording (CLI, man pages, docs, KeePassYB),
   the eToken's flash, the SAC warnings (S2b), hardware tests on a real
   eToken.

#### S13.9 Not changed

- The store formats and magic numbers; the orchestrator's write path
  and its invariants; the post-quantum protocol; the C API's existing
  calls for YubiKeys (S10).

## Invariants

- New, `docs/invariants/0022-a-reset-leaves-no-private-key.md`: **a
  reset leaves no private key on the token** (every PIV key slot fails
  GENERAL AUTHENTICATE afterwards), and a reset never blocks an eToken's
  PIN or PUK (S7).  Regression tests on the virtual eToken and on the
  virtual YubiKey.
- New, `docs/invariants/0023-no-try-is-spent-to-learn-a-default.md`:
  **yb never spends a PIN or PUK try to learn whether it's the
  default** (S8).  Regression test on the virtual eToken.
- New, `docs/invariants/0024-the-management-key-is-not-tried-with-few-attempts-left.md`:
  on a family whose management key has a retry counter, **yb reads the
  tries left before every authentication and doesn't try with 3 or
  fewer left** unless `--allow-low-management-key-attempts` is given,
  and tries the factory default only with all tries left (S4).
  Regression tests on the virtual eToken.
- Extended:
  - 0004 (a store refused for room writes nothing): on a family that
    reports its free memory, card memory is counted, with a 1,024-byte
    margin (S5);
  - 0008 (format never strands blobs): restated against "the public key
    yb encrypts for", certificate or key container (S11);
  - 0009 (the management key is never lost): on an eToken, the resolver
    keeps `89` → `8A`, ADMIN DATA is never written, and a reset clears
    PRINTED only after restoring the default key (S4, S6, S7);
  - 0010 (no secrets behind factory credentials): applies only where
    the device reports default status (S8).
  Each gains regression tests on the virtual eToken.
- Unchanged and extended to the eToken: 0001 (an interrupted write keeps
  the previous version), 0007 (commands act only on the selected
  device: duplicate serials refuse selection, S10), 0019 (unencrypted
  blobs readable without any PIN), 0020 (operations are serializable);
  the store tests on the virtual eToken are their regression tests
  there.

## Open questions

1. **Objects:** are `5FFF20`–`5FFF33` (used for now, S5) free for
   applications, or reserved?  Would Thales rather provision
   `0x5F0000`…?  The user asks CDI.  Static analysis of SAC 10.9 on
   Linux, Windows and macOS (PIV engines, PKCS#11, CSP/KSP, minidrivers,
   tools, CryptoTokenKit extensions): no Thales software references
   `5FFF20`–`5FFF33` or `5FFF40`–`5FFF44`; their purpose isn't
   documented (probably spares for customer profiles).
2. **Coexistence with SAC:** the static analysis is done and a first
   runtime test confirms it (S2b).  Still to do: decoding SAC's binary
   traces (share mode, dispositions), a test with SAC and yb working on
   the same token at once (once yb supports the eToken), and a
   discussion with Thales so that future SAC versions and yb stay
   compatible (object ranges, cache markers, the management key).
3. **FIDO2 reset on deployed tokens (for Thales):** the reset is
   allowed on our tokens shortly after power-up, with a touch (tested);
   can Thales's "Manage Reset" disable it on deployed Enterprise
   tokens?  It decides whether a FIDO2 PIN can ever be removed there.
4. **PIN and PUK default status (for Thales):** is there a way to learn
   whether the PIN or the PUK is still the factory default without
   spending a try (a metadata flag, a counter, a vendor command)?  yb's
   guided format (S8) and self-test's reset (S7) would use it; until
   then they rely on `YB_PUK` or the user's confirmation.

None blocks implementation: each has an interim decision.

Decided (no longer open): yb leaves the CHUID alone (S7, S2b); no
certificate for yb's key on an eToken (S11); the FIDO2 reset works
shortly after power-up (S3); free-memory drift is one-time allocations
(What we know, S5's margin); authentication with the challenge flow
(S4); the protection marker from PRINTED's metadata (S6); object count
and size (S5); managed FIDO2 tokens get no special path, only clear
errors (S3).

## References

- Specs 0022 (management key resolution), 0023 (guided format,
  PIN-protected management key), 0028 (post-quantum stores), 0039 (C
  API), 0044 (unencrypted blobs without the PIN), 0045 (report by
  application), 0046 (KeePassYB), 0048 (one writer at a time), 0049
  (snapshots).
- Invariants 0001, 0019, 0020.
- `docs/YBLOB_FORMAT.md`.
- `/mnt/experiment/idapro/work/docs/etoken-fusion/README.md` (measurements,
  public sources), `/mnt/experiment/idapro/work/notes/etoken-fusion-re-report.md`
  and `sac-10.9-idprime-piv.md` (SAC analysis).
- SAC 10.9 for Linux, release notes and user guide (Thales, 2024).
- FIPS 140-3 #5532 security policy (IDPrime PIV 4.0 FIDO on IDCore 3230).
- piv-go, SafeNet adapter: https://github.com/PeculiarVentures/piv-go
  (APDU traces; issue #26).
