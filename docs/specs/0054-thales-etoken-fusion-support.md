<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0054 — Thales eToken Fusion Support

**Status:** draft
**App:** yb-core, yb, yubiblob (C API), contrib/keepassxc
**Implemented in:** <!-- YYYY-MM-DD, fill after implementation -->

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
  enforced at `store/mod.rs:74` and `:274`, and `piv/tlv.rs:34`).
- **Key slot:** yb generates its key in slot `0x82`; the eToken
  generates keys only in 9A, 9C and 9D (retired slots accept imports
  only).
- **Reset** uses Yubico's `INS FB` after blocking PIN and PUK
  (`piv/hardware.rs:180`).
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
    stock token);
  - object lists: `81 CB DF 34 00` (data objects, internal tags
    `FFF3xx`), `81 CB DF 35 00` (key containers `FF90xx`, `FF840B`…);
  - metadata: `81 CB 3F FF 05 4D 03 <internal tag> 00` → template `E2`
    with `84` = real tag, `80` = maximum size, `8A` = state (`03` empty,
    `05` holds data, `04` deactivated; tested on PRINTED and key
    containers), `81` = size of the last write (exact while `8A` = `05`;
    unchanged by a clear, so meaningless when `8A` = `03`; tested); for
    `FF8180` (PIN), `FF8181` (PUK), `FF840B` (9B): `9A` = maximum tries,
    `9B` = remaining tries; `FF840B`'s `80` = key algorithm; `FF8180`'s
    `91` = PIN policy (minimum 6, maximum 8, **digits only**).  No tag
    says whether a credential is still the factory default.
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
  `fetch`, `list`, `remove`, `fsck` (with `--nvm`, `--seals`),
  `rotate-management-key`, `management-key`, `self-test`.  Same safety
  guarantees (invariant 0001: an interrupted write keeps the previous
  version; 0020: operations are serializable).
- Post-quantum stores work on an eToken Fusion (FIDO2 pairing with its
  PIV reader).
- yb's reset of an eToken Fusion removes every private key, 9E included.
- libyubiblob and KeePassYB work with an eToken Fusion.
- The YubiKey path is unchanged: same APDUs, same defaults, same store
  format, same tests.
- A virtual eToken (a Thales profile of the virtual PIV) runs in the
  tier-1 tests; hardware tests run on a real eToken when one is present.
- Every platform yb supports works with an eToken: Linux, macOS and
  Windows (legacy stores, as for YubiKeys on Windows today, spec 0043;
  post-quantum stores when spec 0041 lands).  Platform differences
  (CCID driver, how the USB serial is read for FIDO2 pairing, Windows'
  own smart-card stack and Thales's minidriver) are handled per
  platform.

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
| Store objects | `0x5F0000`… (≤ 32, ≤ 3,063 B) | S4 |
| Default key slot | `0x82` | `0x9D` |
| Reset | block PIN/PUK, `INS FB` | delete list (S7) |
| PIN-protected key marker | ADMIN DATA `5FFF00` | S6 |
| FIDO2 vendor ID | `0x1050` | `0x08e6` |
| LED blink | SELECT / UnpowerCard | S9 |

- The profile is an internal type of yb-core (a trait or an enum, chosen
  at implementation); `PivBackend`'s existing hooks
  (`management_key_algorithm`, `set_management_key`, `object_size`,
  `reset_piv`, `start_flash`, …) dispatch to it.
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
- The admin applet's `CB` commands are read-only for the one-writer rule
  and snapshots (`transport.rs:146`, specs 0048, 0049).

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
  (`/tmp/eToken.lock/<slot>.lock`) and a PC/SC transaction.  `SACSrv`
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
  `rotate-management-key` and `format` on an eToken warn the user to
  close SAC's tools first.
- SAC never reads or writes `5FFF20`–`5FFF33`, `5FFF40`–`5FFF44` or
  PRINTED (no constant for them in its code, on any platform).
- Windows: the installer registers the token's ATR twice, for
  Microsoft's inbox PIV minidriver (`msclmd.dll`, read-only for PIV
  cards: it reads CHUID, certificates and discovery) and for SAC's own
  CSP/KSP (the same PIV engine as on Linux).  Neither holds the reader
  exclusively (inferred).  Windows identifies the card by its CHUID, so
  two tokens carrying SAC's fixed CHUID template may be confused by
  Windows' smart-card cache (not yb's concern, open question 2).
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
- On `6985` or `6982`, stop: never retry authentication automatically.
  This matters more on an eToken than on a YubiKey: a management key
  blocked after 16 failures can only be recovered through Thales's
  "Reinit" (SAC SDK, with Thales's or an administrator's keys); the token
  can't be reset by its owner the way a YubiKey can.  yb reads the
  remaining tries (`FF840B`, tag `9B`) before every authentication and
  refuses to try when fewer than 3 remain, saying why.
- The PUK's retry counter can't be changed, and a blocked PUK needs
  Thales's challenge-response unlock (SAC documentation).
- `yb management-key` (post-quantum stores) is unchanged.

### S5. Store objects on an eToken

- Object base, count and maximum size become properties of the profile,
  not constants: YubiKey `0x5F0000`, up to 32, up to 3,063 bytes
  (unchanged).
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
    `store/mod.rs:74`, capacity at `:274`, `piv/tlv.rs:34`);
  - `docs/YBLOB_FORMAT.md` states the limit per device family.
- Count and size of a new eToken store (decided): **every object
  available** (20 in `5FFF20`–`5FFF33`, or what Thales provisions), and
  chunks up to the profile's maximum (32,763 bytes).  yb writes objects
  at the exact size of their content (an empty one is 9 bytes), so this
  reserves nothing: the token's free memory (`DF39`) bounds the total,
  and yb keeps, as today, room for a second copy of the blob it rewrites
  (invariant 0001).  The count bounds the number of blobs (one object at
  least per blob).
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
  - `8A` = `03`: PRINTED is empty → not protected (management key from
    `YB_MANAGEMENT_KEY` or a prompt, as today);
  - `8A` = `05` and `81` = the size of a management-key record for the
    key's algorithm (`88 L {89 n <key> [8A n <previous key>]}`: 4 + n or
    6 + 2n bytes; AES-128: 20 or 38, tested) → probably protected: yb asks
    for the PIN, reads PRINTED and confirms by decoding the key;
  - `8A` = `05` with another size → something else wrote PRINTED
    (e.g. a card-management system's printed information): not
    protected, with a warning; yb never overwrites it without asking.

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

- eToken reset: authenticate with the management key, then:
  - delete yb's objects and the data objects in SAC's list (`FFF30D`,
    `FFF305`, `FFF30A`, `FFF30B`, `FFF30E`, `FFF327`, `FFF310`–`FFF321`,
    as PUT DATA `53 00` on their real tags), never the CHUID (`FFF302`,
    open question 2's decision);
  - delete the key containers `FF900A`, `FF900C`, `FF900D`, **`FF900E`**,
    `FF9010`–`FF9023`;
  - set PIN and PUK back to their defaults with the current PUK.
- Tested: deleting a 9D key makes the slot refuse ECDH (`6A86`);
  deleting the empty 9E container is accepted; RESET RETRY COUNTER
  (`00 2C 00 80`, PUK ‖ new PIN) sets the PIN.
- It needs the management key and the PUK; with a lost management key,
  yb can't reset an eToken (reported clearly; non-goal).
- After a reset, every key slot must fail a GENERAL AUTHENTICATE.

### S8. Default credentials

The eToken can't tell whether a credential is still the factory default,
and checking costs a try when it isn't.

- **Management key:** guided `yb format` tries the default key only when
  `FF840B` shows all tries left; a failure costs one try, regained at the
  next successful authentication (tested).  Elsewhere, yb never tries the
  default key unasked.
- **PIN and PUK:** yb never tries the defaults by itself.  Guided
  `yb format` asks the user whether the PIN and PUK were changed, and
  offers to change them (CHANGE REFERENCE DATA needs the current value
  anyway, so a wrong answer costs one try, shown before asking).
- `yb fsck` and the report show "unknown" for default status on an
  eToken, with the remaining tries from metadata.
- New PINs and PUKs must follow the token's policy (metadata `91` of
  `FF8180` and `FF8181`): on the stock token, the PIN is 6–8 digits and
  the PUK **exactly 8 characters**, any characters.  yb reads the policy
  and checks a new value before sending it (guided `yb format` changes
  both), so a policy refusal never costs a try.  If the token still
  refuses a new PIN (`6A80`), yb asks why with `81 26 00 00 00` on the
  admin applet (no authentication; from SAC and FIPS SP #5532, not yet
  tested): one byte, `01` too short, `02` too long, `03` characters,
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
  connector LED:
- A stream of cheap read-only commands makes it blink visibly (tested:
  GET DATA on an empty object every 50 ms, and every 250 ms).  That's the
  eToken's `start_flash` (used by the picker and the self-test's
  confirmation): GET DATA on an empty object every **250 ms** (it reads
  better than 50 ms), until stopped.
- FIDO2 touch prompts (`on_touch`) are unchanged.

### S10. Commands, libraries and naming

- `yb list-readers`, the picker: family, serial, version, label
  (`5FFF12`).  The eToken's serial is the printed one (`5FFF13`); the
  USB serial is internal (pairing only).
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
    0.5.x.  KeePassYB moves to 0.6 and uses `serial_text`.
- `yb self-test`: runs on an eToken; its destructive confirmation uses
  S9's blink or the serial.
- KeePassYB: `yubikey:` locations keep their name (compatibility) and
  work with an eToken; the dialogs say "security key" where the device
  may be either.
- yb's messages, man pages and documentation say "YubiKey" only where
  the statement is YubiKey-specific, and "security key" (or the family)
  otherwise.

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
- **Certificate (decided, open question 4): on an eToken, yb writes no
  certificate for its key.**  On a YubiKey, yb keeps writing its
  self-signed certificate (`CN=YBLOB ECCP256`), as today: PIV has no
  standard command to read a public key back, so the certificate is
  where yb finds it.
  - On an eToken, the key container returns the public key at any time,
    without PIN or management key (tested):
    `00 CB 3F FF 05 5C 03 FF 90 0D 00` → `7F49 {86 <point>}`.  yb reads it
    there to encrypt blobs, and `yb fsck --check` compares the key with
    it instead of a certificate.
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

- Tier 1: a Thales profile of the virtual PIV (`virtual_piv.rs`): `6D00`
  for `F7`/`F8`/`FD`/`FB`/`FF`; admin applet on channel 1 (`DF30`,
  `DF34`, `DF35`, `DF39`, `4D` metadata incl. tries and PIN policy);
  challenge authentication with the AES-128 default; objects up to
  32,763 bytes and `6A84` beyond a memory budget; PRINTED PIN-protected;
  key generation refused in retired slots; S7's delete semantics.  The
  whole store test suite runs against it.
- Hardware: `#[ignore]` tests on a real eToken (format, store, fetch,
  fsck, protect, rotate, reset, post-quantum), run by hand on a token
  marked expendable.

## Invariants

- New: **a reset leaves no private key on the token** (every PIV key
  slot fails GENERAL AUTHENTICATE afterwards).  A new
  `docs/invariants/NNNN-a-reset-leaves-no-private-key.md`, with a
  regression test on the virtual eToken and on the virtual YubiKey.
- New: **yb never spends a PIN or PUK try to learn whether it's the
  default** (S8), with a regression test on the virtual eToken.
- Unchanged and extended to the eToken: 0001 (an interrupted write keeps
  the previous version), 0019 (unencrypted blobs readable without any
  PIN), 0020 (operations are serializable); the store tests on the
  virtual eToken are their regression tests there.

## Open questions

1. **Objects:** are `5FFF20`–`5FFF33` (used for now, S5) free for
   applications, or reserved?  Would Thales rather provision
   `0x5F0000`…?  The user asks CDI.  Static analysis of SAC 10.9 on
   Linux, Windows and macOS (PIV engines, PKCS#11, CSP/KSP, minidrivers,
   tools, CryptoTokenKit extensions): no Thales software references
   `5FFF20`–`5FFF33` or `5FFF40`–`5FFF44`; their purpose isn't
   documented (probably spares for customer profiles).
2. ~~**CHUID**~~ (decided 2026-12-19): **yb leaves the CHUID alone** on
   every token: it never writes, replaces or deletes it, and yb's reset
   (S7) skips it.  The CHUID is the token's identity for operating
   systems and card-management tools (Windows, macOS, SAC), not yb's
   concern; SAC writes a fixed template when none exists (the same GUID
   on every token, expiry 2024-07-15) and watches the CHUID for changes.
   If Thales thinks yb should write a proper one, it can be added later.
3. **Coexistence with SAC:** the static analysis is done and a first
   runtime test confirms it (S2b).  Still to do: decoding SAC's binary
   traces (share mode, dispositions), a test with SAC and yb working on
   the same token at once (once yb supports the eToken), and a
   discussion with
   Thales so that future SAC versions and yb stay compatible (object
   ranges, cache markers, the management key).
4. ~~**Certificate for yb's key**~~ (decided 2026-12-19: option B, no
   certificate on an eToken; S11).  Original question: on an eToken, write yb's
   self-signed certificate to `5FC10B` (as on a YubiKey; the key then
   becomes visible to applications through SAC, S11), or skip it (yb
   needs only the public key, which the token returns without
   conditions, so nothing but yb would see the key)?  Option B is
   feasible (tested 2026-12-19): GET DATA on the key container (9D:
   `FF900D`) returns the public key without PIN or management key, so yb
   would read it there instead of from a certificate.  Recommended: B.
5. ~~**FIDO2 reset**~~ (answered 2026-12-19, by test): allowed on our
   tokens shortly after power-up, with a touch (`authenticatorReset`
   accepted 11.8 s after the token reappeared; refused with
   `NOT_ALLOWED` later).  `alwaysUv` and the minimum PIN length survive
   it (persistent settings on the USB-A token).  Still for Thales:
   whether "Manage Reset" can disable it on deployed tokens.  Original
   question: is it allowed on these Enterprise tokens (Thales's
   "Manage Reset")?  It decides whether a FIDO2 PIN can ever be removed.
   (For Thales.)
6. ~~**Free memory drift**~~ (resolved 2026-12-19): one-time
   allocations on first use of a feature (first FIDO2 PIN 12 bytes,
   first credential 12, first P-384 key/ECDH/signature 112, first
   key-container read or PIN logout 316, …), kept by
   the applets; repeating operations costs nothing, and both tokens
   settle at the same free memory (110,316 bytes) once every feature has
   been used.  Free memory also moves transiently during operations, so
   yb reads it outside operations and keeps a margin of about 1 KB.
   Original question: the tested token lost 472 bytes of free memory
   during the tests (110,788 → 110,316) although every object and key
   was cleared: the FIDO2 PIN, curve parameters kept in a key container,
   or allocation left by large objects?  Matters for how much a store can
   count on.

Decided (no longer open): authentication with the challenge flow (S4);
the protection marker from PRINTED's metadata (S6); object count and
size (S5); managed FIDO2 tokens get no special path, only clear errors
(S3).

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
