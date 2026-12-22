<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0060 — The management key's algorithm, chosen from the key given

**Status:** implemented
**App:** yb, yb-core
**Implemented in:** 2026-12-21

## Problem

When yb sets a new management key (the guided format, spec 0059;
`yb rotate-management-key`; the non-guided `yb format`), it keeps the
device's current algorithm (spec 0021 §3): 3DES or AES-192 on a YubiKey
(depending on its firmware), AES-128 on an eToken.  The user can't choose a
stronger one, and the prompt for a new key can't say which lengths are
accepted without naming algorithms the user shouldn't have to know.

Devices support more than their factory algorithm:
- YubiKey firmware 5.4 and later: 3DES, AES-128, AES-192, AES-256
  (5.7 ships with AES-192; older firmware: 3DES only).
- eToken Fusion (IDPrime PIV 4.0): ships with AES-128 (alg `08`).  SAC's
  code handles 3DES (`01`–`04`), AES-128 (`08`/`09`), AES-192 (`0A`/`0B`)
  and AES-256 (`0C`/`0D`); the FIPS security policy allows AES only.
  Whether the token accepts a change to AES-192 or AES-256, and whether
  SAC's administrator login then still works, is untested (Open questions).

The management key authorizes writes and deletes, not reads.  AES-128 is
ample today; against a future quantum computer (Grover), AES-256 keeps a
256-bit key at 128-bit strength.  (No claim about quantum computers is
made to users: spec 0059 S5.)

## Goals

- The user never chooses an algorithm by name: the key they give sets
  it, and a random key gets the strongest one the device supports.
- What is accepted is checked before anything is sent to the device.
- The plan names the algorithm that will be used.
- Experts can force an algorithm.

## Non-goals

- No algorithm change without a key change (yb changes the algorithm only
  when it sets a new key).
- No 3DES unless forced (it is weaker, and the eToken's FIPS policy
  excludes it).
- No change to how the current key is entered (spec 0059 S1): it is
  entered in the device's current algorithm, whose length the device
  reports.

## Specification

### S1. The key given sets the algorithm

A new management key is read as follows:
- **Hex**, if it contains only hex digits and spaces: spaces are removed;
  32, 48 or 64 digits give 16, 24 or 32 bytes.
- **Raw characters** otherwise: 16, 24 or 32 characters, each taken as one
  byte (ASCII only; a non-ASCII character is refused), as SAC does.
- Any other length is refused: "A new management key has 16, 24 or 32
  characters, or 32, 48 or 64 hex digits."

The length gives the algorithm: 16 bytes AES-128, 24 bytes AES-192, 32
bytes AES-256.  (A 24-byte key is AES-192, not 3DES; 3DES only with S3.)

Ambiguity: 32 characters made only of hex digits are read as hex (AES-128),
not as 32 raw characters (AES-256).  The plan names the algorithm (S4), so
the user sees it before confirming.

### S2. Enter: a random key, the strongest algorithm

An empty answer generates a random key for the strongest algorithm the
device supports (S5), from the operating system's random generator.

### S3. Forcing an algorithm

`--management-key-algorithm aes128|aes192|aes256|3des` on `yb format`
and `yb rotate-management-key`:
- a random key (Enter, or the non-guided commands) uses it;
- a key typed with another length is refused ("With
  --management-key-algorithm aes128, a new key has 16 characters or 32 hex
  digits.");
- an algorithm the device doesn't support is refused before anything is
  sent.
Without the flag, the non-guided commands generate a random key with the
strongest algorithm (S2), instead of keeping the current algorithm.

### S4. Checks and messages

- An algorithm the device doesn't support is refused, naming what it
  accepts: "This eToken accepts only AES-128 keys: 16 characters or 32
  hex digits, or Enter for a random one."
- The factory key is refused in every form (spec 0059 S1), including a
  random key that happened to equal it.
- The prompt doesn't list key sizes ("New management key (Enter: a random
  one, recommended):", spec 0059 S1): a random key is the recommended
  choice.  The accepted forms for this device appear only when a typed
  key has the wrong length:
  - all three AES sizes: "A management key has 16, 24 or 32 characters,
    or 32, 48 or 64 hex digits.";
  - AES-128 only: "A management key has 16 characters or 32 hex digits
    on this eToken."
  and in `--help` and the docs.
- The plan names the algorithm and the source: "change the management key
  (AES-256, automatic)", "(AES-128, yours)".

### S5. What each device supports

The device profile (spec 0054 S13.5) lists the algorithms yb may set:
- YubiKey firmware 5.4 and later: AES-128, AES-192, AES-256 (3DES with
  S3); before 5.4: 3DES only.
- eToken Fusion: the current algorithm only (AES-128, alg 08, on our
  tokens): S6.

"Strongest" is AES-256, then AES-192, AES-128, 3DES.

### S6. eToken: never change the algorithm (tested 2026-12-21)

On token 433RFL61 (IDPrime PIV 4.0, AES-128 management key), a PUT DATA
of `FF840B` with alg `0A` and a 24-byte key, sent after a successful 9B
authentication, was refused (6A80) **and left the key container
deactivated** (life cycle `8A` 05 → 04, persistent across power cycles;
alg and tries unchanged).  Every 9B authentication is then refused
(6A86, no try spent): the token's PIV administration is lost, and only an
issuer reinitialization (SCP03 keys held by Thales) can restore it.
Documentation agrees on capability, not on conversion: FIPS 140-3 SP #5532
and NIST's PIV tests (certificates #52, #54) list 9B as AES-128/192/256,
on cards personalized that way; SAC's guides say the IDPrime PIV
administrator key is 16 bytes.

Therefore, on an eToken, yb:
- never writes a management key whose algorithm or length differs from
  the current one (checked before any APDU, whatever the flags);
- uses an AES-192/256 key it finds (a card personalized that way);
- offers only the current algorithm's size for a new key;
- reports a deactivated management key: `yb fsck` reads the key's life
  cycle (`FF840B` metadata `8A`) and says "Management key: deactivated
  (unusable): only the issuer can reinitialize it", and the commands that
  need it stop with that message instead of attempting an
  authentication.

## Implementation notes (2026-12-21)

- `DeviceFamily::management_algorithms` and
  `strongest_management_algorithm` (yb-core, `piv/family/mod.rs`) list
  what each device supports (S5); `rust/yb/src/cli/new_key.rs` parses a
  typed key (S1), chooses the algorithm, and words the refusals (S3, S4);
  `--management-key-algorithm` is on `yb format` and
  `yb rotate-management-key`.  The non-guided format sets no
  key (spec 0028, D7): there the option is only checked, with a note.
- A random key comes from the operating system's generator (`OsRng`),
  and is never the factory pattern.
- The guided prompt is spec 0059's ("Management key: keep, set,
  automatic? [k/s/A]"; automatic is the random key), which supersedes
  S4's prompt
  wording; the accepted forms appear in "Your management key (…):" and
  in the refusals.
- A typed key with an odd number of hex digits gets the wrong-length
  message.  On a YubiKey before firmware 5.4 (3DES only), a 24-byte key
  is 3DES.
- S6 is checked three times, before any APDU that could write: in
  `enable_pin_protected_management_key` (before PRINTED is written),
  in `HardwarePiv::set_management_key` (before authenticating), and in
  `PcscSession::etoken_set_management_key` (from the token's metadata,
  right before the PUT DATA).  A deactivated key (metadata `8A` not `05`)
  is reported by `yb fsck` ("Management key: deactivated (unusable): only
  the issuer can reinitialize it"), stops the guided format, and is
  refused by `etoken_authenticate` and the resolver before any
  authentication APDU.
- A store's session (`PostQuantumProtection`) checks the life cycle
  before each assertion, and when a cached key is refused: a deactivated
  key stops the command before the touch with the message above, not
  with "the PIV management key does not match" after it (2026-12-22).
- The virtual eToken models the algorithm (`management_key_alg`), the
  life cycle (`management_key_state`, metadata `8A`), the deactivation
  by a refused key write (6A80, then 6A86 on every 9B authentication, no
  try spent), and logs the APDUs it receives.  The virtual YubiKey
  refuses AES management keys before firmware 5.4.
- Tests: `rust/yb/src/cli/new_key.rs` (unit), `rust/yb-core/src/piv/
  virtual_etoken.rs` (`a_refused_key_write_deactivates_the_key`),
  `rust/yb-core/tests/virtual_etoken_tests.rs`
  (`yb_never_writes_another_algorithm`, `an_aes256_token_keeps_aes256`,
  `a_deactivated_key_is_detected_and_not_tried`),
  `rust/yb/tests/cli_tests.rs`
  (`the_strongest_algorithm_or_the_one_forced`), and the guided tests of
  spec 0059;
  `rust/yb-fido2-emulator/tests/etoken_post_quantum_tests.rs`
  (`a_deactivated_management_key_stops_before_the_touch`).

## Invariants

- None new.  Spec 0059's invariant (no try spent on a value the user
  didn't give) covers the current key; a new key is set only after the
  current one authenticated.

## Open questions

- None.  The eToken question was settled on 2026-12-21 (S6).

## References

- Spec 0021 §3 (the card's algorithm is kept today), spec 0054 (eToken;
  device profile S13.5), spec 0059 (the guided format's management-key
  step).
- claude-ida's notes: `gemkey-guide.md` §5 (9B key, algorithms, SAC),
  `sac-10.9-idprime-piv.md` (reinit key sizes 16/24/32).
