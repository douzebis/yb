<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0059 — Clearer guided format: factory values only when they matter

**Status:** implemented
**App:** yb
**Implemented in:** 2026-12-21

## Problem

Recording `yb format` on a factory eToken (2026-12-20) showed a flow that
works but reads badly:

1. It opens with `fsck`'s technical block ("PIV application", tries
   counters, "whether it is the factory value is unknown", "factory key,
   or given with YB_MANAGEMENT_KEY"), meaningless to a first-time user.
2. It asks about factory values up front ("Current PIV PIN [Enter =
   factory 123456]", "Current PUK … [Enter = factory 12345678, - =
   skip]") even when the user's credentials are their own, and never says
   why factory values must go.
3. On an eToken, yb cannot know the PUK and asks the user for it, who may
   not know it either: a dead end for a step the format doesn't need.
4. Long lines wrap mid-word: yb doesn't fit its text to the terminal.
5. "Note: close SafeNet Authentication Client's tools first …" appears
   mid-flow, even where SAC isn't installed.
6. Two closing messages overlap ("Formatted …  Keep backups …" and
   "Done.  Keep your PIV PIN, PUK and FIDO2 PIN …").
7. Touch prompts differ between commands ("Touch the tip of the eToken
   now (1 of 2)…" in `format`, "Touch your eToken Fusion…" in `store` and
   `fetch`).

## Goals

- A credential is asked only when yb needs it, and factory values are
  mentioned only when yb meets one.
- yb never spends a credential's try on its own initiative: every try is
  a value the user typed (or chose with Enter).
- A factory credential found in use is refused, with one line, and a new
  value is asked, unless `--allow-factory-credentials` is given.
- The guided format reads as a short sequence of steps, wrapped to the
  terminal, with one clear closing message.
- One touch-prompt wording per device family, in every command.

## Non-goals

- No change to the store format or to what the format writes.
- No new way to detect an eToken's factory values (none exists without
  spending a try: specs 0054, 0055).
- No PUK handling on an eToken beyond a reminder (no prompt, no check,
  no change).
- The non-guided `yb format` (flags, `--yes`, no terminal) keeps its
  behavior, except for the new flag and the message wording.
- Legacy stores on Windows (spec 0058) keep their flow, apart from the
  shared wording and wrapping rules.

## Specification

### S1. Credentials: asked when needed, checked when used

**One PIN for PIV and FIDO2.**  yb requires the PIV PIN and the FIDO2
PIN to be the same value, as it refuses factory values: the user keeps
one PIN, and yb never has to say which one it asks for.  The common
rules: 6 to 8 characters (the PIV limit; FIDO2 accepts it).
`--separate-pins` keeps two different PINs (the flow then asks for each,
as spec 0055 did).

In every other command (`store`, `fetch`, `rm`, `fsck --seals`, …) the
FIDO2 PIN prompt says "PIN:" (one PIN); the docs say that with
`--separate-pins` it is the FIDO2 PIN.  (Decided after review.)

**What yb asks, and in which order** (revised 2026-12-21, after a run on
a real YubiKey).  Current values are asked only when the device doesn't
report them as the factory ones: on a YubiKey, which reports its factory
PIN, PUK and management key, a factory value isn't asked; on an eToken,
which reports nothing, the PIV PIN is always asked, and the management
key unless yb keeps it.  Then the FIDO2 PIN, if one is set.  The order:

1. "PIV PIN: " — verified at once (PIV VERIFY).
   - Wrong: "Wrong PIV PIN (N tries left)." and asked again; at most two
     wrong answers per run (spec 0055 S3's bound stays).
   - Empty answer (Enter): "A new eToken's PIV PIN is 123456 (see its
     leaflet)." and asked again; this costs no try.
   - Right, and equal to the factory value (an eToken): no message; it
     leads to the new-PIN step (3).
2. "Management key (Enter: factory default): " — shown in clear; Enter
   means the factory key (the user can't guess it otherwise); verified
   at once.  Not asked when yb keeps the key on the device (used
   silently) or when the device reports the factory key.
   - Wrong: "Wrong management key (N tries left)." and asked again; at
     most two wrong answers per run.
   - Malformed (not the current algorithm's length, spec 0060): refused
     before anything is sent.
3. "FIDO2 PIN: " — if one is set; verified at once (getPinToken).
   - Wrong: "Wrong FIDO2 PIN (N tries left)."; at most two wrong
     answers per run; spec 0055's low-tries refusal stays.

**The new PIN.**  A new PIN is needed when a PIN is the factory one, when
the FIDO2 PIN isn't set, or when the PIV and FIDO2 PINs differ (compared
on the host).  yb then says exactly "yb requires you to set the PIN and
FIDO2 PIN to the same value." and asks "New PIN (6 to 8 characters): "
and "Again: ".  The new PIN is refused if it is a factory value (123456,
12345678) or breaks the device's rules (an eToken: digits only).  It is
set after "Proceed?": PIV by CHANGE REFERENCE DATA, FIDO2 by setPIN (not
set) or changePIN.  When both PINs are set, equal and not the factory
one, nothing is said.  With `--separate-pins`, the old behavior: "yb
requires you to change the PIV PIN." and "New PIV PIN (6 to 8
characters): " for a factory PIV PIN, and a FIDO2 PIN of its own when
none is set.

**PUK.**
- YubiKey: only when it reports the factory PUK: "Set the PUK (8
  characters): " and "Again: ".
- eToken: never asked, checked or changed.  Right after the PIN step,
  the warning (wrapped like prose):
  "⚠ Make sure the PUK isn't the factory one (12345678): anyone who knows
  it can reset your PIN."

**Management key.**  yb needs it for every write, so the guided format
always ends with the key **kept on the device, PIN-protected** (PRINTED,
unlocked by the PIV PIN): the only arrangement where the user never has
to type it again.  Once the current key is known:
- "Management key: keep, set, automatic? [k/s/A] " — "keep" is offered
  only when the key isn't the factory one; for the factory key:
  "Management key: set, automatic? [s/A] ".
- set: the user's own key, "Your management key (16 characters or 32
  hex digits): " on an eToken (its current algorithm only, spec 0060 S6),
  "(16, 24 or 32 characters, or 32, 48 or 64 hex digits): " on a
  YubiKey, shown in clear; the length sets the algorithm (spec 0060).
  Malformed input or an unsupported algorithm is refused before anything
  is sent; a key equal to the factory key, in any form, is refused
  ("That is the factory key: choose another.").
- automatic (the default, Enter): a random key, the strongest algorithm
  the device supports (an eToken: its current one, spec 0060 S6).
- Then one line: "It is kept on the <device>, unlocked by your PIN: you
  won't type it."
- yb never tries the factory key without the user choosing it (Enter at
  "Management key (Enter: factory default):" is that choice).

**`--allow-factory-credentials`** (`yb format`): keep factory values in
use instead of requiring changes (the management key is still kept on
the device, PIN-protected); the plan then says so.  Its help says
why the default refuses them: factory values are the same on every
device and published.  `YB_SKIP_DEFAULT_CHECK` stays, for tests.

### S2. The guided flow, as the user sees it

At 80 columns.  The user's answers are shown: `●●●●●●` for a secret,
`⏎` for Enter, a management key or a choice as typed.  The serials are
the test devices' (`yb format` on a real device shows its own).

A factory YubiKey whose FIDO2 PIN is set (the user's case; a YubiKey
without a FIDO2 PIN shows "⚠ not set" and no "FIDO2 PIN:" line):

    YubiKey 99999999 (firmware 5.4.3): no yb store yet.
      PIV PIN          ⚠ factory default
      PUK              ⚠ factory default
      Management key   ⚠ factory default (3DES)
      FIDO2 PIN        ✔ set

    yb will create a store protected by the YubiKey's FIDO2
    application: each secret needs your PIN and a touch.

    FIDO2 PIN: ●●●●●●
    yb requires you to set the PIN and FIDO2 PIN to the same value.
    New PIN (6 to 8 characters): ●●●●●●
    Again: ●●●●●●
    Set the PUK (8 characters): ●●●●●●●●
    Again: ●●●●●●●●

    Management key: set, automatic? [s/A] ⏎
    It is kept on the YubiKey, unlocked by your PIN: you won't type it.

    Ready to: set the PIN and the PUK, change the management key
    (AES-256, automatic), and create the store (32 slots, 2 touches).
    Proceed? [Y/n] ⏎

    PIN, PUK and management key changed.
    Touch your YubiKey (1 of 2)…
    Touch your YubiKey (2 of 2)…

    Done: a yb store on YubiKey 99999999.
    Your PIN protects it.  If the PIN is lost or blocked, or the YubiKey is reset,
    the store is lost for good: there is no recovery.  Back up your secrets.

A factory eToken whose FIDO2 PIN is set (without one: "⚠ not set" and no
"FIDO2 PIN:" line):

    eToken Fusion VIRT0001 (firmware v4.00): no yb store yet.
      Management key   AES-128
      FIDO2 PIN        ✔ set

    yb will create a store protected by the eToken's FIDO2
    application: each secret needs your PIN and a touch.

    PIV PIN: ●●●●●●
    Management key (Enter: factory default): ⏎
    FIDO2 PIN: ●●●●●●
    yb requires you to set the PIN and FIDO2 PIN to the same value.
    New PIN (6 to 8 characters): ●●●●●●
    Again: ●●●●●●
    ⚠ Make sure the PUK isn't the factory one (12345678):
    anyone who knows it can reset your PIN.

    Management key: set, automatic? [s/A] ⏎
    It is kept on the eToken, unlocked by your PIN: you won't type it.

    Ready to: set the PIN, change the management key (AES-128, automatic),
    and create the store (19 slots, 2 touches).
    Proceed? [Y/n] ⏎

    PIN and management key changed.
    Touch the tip of the eToken (1 of 2)…
    Touch the tip of the eToken (2 of 2)…

    Done: a yb store on eToken Fusion VIRT0001.
    Your PIN protects it.  If the PIN is lost or blocked, or the eToken is reset,
    the store is lost for good: there is no recovery.  Back up your secrets.

An eToken already formatted by yb (the key kept, the PINs equal):

    eToken Fusion VIRT0001 (firmware v4.00): an empty yb store.
      Management key   ✔ kept by yb (AES-128)
      FIDO2 PIN        ✔ set

    yb will create a store protected by the eToken's FIDO2
    application: each secret needs your PIN and a touch.

    PIV PIN: ●●●●●●
    FIDO2 PIN: ●●●●●●
    ⚠ Make sure the PUK isn't the factory one (12345678):
    anyone who knows it can reset your PIN.

    Management key: keep, set, automatic? [k/s/A] k
    It is kept on the eToken, unlocked by your PIN: you won't type it.

    Ready to: keep the management key, erase the current
    store, and create the store (19 slots, 2 touches).
    Proceed? [Y/n] ⏎

    Touch the tip of the eToken (1 of 2)…
    Touch the tip of the eToken (2 of 2)…

    Done: a yb store on eToken Fusion VIRT0001.
    Your PIN protects it.  If the PIN is lost or blocked, or the eToken is reset,
    the store is lost for good: there is no recovery.  Back up your secrets.

Rules:
- The first line names the device and its store; a status block follows
  (symbols ⚠ and ✔, text presentation): on a YubiKey, the PIV PIN, the
  PUK and the management key, each "⚠ factory default" or "✔ set" (the
  key with its algorithm), and the FIDO2 PIN, "✔ set" or "⚠ not set"; on
  an eToken, which reports no factory state, only the management key's
  algorithm ("✔ kept by yb (AES-128)" when yb keeps it) and the FIDO2
  PIN.  No "This is the … factory …" line repeats what the status shows.
  The other details stay in `yb fsck`.
- Changes are made after "Proceed?", as today; the PIN is verified when
  asked (S1), so a wrong PIN is caught before the plan.
- The plan is one sentence listing what will change: "set" for the PIN
  and the PUK, "change the management key (<algorithm>, automatic)" or
  "(…, yours)", "keep the management key".
- One closing message, which alone says that losing the PIN (forgotten
  or blocked) or resetting the device loses the store for good; no tries
  count is quoted (it is device-specific).
- No FIDO2-PIN warning in the middle of the flow.
- All prose is wrapped to the terminal's width, at most 80 columns, at
  word boundaries; prompts are never wrapped.
- Balanced wrapping: a paragraph takes the fewest lines that fit, and
  its words are spread so the lines are about equal in length (the
  narrowest width that keeps that number of lines); no paragraph ends on
  a short straggler line.
- The opening sentence is "yb will create a store protected by the
  <device>'s FIDO2 application: each secret needs your PIN and a touch."
  No text makes a claim about quantum computers (below, "No quantum
  claim").
- PINs and PUKs are read with `●` shown for each character typed
  (Backspace erases one, Ctrl-U all, Ctrl-C cancels); management keys are
  shown as typed: 32 to 64 hex digits can't be entered without error
  blind, and a typo costs a try.  Without a terminal, input is read as
  before.
- The SAC note ("close SafeNet Authentication Client's tools first") is
  shown only when SAC is detected (its service `SACSrv` running, or its
  socket `/tmp/SACSrv`), before the management key changes.

### S3. Touch prompts

One wording per family, in `format`, `store`, `fetch`, `rm`, `fsck`:
- eToken: "Touch the tip of the eToken…", with " (N of M)" when a command
  needs several touches;
- YubiKey: "Touch your YubiKey…", same suffix.

### S4. Docs and tests

- README and man page: why factory values are refused (same on every
  device, published), the flag, the eToken PUK warning, and that anyone
  with the PIV PIN can delete blobs (not read or forge them) when the
  management key is kept on the device.
- Tests (virtual devices and the FIDO2 emulator), the transcripts
  compared line for line with S2: a factory YubiKey with and without a
  FIDO2 PIN, a factory eToken with and without a FIDO2 PIN, an eToken
  already formatted by yb.  Also:
  - eToken: Enter at "PIV PIN:" gives the hint and spends no try; a
    factory PIN typed leads to a new PIN; the PUK is never sent an APDU
    (no VERIFY/CHANGE/RESET on the PUK); the management key is never
    tried unless typed or chosen with Enter; "keep" isn't offered for the
    factory key; a user's own key can be kept, and is kept in PRINTED;
    the own key ("set") accepts 16 characters or 32 hex digits (with
    spaces), refuses malformed input before any APDU, and refuses the
    factory key in every form; `--allow-factory-credentials` keeps the
    factory PIN;
  - one PIN: without a FIDO2 PIN, a new common PIN; with a different
    FIDO2 PIN, a new common PIN; with equal PINs, nothing; 
    `--separate-pins` keeps them apart; no FIDO2 try is spent on a value
    the user didn't type;
  - YubiKey: factory PIN and PUK not asked, new values set; non-factory:
    asked, nothing more; the management key's algorithm set by the key;
  - wrapping at 60, 80 and 120 columns, with no single-word last line
    in any paragraph, and the last line at least half as long as the
    longest; the SAC note absent without SAC;
  - touch prompts identical across commands (per family).

### S5. No quantum claim (decided 2026-12-21)

yb uses no post-quantum algorithm, so calling its store "quantum-safe",
or saying it stays safe against quantum computers, is misleading.  Every
user-facing text (CLI messages, prompts, help, errors, `fsck` and `ls`
output, docs, READMEs, man pages, libyubiblob's doc comments) drops the
claim.  There is "the store" and "the legacy store" (which used ECDH):
no other name for the store ("quantum-safe", "post-quantum",
"FIDO2-protected store", "current mechanism").
- `yb ls -l` prints no kind line for a store, "legacy store" for a
  legacy one; `yb fsck` prints "Store: <n> objects, age <n>" (a legacy
  store: "Store: legacy, …").
- The legacy warning: "Warning: this is a legacy store: less secure, it
  relies on public-key cryptography that a future quantum computer could
  break.  Consider moving its blobs to a new store (yb format)."
  (Windows: the first sentence only.)
- Identifiers and ABI names (`YUBIBLOB_KIND_POST_QUANTUM`,
  `is_post_quantum`, …) stay; the `file(1)` magic's description
  ("yblob post-quantum object store image data") is registered upstream
  and stays, quoted as the historical name.
- Spec 0058's words are amended accordingly.

## Implementation notes (2026-12-21)

- The flow lives in `rust/yb/src/cli/format_pq.rs` (`run_guided`), its
  shared steps in `guided.rs` (header, credentials, management key, plan
  sentence, closing message, `Section` for the blank lines) and
  `wizard.rs` (the questions); wrapping, touch prompts and SAC detection
  in `text.rs`; key parsing and algorithms in `new_key.rs` (spec 0060).
- Balanced wrapping: the greedy layout at the narrowest width that keeps
  the line count the terminal width (at most 80) gives.  Prose only;
  prompts are never wrapped.  The `Prompter` reports the width and gives
  a line writer, so that the touch prompts (called from yb-core) come in
  order in tests.
- The FIDO2 PIN is verified with an assertion for an unknown credential,
  without a touch (`Device::verify_pin`): getPinToken checks the PIN and
  changes nothing.  A new common PIN is set with CHANGE REFERENCE DATA and
  setPIN or changePIN (`Device::change_pin`).
- The guided format resolves the management key with
  `Context::management_key_kept_or_given` (no factory key); a user's own
  key, not changed, is kept on the device with
  `auxiliaries::keep_management_key_on_device`.
- The guided legacy format (Windows) shares the credential and management
  key steps and the closing message; its store-key question and plan list
  stay.
- `--allow-factory-credentials` (and the global `--allow-defaults`)
  keeps a factory PIN or PUK (a missing or different FIDO2 PIN still
  needs a new common PIN); a factory management key is still replaced,
  since a key kept on the device must not be the factory one.
- S2's transcripts are the tests' (the virtual devices' serials).  Two
  plan items are joined with "and", three or more with commas and ", and".
- The status block's management key is "✔ kept by yb" when the device's
  protection mode says yb keeps it (ADMIN DATA on a YubiKey, PRINTED's
  metadata on an eToken), read before the PIN is asked.
- `Section` adds a blank line before a group of questions only when it
  says something.
- `yb fsck --seals` says "Touch your YubiKey (1 of 3) to check …": the
  family's wording, with what the touch checks.
- Tests: `rust/yb-fido2-emulator/tests/guided_format_tests.rs` (the
  transcripts, compared line for line with S2's mock-up on the virtual
  eToken, with and without a FIDO2 PIN, and on the virtual YubiKey; one
  PIN; the management key; the invariant with APDU logging; wrapping at
  60, 80 and 120 columns; touch prompts), `rust/yb/tests/cli_tests.rs`
  and `rust/yb/tests/etoken_cli_tests.rs` (the legacy flow).

## Invariants

- **New: yb spends a credential's try only on a value the user typed or
  chose.**  No automatic attempt at a factory PIN, PUK or management
  key.  Regression tests: S4's "never sent an APDU" / "never tried"
  tests, run on the virtual eToken with APDU logging
  (`docs/invariants/0026-a-try-is-spent-only-on-a-value-the-user-gave.md`).

## Open questions

- None at the moment.

## References

- Spec 0060 (the management key's algorithm).
- Spec 0054 (eToken support: no free detection of factory values), spec
  0055 (frictionless guided format, two-wrong-answers bound), spec 0058
  (one store format, wording).
- The yb format GIFs of 2026-12-20/21 (`/mnt/downloads/yb-format-*`).
