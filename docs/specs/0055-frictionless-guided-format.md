<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0055 — Frictionless Guided Format

**Status:** in-progress
**App:** yb, yb-core
**Implemented in:** <!-- YYYY-MM-DD, fill after implementation -->

## Problem

The guided `yb format` (spec 0023, and spec 0028 for post-quantum stores)
should be a pleasant walk for its most common user: someone with a
security key fresh from the factory, or just reset.  On a Thales eToken
Fusion (spec 0054) it is not.  A first real run (2026-12-19), on a token
at factory state, choosing a post-quantum store:

```
This YubiKey has no FIDO2 PIN yet: choose one (at least 6 characters).
New FIDO2 PIN: ••••••
New FIDO2 PIN again: ••••••
Management key (hex): 01020304050607080102030405060708
Error: nothing was changed on the YubiKey
  Cause: the management key is the factory default (a post-quantum store
  uses the YubiKey's own management key).
  Try: change it first, e.g. `ykman piv access change-management-key`.
```

Then, following other advice:

```
$ yb rotate-management-key
PIV PIN: ••••••
Error: nothing was changed on the eToken Fusion
  Cause: the management key is not in PRINTED and is not the factory
  default (yb tries the factory key only while the management key has
  every try left; a failure would cost one of its 16 tries).
  Try: set YB_MANAGEMENT_KEY.
```

What goes wrong:

1. **Dead ends.**  A post-quantum store refuses the factory management
   key (spec 0028 D7) and sends the user to another tool (`ykman`, which
   doesn't exist for an eToken); "set YB_MANAGEMENT_KEY" says neither
   which key nor how.
2. **Questions in the wrong order.**  The new FIDO2 PIN is asked for, then
   wasted, before a management key that can't be used stops the flow.
3. **The hex prompt.**  "Management key (hex)" assumes the user knows a
   32- or 48-digit hex value; on a fresh token it's the factory key, which
   few users know by heart.
4. **Four similar secrets.**  PIV PIN, PUK, FIDO2 PIN and management key
   look alike in prompts; the user typed the FIDO2 PIN at the PIV PIN
   prompt (one PIV PIN try spent) and at the "Kind of store (1–2)" menu.
5. **Unknown defaults.**  The eToken can't tell whether its PIN, PUK or
   management key is still the factory value without spending a try
   (spec 0054 "What we know", tested: no metadata byte reflects it; SAC
   doesn't know either).  yb today asks for each in a different way, or
   refuses to try the factory key after a single lost try.
6. **Questions a fresh token doesn't need:** the object count, typing the
   serial although nothing would be destroyed.

## Goals

- On a security key at factory state, YubiKey or eToken, the guided
  format completes in one pass: the user presses Enter where the factory
  value applies, chooses three secrets (PIV PIN, PUK, FIDO2 PIN for a
  post-quantum store), confirms once, and touches the key when asked.
  No hex, no other command, no environment variable.
- yb never asks for what it can know: a credential the device reports as
  factory is not asked for (S2).
- Where the device can't tell, the user says it with one key press
  (Enter = factory value, S3); yb never guesses on its own.
- No try is spent without the user's answer, and every try that a wrong
  answer would cost is announced before it is spent (invariant 0023,
  extended).
- The factory management key is replaced by a random one kept on the
  device, behind the PIV PIN, as part of the format, for legacy and
  post-quantum stores alike (S5).
- A management key set with SAC ("Administrator Password") is accepted in
  SAC's own forms (S6).
- Everything is collected and checked first; the device changes only
  after one confirmation; a failure says what was done (as spec 0022 §4).

## Non-goals

- Non-interactive `yb format` with flags: unchanged (`YB_PIN`,
  `YB_MANAGEMENT_KEY`, `--protect`, …), except S10's error messages.
- Using one value for the PIV PIN and the FIDO2 PIN (considered: one
  leaked PIN would open everything).
- Detecting factory credentials on an eToken without a try: impossible
  today (spec 0054); asked of Thales (CDI email, question 7).
- NFC (a later spec), KeePassYB's own setup.
- Any store format change.

## Specification

### S1. Principles

1. **Ask only what yb can't know** (S2).
2. **Enter means the factory value** at every prompt for a *current*
   credential (S3).  Typing a value means that value.
3. **Check without changing:** a current value is checked with a command
   that changes nothing when the value is right (S3).
4. **Collect, check, plan, confirm, apply:** no change before the single
   confirmation (S8).
5. **Say what each secret is for** when it is asked (S4).

### S2. What yb knows, per device

| | PIN / PUK factory? | Management key factory? | Management key kept by yb? |
|---|---|---|---|
| YubiKey, firmware ≥ 5.3 | yes (GET METADATA flag) | yes (flag) | yes (ADMIN DATA / PRINTED) |
| YubiKey, firmware < 5.3 | no | no | yes |
| eToken Fusion | no | no | yes (PRINTED's metadata, spec 0054 S6) |

- A credential known to be factory is **not asked for**: yb says so
  ("Your PIN is the factory value: choose your own.") and asks for the
  new value only.
- A credential known **not** to be factory is asked for only if the
  format needs its current value: the PIN, yes (to change it, and to read
  PRINTED); the PUK, no (the format doesn't use it: it's never asked);
  the management key, no if yb keeps it in PRINTED (read with the PIN
  already given).
- Every skip is said in one line; nothing is skipped silently.

### S3. Prompts for a current credential

Where S2 leaves a current value unknown:

```
Current PIV PIN (5/5 tries left) [Enter = factory 123456]:
Current PUK (5/5 tries left) [Enter = factory 12345678]:
Current management key (16/16 tries left) [Enter = factory key]:
```

(The tries are shown where the device reports them; the management key's
only on an eToken, a YubiKey's has no counter.)

Checks, none of which changes anything when the value is right:

| Credential | Check |
|---|---|
| PIN | VERIFY |
| PUK | CHANGE REFERENCE DATA with old = new = the value (a right value changes nothing; never RESET RETRY COUNTER, which replaces the PIN) |
| Management key | one authentication (S6 for the accepted forms) |

- **Right:** the flow continues; if it is the factory value, the new value
  is required (S4).
- **Wrong:** yb says what it cost and how to get it back, then asks again;
  it never retries on its own:
  `Not the PIN (4/5 tries left; the right PIN restores them).`
- **One try left:** before accepting an answer, yb warns:
  `Last try: a wrong PIN blocks it (the PUK can unblock it).`  For the
  PUK: `… blocks the PUK for good (only Thales can unblock it)` on an
  eToken, `… only a PIV reset helps` on a YubiKey.  For an eToken's
  management key, the guard of invariant 0024 applies (3 tries or fewer:
  only with `--allow-low-management-key-attempts`).
- **At most two wrong answers per credential and run** (added after a
  scripted test blocked a token's PIN, 2026-12-19): after the second, the
  flow stops, nothing changed, saying the tries left.  On the last try,
  the factory shortcut is not offered and Enter stops the flow: only a
  typed value spends it.
- **PUK unknown:** `-` skips it: the PUK stays as it is, unchecked.  On an
  eToken yb warns: `Resetting this token later needs its PUK.`
- Enter on a device whose factory value doesn't apply (e.g. a YubiKey's
  PIN known not to be factory) is never offered: the prompt shows no
  `[Enter = …]`.

### S4. New values

- Asked twice, hidden, each prompt saying what the secret is for:
  - `New PIV PIN (6–8 digits; unlocks the store's key):` — the bounds and
    character set from the device's policy (eToken: metadata `91`;
    YubiKey: 6–8 characters);
  - `New PUK (exactly 8 characters; unblocks the PIV PIN):`;
  - `New FIDO2 PIN (at least 6 characters; protects this store):`
    (post-quantum only; not asked when the FIDO2 PIN is already set: then
    `FIDO2 PIN:` once, checked as today).
- Rejected before anything is sent: outside the policy, equal to the
  factory value, the two entries differ.  The reason is said, and the
  value asked again.
- A new PIV PIN equal to the FIDO2 PIN (or the reverse) gets a warning,
  not a refusal: `Same as your FIDO2 PIN: one leaked PIN would open both.
  Keep it? [y/N]`.
- Before a menu (store kind), the flow lists the secrets it will ask for:
  `You'll choose: a PIV PIN, a PUK and a FIDO2 PIN.`
- An answer to a numbered menu that isn't one of its numbers and looks
  like a PIN (4 or more digits) gets `This asks for 1 or 2, not a PIN.`

### S5. The management key

Resolution, in order:

1. `YB_MANAGEMENT_KEY`, if set (as today).
2. Kept by yb (PRINTED holds a key record, spec 0022 / spec 0054 S6):
   read with the PIN given in S3; no prompt.
3. Known factory (S2): no prompt.
4. Else the S3 prompt (Enter = factory key).

Then:

- **Factory key:** the plan replaces it with a random key of the same
  algorithm, kept in PRINTED behind the PIV PIN, with the crash-safe
  switch of `--protect` (spec 0022 B1, invariant 0009).  The user is told
  once, `yb will replace the factory management key with a random one,
  kept on the {family} and unlocked by your PIV PIN; you'll never need to
  type it. [Y/n]`; answering no keeps the factory key for a legacy store
  (with the warning of today's plan), and stops a post-quantum format
  (which needs a non-factory key).
- **The user's own key:** kept.  If it isn't kept by yb, the plan offers
  `Keep it on the {family}, unlocked by your PIV PIN? [y/N]`.
- **Post-quantum stores** (amends spec 0028 D7): the key is the one above
  (the random one when the factory key was replaced), wrapped in the
  descriptor as today.  The PRINTED copy:
  - **eToken: always kept**, since its PIV application can't be reset or
    recovered without the management key (spec 0054 S7);
  - **YubiKey: kept by default**, declinable in the plan (`Keep a copy on
    the YubiKey, unlocked by your PIV PIN? [Y/n]`); without it, a FIDO2
    reset loses the key, and only `ykman piv reset` recovers the PIV
    application.
  The plan says the cost of the copy, as today: anyone with the PIV PIN
  can delete blobs, though not read or forge them.
- The management key is resolved **before** the FIDO2 PIN is asked for,
  so that a key that can't be used stops the flow first.

### S6. SAC's forms of the management key (eToken)

SAC calls the eToken's management key the "Administrator Password".  From
the static analysis of SAC 10.9 (claude-ida, `gemkey-guide.md` §5.3b; to
verify, open question 1), on IDPrime PIV it applies no derivation; it
accepts:

- exactly 16 characters: their ASCII bytes are the AES-128 key
  (`Password12345678` → `50617373776F72643132333435363738`);
- hex digits decoding to exactly 16 bytes, case-insensitive, optionally
  as space-separated pairs (`01 02 03 … 08`).

yb's management-key prompts and `YB_MANAGEMENT_KEY` accept the same, on an
eToken, in this order: hex (32 digits, or 16 pairs separated by single
spaces) first, else exactly 16 characters as raw bytes.  A 16-character
value made only of hex digits is ambiguous (SAC's login takes it raw, its
Initialize Token as hex): yb takes it raw, as SAC's login does, and says
so.  Any other length is refused before anything is sent.  A YubiKey
keeps hex only.

### S7. Store kind and size

- The kind menu as today (post-quantum recommended), with S4's hints.
- The object count is not asked: the device's maximum (spec 0054 S5:
  YubiKey 32, eToken 20; post-quantum: 32 / 19 chunks).  `--object-count`
  still exists for the non-guided format.

### S8. Plan, confirmation, execution

- One plan lists every change: PIN, PUK, management key (replaced, kept,
  copy), FIDO2 PIN, store kind and size, what is erased.
- Confirmation: `Proceed? [Y/n]` when nothing would be destroyed; typing
  the serial only when an existing store, blobs or a key in the slot
  would be (as today).
- Order of execution (each step reported; a failure says what was done,
  spec 0022 §4): PIN, PUK, management key (switch then PRINTED, invariant
  0009), FIDO2 PIN, store (legacy: key generation then format;
  post-quantum: credential, wrap, chunks, descriptor last, invariant
  0016).

### S9. Touches and the end

- Touch prompts name the device and count: `Touch the tip of the eToken
  now (1 of 2)…`, `Touch your YubiKey now (1 of 2)…`.
- The summary says what to keep: `Keep your PIV PIN, PUK and FIDO2 PIN.
  The management key is kept on the {family}: you never need to type
  it.` (or, for a key the user keeps: `Keep your management key too.`).

### S10. Other commands

- `yb rotate-management-key`, `yb management-key set` and any write that
  needs the management key, in a terminal: where today they stop with
  "set YB_MANAGEMENT_KEY", they ask with S3's prompt (Enter = factory
  key, S6's forms on an eToken), after saying the tries a wrong key would
  cost.  Not in a terminal: today's error, with the factory key named in
  the advice.
- `yb format --post-quantum` (non-guided) with the factory key: the error
  says to run the guided `yb format`, or `yb rotate-management-key`.

### S11. Tests

- The guided flow is driven by its `Prompter` with scripted answers, on
  the virtual YubiKey (`VirtualPiv`) and the virtual eToken (spec 0054
  S13.7):
  - the happy path for each family and store kind, counting the
    questions and checking that no try was spent;
  - each "wrong value" path: one try spent, announced, the flow asks
    again;
  - the last-try warnings; `-` for the PUK; a refused SAC form;
  - a YubiKey reporting factory credentials asks no current value.
- Hardware: the happy path on the test YubiKey and the test eToken, run
  by hand (FIDO2 touches).

## Implementation notes (2026-12-19)

Built: S1–S5, S7–S9 and S10 for `yb rotate-management-key`, in
`yb/src/cli/wizard.rs` (shared credential steps), `guided.rs` (legacy) and
`format_pq.rs` (post-quantum); tests per S11 on the virtual YubiKey
(`cli_tests.rs` `guided_tests`), the virtual eToken
(`etoken_cli_tests.rs` `guided_format_*`) and the tier-2 harness
(`pq_guided_format`).

Not yet, or differently:

- **S6 (SAC's forms):** not built; waits for open question 1.
- **S5, the user's own key not kept by yb:** the legacy flow offers to
  replace it with a random key kept on the device (`[y/N]`), the
  existing crash-safe switch; keeping the user's own key with a copy in
  PRINTED would need a new switch.  The post-quantum flow uses it as is
  (spec 0028 D7).
- **S5, post-quantum PRINTED copy:** always kept when the factory key is
  replaced, on a YubiKey too (the decline option of open question 2 is
  not built: without the copy, a crash between the switch and the
  descriptor would lose the key).
- **S4, the list of secrets before the menu:** not shown; the menu
  answers a PIN-like input with a hint instead.
- **S10:** `yb management-key set` and other commands keep today's
  messages; the non-guided post-quantum format's error points to the
  guided format.
- A YubiKey reporting a factory PIN is not asked for it at all, even
  without `YB_PIN` (S2).
- A management key typed with the wrong length or not in hex is refused
  before anything is sent, and asked again.

## Invariants

- **0023 (no try is spent to learn a default), extended:** yb spends a
  PIN, PUK or management-key try only on a value the user gave (typed, or
  Enter for the factory value), and announces before each answer what a
  wrong one costs.  New regression tests: S11's "no try spent" and
  "wrong value" paths.
- **0009 (the management key is never lost):** the factory key's
  replacement during the guided format, legacy and post-quantum, uses the
  crash-safe switch; an eToken's post-quantum store always keeps the
  PRINTED copy.  New regression tests: the guided paths of S11 with an
  interrupted switch.
- **0024 (the management key is not tried with few attempts left):**
  unchanged; it applies to S3's prompt.

## Open questions

1. **Verify S6 on the token** (gate for S6's implementation): set the key
   to `50617373776F72643132333435363738` with yb, log in with SAC as
   administrator with `Password12345678`, restore.  Needs SAC's container
   to reach the token (its PC/SC client, protocol 4:4, is refused by the
   VM's pcscd 2.4.1, protocol 4:5): a newer client library in the
   container, or its own pcscd with the token passed through.
2. **YubiKey PRINTED copy for post-quantum stores:** default yes (S5)?
   Spec 0028 chose no copy; this spec proposes keeping one by default.
3. **Thales:** a card-side "still factory" or "never changed" flag would
   remove S3's prompts on an eToken (CDI email, question 7).

## References

- Specs 0022 (management key resolution, crash-safe switch), 0023
  (guided format), 0024 (default-credential policy), 0028 (post-quantum
  stores; D7 amended), 0054 (eToken Fusion; S4, S6, S8).
- Invariants 0009, 0016, 0023, 0024.
- SAC 10.9 Linux User Guide, "Initializing IDPrime PIV Cards".
- `/mnt/experiment/idapro/work/notes/gemkey-guide.md` §5.3b (SAC's
  administrator password on IDPrime PIV), §6.4 (no default indicator).
