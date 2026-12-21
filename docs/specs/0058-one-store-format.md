<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0058 — One Store Format; Legacy Stores Still Read

**Status:** implemented
**App:** yb, yb-core, yubiblob (repo-wide)
**Implemented in:** 2026-12-20

(0057 is left to the NFC spec announced by specs 0054 and 0055.)

**Amended on 2026-12-21 (spec 0059, "No quantum claim"):** yb uses no
post-quantum algorithm, so its texts no longer claim that the store
resists quantum computers.  There is "the store" and "the legacy store"
(which used ECDH); the words and messages below are the amended ones.

## Problem

yb has two store formats, and presents them as a choice:

- `yb format --post-quantum` and the guided format's first answer make a
  store whose keys come from the security key's FIDO2 application
  (spec 0028);
- `yb format` without `--post-quantum`, and the guided format's second
  answer, make a store protected by the PIV application, with P-256 ECDH
  and ECDSA (specs 0006, 0033).

What is wrong with that:

1. **The name.**  "Post-quantum" suggests post-quantum (public-key)
   algorithms, such as ML-KEM.  The store uses none.  The legacy store is
   the one that relies on public-key cryptography that a future quantum computer could break (ECDH).
2. **The choice.**  There is no reason left to make a legacy store on a
   system where the current mechanism works.  Offering it invites users
   to pick the less secure store, and the non-interactive `yb format`
   even picks it by default.
3. **The docs** describe the legacy mechanism as yb's model, and
   describe the management key of a current store inaccurately: the copy
   kept in PRINTED, unlocked by the PIV PIN, is not "unwrapped with the
   FIDO2 output"; that is the copy in the store's descriptor.
4. **Windows** (spec 0041 phase 2, not done) cannot use the current
   mechanism yet: there, the legacy format is the only one possible.

## Goals

- G1. **Words.**  User-facing texts (CLI messages and help, the guided
  format, README, crate READMEs, man pages, libyubiblob's header
  comments, docs) no longer call stores "post-quantum" or "PQ", and give
  no technical detail of the mechanisms:
  - the store: protected by the security key's FIDO2 application (no
    claim about quantum computers: yb uses no post-quantum algorithm);
  - the legacy store, which used ECDH: less secure, it relies on
    public-key cryptography that a future quantum computer could break.
- G2. **One format.**  `yb format`, guided or not, makes stores of the
  current mechanism only, except on Windows (G5).
- G3. **Legacy stores are still read** (and written, and checked), with a
  short warning on standard error, once per command.
- G4. **Old scripts keep working:** `--post-quantum` is still accepted,
  hidden, deprecated, without effect.
- G5. **Windows, temporarily:** `yb format` keeps making legacy stores
  there, the only possible ones, with the warning, until spec 0041
  phase 2.
- G6. **The management key is described as the code handles it** (S6).
- G7. **Tests keep testing legacy reading,** with legacy stores made
  through yb-core's library API instead of the CLI; every invariant
  keeps valid regression tests.
- G8. **The roadmap records the decision** not to build a post-quantum
  public-key mechanism now (S8).

## Non-goals

- Renaming Rust identifiers, store-format constants or libyubiblob's C
  API/ABI names (`StoreKind::PostQuantum`, `PQ_MAGIC`,
  `YUBIBLOB_KIND_POST_QUANTUM`, …).  Only their doc comments change.
  New code prefers neutral version names ("v2", "legacy").
- A migration command from legacy to current stores.
- Anything new in libyubiblob's ABI; libyubiblob prints nothing.
- Rewriting older specs: they keep the words of their time.
- Spec 0041 phase 2 (the current mechanism on Windows).
- KeePassYB's texts (another repository).

## Specification

### S1. Words in user-facing texts

- "post-quantum store" becomes "store", and the other kind "legacy
  store"; only the legacy store is named where they must be told apart
  (`ls -l` prints "legacy store", `fsck` "Store: legacy, …").
- When a text explains the difference, it uses G1's two sentences and
  nothing more technical.  The FIDO2 PIN and the touches stay named:
  users need them.
- `file(1)`'s descriptions ("yblob post-quantum object store image
  data") are quoted as `file` prints them, as the historical name: they
  are registered upstream.

### S2. `yb format` on Unix (not Windows)

- **Guided** (bare `yb format` in a terminal): no question about the kind
  of store.  After the device report, the flow says once what it makes
  (a store protected by the FIDO2 application: the PIN and a touch per
  blob), then continues as spec 0055's flow for the
  current mechanism.
- **Flag-driven** (any format flag, `--yes`, or no terminal): the flow of
  today's `yb format --post-quantum`: the management key from
  `YB_MANAGEMENT_KEY`, the FIDO2 PIN already set.
- `--key-slot`, `--generate`, `--subject` and `--protect` applied to the
  legacy format only: hidden from the help, and refused when given
  ("… applied to legacy stores, which yb no longer creates"), before
  anything is written.
- `--post-quantum`: accepted, hidden, no effect; it no longer counts as a
  format flag (a bare `yb format --post-quantum` in a terminal is guided).
  yb says on standard error: `Warning: --post-quantum is deprecated and
  has no effect`.

### S3. `yb format` on Windows

- As before this spec: the legacy format, guided or flag-driven, with
  every legacy flag.  No kind question (none was asked on Windows).
- Before anything else, the warning: `Warning: on Windows, yb creates
  legacy stores: less secure, they rely on public-key cryptography that a future quantum computer could break.
  yb's store comes to Windows later (spec 0041).`
- `--post-quantum`: hidden, no effect, with `Warning: --post-quantum is
  deprecated and has no effect`.
- Temporary: spec 0041 phase 2 removes S3.
- `cfg(windows)` selects S3; the legacy format code itself is compiled
  on every system (it is what Windows ships, and the tests of every
  system exercise it, G7).

### S4. Reading legacy stores

- `yb ls`, `fetch`, `store`, `rm` and `fsck` on a legacy store print, on
  standard error, once per command:
  - Unix: `Warning: this is a legacy store: less secure, it relies on
    public-key cryptography that a future quantum computer could break.  Consider moving its blobs to
    a new store (yb format).`
  - Windows: the first sentence only (no other store is possible there).
- `--quiet` suppresses it (scripts asked for silence; `yb fsck` still
  says "legacy" in its report).
- Shell completion never prints it.
- libyubiblob prints nothing; its doc comments say what a legacy store
  is (G1).  No new symbol.

### S5. libyubiblob

- Doc comments only (they become the header's): `YUBIBLOB_KIND_LEGACY`
  and `YUBIBLOB_KIND_POST_QUANTUM` (name kept) described with G1's words;
  the open flags and statuses that say "post-quantum store" say "a
  store" (or "not a legacy store").  ABI version
  unchanged.

### S6. The management key, described as the code does it

What the code does (yb-core `orchestrator::post_quantum`,
`auxiliaries::enable_pin_protected_management_key`, yb
`cli::format_pq`):

- A store of the current mechanism keeps, **in its descriptor**, a copy
  of the PIV management key, wrapped (AES-256-GCM) with a key derived
  from the FIDO2 `hmac-secret` output (`wrap_management_key`); a write
  unwraps it with a touch and checks it against the card
  (`unwrap_management_key`, invariant 0015).
- The guided format (spec 0055) also keeps the key **in PRINTED** (the
  ykman "PIN-protected" layout), unlocked by the PIV PIN, when it
  replaces the factory key or when yb already kept it there
  (`enable_pin_protected_management_key`): this copy is read with the PIV
  PIN, never with the FIDO2 output.  It is intended: it lets the PIV
  application be recovered or reset after a FIDO2 reset (always needed on
  an eToken, spec 0054 S7).
- Docs that say otherwise are corrected.

### S7. Tests

- Legacy stores used by reading tests are made with yb-core
  (`Store::format`, `generate_certificate`/`generate_key`,
  `enable_pin_protected_management_key`), or come from the existing
  fixtures:
  - the tier-2 CLI harness (`yb_cli_tests`), whose `Fixture::format`
    ran `yb format -g`;
  - `scripts/check-libyubiblob`, which ran `yb format --generate
    --protect`: a yb-core example, `legacy_store_fixture` (feature
    `virtual-piv`, a test tool, not shipped), writes the fixture;
  - `yb self-test`, which ran `yb format --generate`: it creates the
    legacy store with yb-core (the current mechanism needs a touch per
    write, which a 200-operation unattended run can't have).
- Tests of the legacy format code (`format::run_legacy`,
  `guided::run_legacy`: specs 0022, 0023, 0054, 0055) call it directly:
  it still ships on Windows, and invariants 0008 and 0009 rest on it.
- New tests: on Unix, `format::run` with legacy flags is refused and
  writes nothing; `--post-quantum` has no effect; the guided flow asks no
  kind question; a legacy store's command prints the warning once, not
  with `--quiet`.
- No hidden switch or environment variable re-enables the legacy format
  in the CLI.

### S8. Roadmap: post-quantum public-key mechanism (deferred)

`TODO.md` gets a deferred item, "PQC public-key mechanism (ML-KEM in
PIV)":

- Decision: no implementation now; stay symmetric-only and retire legacy.
- Reasons: it adds no security for stored data; new algorithms would
  need a hybrid design (more code); ML-KEM in PIV exists only on the
  coming YubiKey 6, and the eToken/IDPrime PIV 4.0 has none; it would
  lose touch-gated unlock on the eToken, whose PIV side has no touch.
- Revisit if a real need appears: PIV-only targets (no FIDO2:
  enterprise/government PIV/CAC cards, FIDO2 disabled; one PIN; no
  CCID/HID interplay like the eToken lock-up seen 2026-12-20); encrypting
  or adding secrets without the token present; multi-token or recipient
  sharing (backup token, colleague).
- If done: a second key source for the same store format, not a
  replacement; hybrid ML-KEM plus a classical curve.

## Implementation notes (2026-12-20)

- **Where:** `yb/src/cli/format.rs` (`run`, `run_legacy`,
  `run_legacy_with_output`, the hidden flags, `POST_QUANTUM_DEPRECATED`,
  `LEGACY_FORMAT_WARNING`), `guided.rs` (`run`, `begin`, `run_legacy`; the
  kind menu and `wizard::looks_like_a_pin` removed), `format_pq.rs` (the
  legacy-flag refusal, words), `util.rs` (`LEGACY_STORE_WARNING`,
  `warn_legacy_store`, once per process through an `AtomicBool`), called
  by `store`, `fetch`, `list`, `remove` and `fsck`; `self_test.rs`
  (`format_legacy_store`); `gen_man.rs`; yb-core messages (`fido2`,
  `store`, `orchestrator`, `report`); yubiblob doc comments.
- **Warnings, exactly:**
  - legacy store (Unix): `Warning: this is a legacy store: less secure,
    it relies on public-key cryptography that a future quantum computer could break.  Consider moving
    its blobs to a new store (yb format).`  (Windows: the
    first sentence.)
  - `--post-quantum`: `Warning: --post-quantum is deprecated and has no
    effect`.
  - `yb format` on Windows: S3's text.
  - legacy flags (Unix): `--key-slot, --generate, --subject and
    --protect applied to legacy stores, which yb no longer creates`, with
    `Try: drop them: yb format makes a store without them`.
- **The legacy format stays compiled everywhere** (S3), as public
  functions of the yb library, and its tests (specs 0022, 0023, 0054,
  0055, invariants 0008 and 0009) call `run_legacy` and
  `guided::run_legacy` directly instead of being removed: the code ships
  on Windows.  The CLI reaches it on Windows only (invariant 0025).
- **Tests:** `yb/tests/one_format_tests.rs` (refusals, the binary, the
  help, the warning once, `--quiet`); `yb-fido2-emulator/tests/
  guided_format_tests.rs` (the guided format, no kind question, a store
  of the current mechanism, through the emulator's socket; adds `yb` as a
  dev-dependency of that crate); the tier-2 harness's legacy fixtures and
  `pq_*` format tests updated (it runs with `--test-threads 1`: its
  emulator socket is process-wide, as before).
- **Other words:** `yb fsck` prints `Store: <n> objects, age <n>`, `yb
  ls -l` no kind line (a legacy store: `legacy store`); Windows refusals
  say `this store is not supported on Windows yet (only legacy stores
  are)`.  libyubiblob says "a store (not a legacy one)".  `yb fsck`'s `a copy, wrapped by FIDO2` (the descriptor's copy)
  is accurate and kept.
- **Fixed on the way:** `yb rotate-management-key` on a store of the
  current mechanism printed a run of spaces inside its message (a missing
  line continuation).
- **Not changed:** the invariants' names that say "post-quantum" (0014,
  0016; their files are referenced by tests and specs), older specs,
  internal comments, and the "Not guaranteed" caveat of the invariants'
  README: CTAP protects the FIDO2 PIN and `hmac-secret` values on the
  USB link with ECDH P-256, which a recording could expose to a future
  quantum computer (spec 0028, "Threat model").

## Invariants

- **0008 (format never strands blobs):** now about the legacy format,
  which only Windows ships, and `yb store` on a legacy store.  Wording
  updated; tests unchanged (they call the legacy format directly).
- **0009 (the management key is never lost):** `yb format --protect` is
  Windows-only; the switch is also the guided format's (all systems) and
  `yb rotate-management-key`'s.  Wording updated; tests unchanged.
- **New, 0025 (yb never creates a legacy store outside Windows):** a
  documented guarantee of this spec; regression tests: S7's refusal and
  guided tests.

## Open questions

- None blocking.

## References

- Specs 0006, 0033 (legacy encryption and signatures), 0022, 0023
  (format), 0028 (the current mechanism), 0041, 0043 (Windows), 0054
  (eToken), 0055 (guided format).
- Invariants 0005, 0008, 0009, 0015.
