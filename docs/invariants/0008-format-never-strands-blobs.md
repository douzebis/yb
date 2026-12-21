<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0008 — Format Never Strands Blobs

**Sources:** spec 0022, spec 0054 S11, spec 0058

## Invariant

No failure during the legacy format leaves blobs encrypted for a key
that is no longer on the card, nor a key that does not match its
certificate while a store accepts writes.  `yb store` refuses to write
to a legacy store when the slot key does not match its certificate.

Since spec 0058, the legacy format is what `yb format` runs on Windows
only (invariant 0025); its code, and these tests, run on every system.
A store of the current mechanism has no slot key.

On a family that writes no certificate (an eToken, spec 0054 S11), the
public key yb encrypts for is read from the key itself, so "the key does
not match its certificate" becomes "the slot holds no key": the check
then proves the key works and is P-256.

## Why

A key/certificate mismatch makes every later blob undecryptable, and
was once reached by a failed `--protect` (spec 0022).

## Where the code keeps it

- The checks-first, then ordered changes of the legacy format
  (`cli::format::run_legacy`, `cli::guided::run_legacy`); the
  key/certificate check in `yb store`.

## Regression tests

- `rust/yb/tests/cli_tests.rs`: `format_safety_tests::invariants_hold_for_every_fault`, `failed_certificate_leaves_an_empty_store_that_refuses_writes`, `mismatched_slot_key_is_rejected_before_any_write`
- `rust/yb-core/tests/virtual_etoken_tests.rs`: `store_on_the_etoken_layout`
