<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0009 — The Management Key Is Never Lost

**Sources:** spec 0022, spec 0027, spec 0054 S4, S6, S7, spec 0058

## Invariant

No failure while replacing the management key (the guided `yb format`
replacing a factory key, `yb format --protect` on Windows (spec 0058),
`yb rotate-management-key`) leaves the card with a key that is stored
nowhere: the key the card accepts is always in PRINTED or held by the
caller, and an interrupted switch is completed or undone by the next
write.

On an eToken (spec 0054), the key is kept in PRINTED only (no ADMIN
DATA), the resolver still tries PRINTED's `8A` after `89`, PRINTED
written by another tool is never overwritten, and a reset clears PRINTED
only after setting the factory key back.

## Why

A lost management key makes the store read-only until a PIV reset.

## Where the code keeps it

- `enable_pin_protected_management_key` (new key saved before the
  switch, old key kept in tag `8A`); the repairs in `Context`.

## Regression tests

- `rust/yb/tests/cli_tests.rs`: `rejected_switch_changes_nothing`, `lost_reply_completes_the_switch`, `interrupted_switch_is_recovered_by_the_next_write`, `rotates_a_stored_key`, `rejected_switch_keeps_a_stored_explicit_key`, `rejected_switch_keeps_a_key_only_in_8a`
- `rust/yb/tests/etoken_cli_tests.rs`: `protect_keeps_the_key_in_printed_only`, `foreign_printed_is_left_alone`
- `rust/yb/tests/etoken_cli_tests.rs`: `guided_format_on_a_fresh_etoken`
