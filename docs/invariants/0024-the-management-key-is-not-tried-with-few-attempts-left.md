<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0024 — The Management Key Is Not Tried With Few Attempts Left

**Sources:** spec 0054 (S4)

## Invariant

On a device whose management key has a retry counter (an eToken), yb
reads the tries left before every authentication, without spending one,
and doesn't try with 3 or fewer left unless
`--allow-low-management-key-attempts` is given.  It tries the factory
key only with every try left, and each failure's error says how many
remain.

## Why

16 failures block an eToken's management key for good: only Thales (or a
card-management system with its keys) can recover it, and the owner
can't reset the token without it.

## Where the code keeps it

- `PcscSession::etoken_authenticate` (`piv/family/etoken.rs`): the guard,
  process-wide through `set_allow_low_management_key_attempts`, on every
  authentication path.
- `Context::resolve_management_key`: the factory key only with every try
  left.

## Regression tests

- `rust/yb-core/tests/virtual_etoken_tests.rs`: `the_guard_spends_no_try`, `a_wrong_key_costs_one_try_and_says_so`
- `rust/yb/tests/etoken_cli_tests.rs`: `factory_key_not_tried_without_every_try`
