<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0022 — A Reset Leaves No Private Key

**Sources:** spec 0054 (S7)

## Invariant

After yb resets a token's PIV application, every PIV key slot (9A, 9C,
9D, 9E and the retired slots 82–95) fails GENERAL AUTHENTICATE: no
private key is left, 9E included.  On an eToken, the reset never blocks
the PIN or the PUK, and it checks the PUK before changing anything else.

## Why

A private key left behind after a "factory reset" is still usable by
whoever holds the token: SAC's own reset misses the 9E key.  Blocking an
eToken's PUK is unrecoverable without Thales, and a reset stopped by a
wrong PUK after deleting keys would leave a half-reset token.

## Where the code keeps it

- `PcscSession::etoken_reset` (`piv/family/etoken.rs`): the PUK first
  (RESET RETRY COUNTER), then every container `DF35` lists that is a PIV
  key slot, the management key, PRINTED last.
- `HardwarePiv::reset_piv`: the eToken path never blocks;
  `reset_blocked_piv` refuses on an eToken.  A YubiKey's RESET erases
  every key.

## Regression tests

- `rust/yb-core/tests/virtual_etoken_tests.rs`: `reset_leaves_no_private_key`, `reset_checks_the_puk_first`
- `rust/yb-core/tests/virtual_piv_tests.rs`: `reset_piv_restores_the_factory_state`
