<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0029 — A Working or Busy eToken Is Never Reset

**Sources:** spec 0064 (S2, S3, "Invariants")

## Invariant

At discovery, yb resets an eToken's USB connection only when the token is
wedged: never when it answers, nor when another program waits on it.
It writes nothing to the token's FIDO2 side unless it is wedged, and its
direct probe sends one CCID command at most:

- a token that answers the probe, or that pcscd shows working, is left
  alone;
- a token busy with a FIDO2 request (the probe accepted, unanswered) is
  waited for, with its `hidraw` opened read-only, up to 35 s; only a
  token still silent past its own 30 s timeout is reset;
- no second command is sent while the first is unanswered.

## Why

A reset ends any other program's pending FIDO2 request; a CTAPHID
`INIT` written during one breaks it (spec 0064, `yb-etoken-rawC.log`); a
second outstanding CCID command wedges the bridge (spec 0063, H).

## Where the code keeps it

- `piv/recovery.rs`: `check`, `direct_path`, `direct_probe`
  (one command, the same command's reply waited for), `drain_and_reset`
  (only on a wedged verdict);
- `piv/hardware.rs`: `HardwarePiv::list_readers` runs the check once,
  before its first PC/SC call.

## Limits

- The PC/SC path trusts pcscd's `UNAVAILABLE` and `MUTE`.
- A yb killed outright during its busy wait leaves its command
  outstanding; the next probe is then a second one: it reads the older
  reply, says wedged, and recovers.

## Regression tests

- `rust/yb-core/tests/etoken_recovery_tests.rs`: `a_healthy_token_is_left_alone`, `a_busy_token_is_waited_for_without_writing`, `pcscd_s_working_reader_is_left_alone`, `pcscd_gone_is_not_a_lock_up`, `a_wedged_token_is_drained_reset_and_listed`
