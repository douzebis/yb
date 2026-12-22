<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0028 — No eToken FIDO2 Request Stays Pending Past One Cycle

**Sources:** spec 0063 (S1, S2, "Invariants")

## Invariant

On Linux, a FIDO2 request on a Thales eToken Fusion is cancelled at most
2.0 seconds after it started (plus the timer's scheduling delay and the
cancel's answer), then asked again, until the touch or 30 seconds; and
no touch request is abandoned:

- the calling thread blocks every signal but the synchronous ones for
  the whole touch request, so no signal interrupts libfido2's wait;
- each cancel's answer is read before the next call;
- in the CLI, the first SIGINT, SIGTERM or SIGHUP during a touch request
  cancels it (on the timer thread), and yb exits once it ended.

## Why

While the request waits, the eToken's CCID side doesn't answer; pcscd's
read times out after 3.0 s and its next poll wedges the token's USB
bridge (spec 0063, H).  A request ended within 2.0 s leaves about 1 s of
margin.  An abandoned request keeps the CCID side blocked until
something reads the FIDO2 interface again.

## Where the code keeps it

- `fido2/touch.rs`: `Device::touch_request` (the signal block, one
  request at a time), `cycles`, `one_call` and `timer`;
- `fido2/pairing.rs`: `open_etoken` marks the device as an eToken;
- `rust/yb/src/main.rs`: `signals` (the CLI's opt-in and handlers).

## Limits

- Linux only; elsewhere, one call as before.
- The backstop: a call that ignored every cancel ends after 10 s.
- A second signal in the CLI exits at once (the user's choice).
- A process killed outright, including a libyubiblob host that exits on
  a signal handled by another of its threads.

## Regression tests

- `rust/yb-fido2-emulator/tests/touch_cycle_tests.rs`: `a_late_touch_is_caught_by_a_later_cycle`, `no_touch_ends_at_the_limit`, `cancel_touch_ends_an_etoken_request_after_the_hold`, `a_device_that_ignores_cancels_ends_at_the_backstop`
- `rust/yb-fido2-emulator/tests/touch_signal_mask.rs`: `a_held_signal_waits_for_the_end`, `sigint_cancels_on_the_timer_thread`
- `rust/yb/tests/touch_signal_tests.rs`: `sigint_cancels_the_touch`, `a_second_signal_exits_at_once`
