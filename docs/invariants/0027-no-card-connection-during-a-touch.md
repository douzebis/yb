<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0027 — No Card Connection During a Touch

**Sources:** spec 0063 (S3, "Invariants")

## Invariant

yb holds no PIV connection, sends no PIV command and holds no card lock
(`PivBackend::exclusive`) from `on_touch` to the end of the touch
request, in the CLI and in libyubiblob.  Every path that asks for a
touch (store, fetch, format, `management-key`, `rm`, `fsck --seals`,
libyubiblob's open and write) makes its FIDO2 request first, then talks
to the card.

## Why

While a FIDO2 request waits for a touch, a Thales eToken Fusion's CCID
side answers nothing; a second CCID command sent while one is
unanswered wedges the token's USB bridge until it is replugged (spec
0063, H).  A yb command waiting on the card during its own touch request
would be that first outstanding command, and pcscd's next poll the
second.

## Where the code keeps it

- `orchestrator/mod.rs`: `store_blob_with_checked` protects (touches)
  before `piv.exclusive`; `fetch_blob_with` takes no lock;
- `orchestrator/post_quantum.rs`: `PostQuantumProtection::assert` and
  `management_key`, `rewrap_management_key` and
  `create_post_quantum_store` touch, then use the card;
- `cli/picker.rs`: the eToken's flash thread is dropped (joined) before
  the picker returns.

## Limits

- With the fixture, the picker's flash is a no-op: the flash thread's
  part holds by construction (`HardwareFlash`'s drop joins it), not by
  a test.

## Regression tests

- `rust/yb-fido2-emulator/tests/etoken_touch_path_tests.rs`: `no_card_traffic_while_a_touch_request_runs`
