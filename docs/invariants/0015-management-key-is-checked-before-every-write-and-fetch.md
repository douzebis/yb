<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0015 — The Management Key Is Checked Before Every Write and Fetch

**Sources:** spec 0028 (D7, D11), spec 0056 (S5)

## Invariant

Every `yb store`, `yb fetch` and `yb rm` of a post-quantum store, and
`yb fsck --seals`, unwraps the store's copy of the management key with the
FIDO2 key (in the same touch as the blob's key) and authenticates to
the card with it before anything else.  If the card rejects it, the
command stops with exit status 4, returns nothing and writes nothing.

In a libyubiblob session opened with `YUBIBLOB_OPEN_CACHE_MANAGEMENT_KEY`
(spec 0056 S5), the key is unwrapped once, at the session's first
assertion, and kept; it is still authenticated to the card before every
write and fetch, and a key the card refuses is dropped and the operation
stops.  The `yb` command keeps unwrapping per command.

## Why

An attacker without the FIDO2 PIN can write to the store only after a
PIV reset, which sets the factory management key; they cannot restore
the original key, which only the YubiKey's FIDO2 application can
unwrap.  The mismatch reveals the reset, whatever objects they write
back.

## Where the code keeps it

- `PostQuantumProtection::assert` and `management_key`
  (`checked_management_key`), used by `protect`, `open` and the
  commands; `IntegrityError::ManagementKeyMismatch` maps to status 4.

## Limits

- A user who changes the key with another tool sees the same error
  until `yb management-key set`.
- Reads without the PIN (`yb fetch --no-check`,
  `yubiblob_fetch_unencrypted`, spec 0044) skip this check: they need no
  FIDO2, write nothing, and return only unencrypted blobs, with a
  warning (invariant 0006).

## Regression tests

- `rust/yb-fido2-emulator/tests/post_quantum_protection_tests.rs`: `piv_reset_is_detected`
- `rust/yb-piv-harness/src/bin/yb_cli_tests.rs`: `pq_piv_reset_exits_4`, `pq_management_key_set`
- `rust/yb-fido2-emulator/tests/post_quantum_protection_tests.rs`: `cached_key_is_checked_against_the_card`
- `rust/yb-fido2-emulator/tests/yubiblob_tests.rs`: `cached_management_key_saves_touches`
