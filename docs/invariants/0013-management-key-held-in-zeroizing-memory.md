<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0013 — The Management Key Is Held in Zeroizing Memory

**Sources:** spec 0034 G1

## Invariant

yb holds the management key only in `Zeroizing` buffers, overwritten
when dropped: from `YB_MANAGEMENT_KEY`, from PRINTED, when
generated, and when decoded for authentication.

A library session's cached management key (spec 0056 S5) is held in
zeroizing memory too, together with the FIDO2 output that unwraps it;
both are zeroized when the cache is cleared
(`yubiblob_session_forget_management_key`, a card that refuses the key)
or the session closes, and locked against swapping where the platform
allows (`mlock` on Unix).

## Why

PIV authenticates the management key on the host, so the key must be in
memory; it should stay there as briefly, and in as few copies, as
possible.

## Where the code keeps it

- The types: `Context::management_key`, `management_key_for_write`,
  `PrintedKeys`, `generate_random_management_key`.

## Limits

- No `mlock`, no core-dump suppression (spec 0034 non-goals).

## Stores (spec 0028), not legacy ones

Also the FIDO2 PIN (`Context`, and the C string given to libfido2),
every `hmac-secret` output, every key derived from them, and the
unwrapped management key are held in zeroizing memory; libfido2 zeroes
its own copies when an assertion is freed.

## Regression tests

- `rust/yb/tests/cli_tests.rs`: `management_key_is_held_in_zeroizing_memory`
- `rust/yb-fido2-emulator/tests/post_quantum_protection_tests.rs`: `cached_key_is_checked_against_the_card`
