<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0031 — A Mount Asks at Most One Touch per Encrypted Blob for Reading

**Sources:** spec 0062 (S4, S4b, "Invariants")

## Invariant

Once `yb mount` has read a blob, it serves it from memory until unmount
or until another program changes that blob: no touch and no access to
the key for it.  Each touch opens up to two blobs that need one (two
`hmac-secret` salts per assertion, once the management key is cached),
so reading N such blobs takes at most ⌈N / 2⌉ touches after mounting.

## Why

The mount's point is to stop asking for the security key once it is
unlocked (spec 0062, "Goals"): a program that reads a file again, or
an editor that reloads it, must not make the user touch the key again.

## Where the code keeps it

- `rust/yb/src/cli/mount/fs.rs`: `StoreFs::ensure_loaded` (from memory
  when loaded; else one `fetch_batch` with one more unread encrypted
  blob), `reconcile` (contents dropped only for blobs that changed);
- `rust/yb-core/src/orchestrator/post_quantum.rs`:
  `PostQuantumProtection::fetch_batch`.

## Limits

- A blob another program changed is read again (a touch if needed).
- Unencrypted blobs sealed with their own salt (written by a yb older
  than spec 0062) need a touch at their first read, like encrypted ones.
- After unmount, everything is asked again.

## Regression tests

- `rust/yb/tests/mount_fs_tests.rs`: `mounting_takes_one_touch_and_reads_take_at_most_half`, `another_program_s_write_is_seen_at_the_next_open`
- `rust/yb-fido2-emulator/tests/mount_core_tests.rs`: `with_the_cache_one_touch_opens_two_blobs`
