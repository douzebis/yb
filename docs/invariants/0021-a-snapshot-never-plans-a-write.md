<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0021 — A Snapshot Never Plans a Write

**Sources:** spec 0049, spec 0066 (S3.5)

## Invariant

Every session of yb-core's session layer, yubiblob and libyubiblob is a
snapshot: the store as last read.  A write in a session plans from a
whole read made under its own card lock, never from the snapshot.  With
`if_unchanged` (`YUBIBLOB_STORE_IF_UNCHANGED`,
`YUBIBLOB_REMOVE_IF_UNCHANGED`), it fails with `Changed`
(`YUBIBLOB_ERR_CHANGED`), writing nothing, when the blob in that read
differs from the blob in the snapshot (rewritten, removed, or created
since).

## Why

A snapshot may be stale: another program may have written since.  A
write planned from it could put its copy into objects another blob now
holds, free objects another program reused, or give its copy an age that
does not make it the newer one (spec 0049, "Set aside").

## Where the code keeps it

- `store_blob_with_checked` and `remove_blobs_checked`: the whole read
  under the lock (`reload_for_write`) replaces the store passed in, then
  `before_write` runs on it; `unchanged_since` compares the blob's head
  (bytes and age).
- `session::StoreSession`: a write starts from a copy of the snapshot and
  keeps what the write read (`settle`).

## Limits

- `if_unchanged` compares the blob as it is: a blob created then removed
  since the snapshot (absent both times) passes; nothing written by
  others is lost then.
- Questions answered from the snapshot are as of its last refresh or
  write, by design.

## Regression tests

- `rust/yb-core/tests/concurrency_tests.rs`: `snapshot_sessions_are_serializable`, `a_write_from_a_snapshot_avoids_objects_taken_since`, `a_blob_replaced_since_the_snapshot`, `a_blob_removed_or_created_since_the_snapshot`, `a_store_formatted_again_since_the_snapshot`, `a_store_filled_since_the_snapshot`
- `rust/yb-core/tests/session_tests.rs`: `if_unchanged_is_exact_and_the_copy_follows`
- `rust/yubiblob/tests/rust_api.rs`: `a_vault_from_listing_to_removal`
- `rust/yubiblob/tests/capi.rs`: `a_blob_from_store_to_removal`
