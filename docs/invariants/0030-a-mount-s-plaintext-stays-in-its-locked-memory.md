<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0030 — A Mount's Plaintext Stays in Its Locked Memory

**Sources:** spec 0062 (S6, "Invariants")

## Invariant

The plaintext a `yb mount` holds (the content of each file read or
written) is kept only in the mount process's memory: locked against
swapping where the user's limit allows, zeroized when dropped, never
written to disk, and never in the kernel's page cache (every file is
served in direct I/O).  It is all dropped, with the cached management key,
at unmount and when the security key is removed.  The process is not
dumpable.

## Why

The store exists so that secrets don't sit in plaintext on disk (spec
0062, "Problem").  A mount that let the page cache, swap or a core dump
hold them would bring back exactly what `yb fetch -o /tmp/...` did.

## Where the code keeps it

- `rust/yb/src/cli/mount/secret.rs`: `SecretBuf` (locked, zeroized,
  zeroized again when it grows into a new allocation);
- `rust/yb/src/cli/mount/mod.rs`: every `open` and `create` reply has
  `FOPEN_DIRECT_IO`; `prctl(PR_SET_DUMPABLE, 0)` before mounting;
  `forget_everything` after the main loop ends;
- `rust/yb/src/cli/mount/fs.rs`: `StoreFs::forget_everything`.

## Limits

- `mlock` is best effort: past the user's `RLIMIT_MEMLOCK`, buffers stay
  unlocked.
- While mounted, any process running as the user that can see the mount
  can read the files (an unlocked vault, S6); the documentation says so.
- The copies a program makes of what it reads are that program's.

## Regression tests

- `rust/yb/tests/mount_fuse_tests.rs`: `files_are_served_in_direct_io`
- `rust/yb/tests/mount_fs_tests.rs`: `forgetting_drops_every_content_and_secret`
