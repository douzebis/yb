<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0012 — A Simulated YubiKey Only in Test Builds

**Sources:** spec 0034 G3

## Invariant

Only a yb built with the `test-fixture` feature uses the simulated
YubiKey named by `YB_FIXTURE`; every other build ignores the variable and
uses real YubiKeys.

## Why

In a user's environment, a stray `YB_FIXTURE` would silently redirect
yb, and the secrets it stores, to a file.

## Where the code keeps it

- `yb_core::fixture_path` and `yb_core::open_backend`, the only readers
  of the variable.

## Limits

- The NixOS VM test also runs the packaged `yb` with `YB_FIXTURE` set to
  a nonexistent file and expects success (`nixpkgs/nixos/tests/yb.nix`).

## Stores (spec 0028), not legacy ones

The same for the FIDO2 emulator: only a `test-fixture` build has the
module that reads `YB_FIDO2_SOCKET` (`yb_core::fido2::socket`), and
`Device::open_with_io` exists only in test builds; any other build talks
to real FIDO2 devices.

## Libraries loaded at run time (spec 0066)

The same for `YB_TEST_LIBRARY_ENV_ONLY`, which makes yb look for
libfido2 and libpcsclite only where `YB_LIBFIDO2` and `YB_LIBPCSCLITE`
say: only a `test-fixture` build honors it
(`yb_core::sys::restrict_for_tests`); any other build ignores it, so a
stray variable can't make yb miss a library it would find.

## Regression tests

- `rust/yb-core/src/piv/mod.rs`: `fixture_path_follows_the_feature`
- `rust/yb-core/src/sys/mod.rs`: `env_only_follows_the_feature`
