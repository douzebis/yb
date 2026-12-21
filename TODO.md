<!--
SPDX-FileCopyrightText: 2025 - 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

- [ ] Add a --pin option (useful for coding automated tests)
- [ ] Add a -i/--in-place to the store subcommand
- [ ] Add non-regression tests
- [ ] Manage additional exceptions to avoid spitting stack traces to the user's
      face
- [ ] Add a `--virtual-piv PATH` option to be able to run tests without a
      physical device. The custom objects (and eventually ECCP256 keypair would
      be stored under the PATH folder)

## Deferred

- [ ] **PQC public-key mechanism (ML-KEM in PIV)** — deferred (spec 0058).
  - Decision: no implementation now; stay symmetric-only and retire the
    legacy mechanism.
  - Reasons: it adds no security for stored data; new algorithms would
    require a hybrid design (more code); ML-KEM in PIV exists only on the
    coming YubiKey 6, and the eToken/IDPrime PIV 4.0 has none; it would
    lose touch-gated unlock on the eToken, whose PIV side has no touch.
  - Revisit if a real need appears:
    - PIV-only targets, without FIDO2: enterprise/government PIV/CAC
      cards, FIDO2 disabled; one PIN; no CCID/HID interplay like the
      eToken lock-up seen 2026-12-20;
    - encrypting or adding secrets without the token present;
    - multi-token or recipient sharing (a backup token, a colleague).
  - If done: a second key source for the same store format, not a
    replacement; hybrid ML-KEM plus a classical curve.
