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

- [ ] **Windows: FIDO2 for the store** — not supported for now; releases
  carry no Windows files from 0.9.0 on (spec 0043, paused 2026-12-22).
  Findings of 2026-12-22 (research, `webauthn.h` checked), to lift into
  spec 0041:
  - Since Windows 10 1903, a process that isn't elevated can't open a
    FIDO2 key over HID; it must use `webauthn.dll`.  Microsoft's stated
    reasons: a consistent experience across browsers, one API for every
    transport, the platform reporting the request's origin.  Nothing
    public about malware or phishing.
  - `webauthn.dll` passes **raw `hmac-secret` salts** with
    `WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG` (0x00100000, in the
    GetAssertion options' `dwFlags`; default: hashed as WebAuthn PRF).
    One or two salts per assertion, outputs in `pHmacSecret`.  API
    version 4 or later: about Windows 11 22H2; Windows 10 can't.
    Chromium relies on the flag.  Outputs should equal libfido2's on
    Linux: to confirm with a test vector on real hardware.
  - libfido2's `winhello` backend sets the flag, but never forwards the
    PIN (Windows' dialog asks), and has no cancel, no PIN retries, no
    real getInfo.
  - What yb would give up: its own PIN prompt and attempts check, one
    PIN for PIV and FIDO2, choosing the FIDO2 device by serial (pairing
    by "the key touched", checked by the outputs opening the store).
    The UV state must match the store's creation (CTAP 2.1 keys derive
    other outputs with and without UV).  Creating a non-resident
    credential with `hmac-secret` reportedly fails through
    `webauthn.dll` (libfido2 discussion 731): formatting on Windows is a
    separate problem.
  - Not possible: direct HID without elevation; Windows 10; FIDO2 over
    the USB CCID interface (not exposed by YubiKeys; eToken unverified);
    Windows 11 plugin authenticators; any policy override.  Elevation, or
    a broker installed by an administrator, works but needs admin.
  - Not satisfactory as it stands (Windows' own PIN dialog, no
    attempts check, no pairing by serial): look for better options.
