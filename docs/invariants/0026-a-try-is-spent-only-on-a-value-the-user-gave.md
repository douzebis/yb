<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0026 — A Try Is Spent Only on a Value the User Gave

**Sources:** spec 0059 (S1, "Invariants"), spec 0060 (S6), spec 0063 (S1)

## Invariant

yb spends a credential's try only on a value the user typed or chose
(Enter, where the prompt says what Enter means).  No automatic attempt
at a factory PIN, PUK or management key:

- the PIV PIN is verified only once the user typed it (or gave it with
  `YB_PIN`); Enter at "PIV PIN:" shows a hint and sends nothing;
- the FIDO2 PIN is verified only once typed;
- on an eToken, the PUK is never sent an APDU (no VERIFY, CHANGE
  REFERENCE DATA or RESET RETRY COUNTER);
- the management key is tried only when it was given (`YB_MANAGEMENT_KEY`),
  typed, chosen with Enter ("Management key (Enter: the factory key):"),
  or read from yb's own record in PRINTED; the guided format never tries
  the factory key by itself;
- a deactivated eToken management key is never tried (spec 0060 S6);
- on an eToken, the touch cycles repeat the FIDO2 PIN exchange with the
  value given, which spends no try (spec 0063).

Values the device reports (a YubiKey's factory PIN, PUK and management
key, from GET METADATA) are used without asking: they cannot be wrong,
so no try is spent.

## Why

An eToken has 5 PIN tries, 5 PUK tries (a blocked PUK needs Thales) and
16 management key tries (blocked for good); a FIDO2 PIN has 8 and no
unblocking code.  A try spent on a guess is a try the user didn't decide
to spend.

## Where the code keeps it

- `rust/yb/src/cli/wizard.rs`: `piv_pin`, `fido2_pin`, `management_key`
  (each verifies a value only after the prompt returned it);
- `Context::management_key_kept_or_given` (yb-core): the resolver without
  the factory key;
- `rust/yb/src/cli/guided.rs`: `ask_puk` (nothing on an eToken);
- `PcscSession::etoken_authenticate`: a deactivated key is refused before
  any APDU of the authentication.

## Limits

- The non-guided commands keep their resolver (spec 0022 §1 step 4): the
  factory key is tried when nothing else is given, on an eToken only with
  every try left (invariant 0024 and spec 0054 S4).

## Regression tests

- `rust/yb-fido2-emulator/tests/guided_format_tests.rs`: `no_try_is_spent_on_a_value_the_user_did_not_give`, `enter_at_the_pin_gives_the_hint_and_spends_no_try`, `factory_etoken_with_a_fido2_pin_matches_the_mock_up`, `a_wrong_fido2_pin_says_the_tries_left`
- `rust/yb/tests/etoken_cli_tests.rs`: `guided_format_on_a_fresh_etoken`, `a_deactivated_management_key_is_reported`
- `rust/yb-core/tests/virtual_etoken_tests.rs`: `a_deactivated_key_is_detected_and_not_tried`
- `rust/yb-fido2-emulator/tests/etoken_touch_path_tests.rs`: `the_cycles_spend_no_pin_try`
- `rust/yb/tests/mount_fs_tests.rs`: `a_pin_changed_under_the_mount_is_dropped_and_asked_again` (a mount's cached PIN, refused, is never tried again, spec 0062 S8a)
