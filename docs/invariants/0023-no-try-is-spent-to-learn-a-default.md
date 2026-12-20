<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0023 — No Try Is Spent to Learn a Default

**Sources:** spec 0054 (S8), spec 0055 (S3)

## Invariant

yb never spends a PIN or PUK try to learn whether it is still the
factory value.  On a device that can't tell (an eToken), the default
status is unknown: it is not treated as default, no factory PIN is
filled in, and the user is asked instead (guided `yb format`), told what
a wrong answer costs.

In the guided format (spec 0055), a try is spent only on a value the
user gave, typed or Enter for the factory value, and a wrong answer says
what it cost.

## Why

An eToken has 5 PIN and 5 PUK tries, and a blocked PUK needs Thales.
Probing with the factory values would spend tries on every token whose
credentials were changed.

## Where the code keeps it

- `PivBackend::credential_status`: the eToken's metadata gives tries,
  never a default flag; `Credential::known_default`; `initial_pin`
  fills the factory PIN only when known to be the default.
- The guided format's PUK question (`ask_puk`).

## Limits

- Invariant 0010 then applies only where the device reports default
  status.

## Regression tests

- `rust/yb/tests/etoken_cli_tests.rs`: `no_try_spent_to_learn_defaults`
- `rust/yb-core/tests/virtual_etoken_tests.rs`: `discovery`
- `rust/yb/tests/etoken_cli_tests.rs`: `guided_format_on_a_fresh_etoken`, `guided_format_announces_wrong_answers`
