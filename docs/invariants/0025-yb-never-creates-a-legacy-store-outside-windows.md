<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0025 — yb Never Creates a Legacy Store Outside Windows

**Sources:** spec 0058 (S2, S3, S7)

## Invariant

Outside Windows, `yb format`, guided or not, makes only stores of the
current mechanism (safe against future quantum computers, because they
use only symmetric cryptography).  No flag, answer or environment
variable makes a legacy store: the legacy format's flags (`--key-slot`,
`--generate`, `--subject`, `--protect`) are refused before anything is
written, `--post-quantum` has no effect, and the guided format asks no
question about the kind of store.

On Windows, until the current mechanism is supported there (spec 0041
phase 2), `yb format` makes legacy stores, after a warning.

## Why

A legacy store is less secure: it relies on public-key cryptography
that is not (yet) quantum-safe.  Offering it where the current
mechanism works invites the weaker choice.

## Where the code keeps it

- `cli::format::run` and `cli::guided::run`: on every system but
  Windows (`cfg(windows)`), they go to `cli::format_pq`, whose
  `run_flags` refuses the legacy flags first.  The legacy format
  (`format::run_legacy`, `guided::run_legacy`) is reached from the CLI on
  Windows only.

## Limits

- yb still reads and writes legacy stores (with a warning, spec 0058
  S4), and the legacy format code is compiled everywhere: tests and
  yb-core's API can still make legacy stores.

## Regression tests

- `rust/yb/tests/one_format_tests.rs`: `legacy_flags_are_refused_and_write_nothing`, `yb_format_never_makes_a_legacy_store`, `post_quantum_is_not_a_format_flag`
- `rust/yb-fido2-emulator/tests/guided_format_tests.rs`: `guided_format_makes_a_quantum_safe_store_without_asking`
