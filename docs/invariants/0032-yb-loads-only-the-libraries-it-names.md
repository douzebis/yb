<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0032 — yb Loads Only the Libraries It Names, from the Places It Documents

**Sources:** spec 0066 (S2.2, "Invariants")

## Invariant

yb loads at run time only libfido2 and libpcsclite (Linux and the BSDs;
macOS and Windows link their system PC/SC library), and looks for each,
in this order, only in:

1. the path in `YB_LIBFIDO2` or `YB_LIBPCSCLITE`, unless the process runs
   in secure-execution mode (setuid, setgid, file capabilities), where
   the environment is ignored, and unless the variable is empty;
2. the path recorded when yb was built (`YB_RECORDED_LIBFIDO2`,
   `YB_RECORDED_LIBPCSCLITE`, from pkg-config or `YB_LIBFIDO2_PATH` /
   `YB_LIBPCSCLITE_PATH`);
3. the library's soname (`libfido2.so.1`, `libpcsclite.so.1`), found by
   the dynamic loader;
4. on macOS, the Homebrew and MacPorts directories.

A library that lacks one of the functions yb uses is skipped, as if it
were not there.  When none loads, the operation that needs it fails with
`LibraryMissing`, naming every place tried and how to install the
library; nothing else is tried.

## Why

A library yb loads runs with the user's rights, on the user's secrets:
where it comes from must be what the documentation says.  The
environment must not redirect a privileged yb, as glibc ignores
`LD_LIBRARY_PATH` in the same case.  The recorded path ties a packaged yb
to the library it was built and tested with (on Nix, a store path the
package's closure keeps).

## Where the code keeps it

- `rust/yb-core/src/sys/mod.rs`: `candidates` (the order),
  `secure_execution`, `load` (the first that loads and has every symbol),
  `dynamic_library!` (the one place a library is opened);
- `rust/yb-core/src/fido2/ffi.rs`, `rust/yb-core/src/pcsc/ffi.rs`: the
  two libraries' `LibrarySpec`s;
- `rust/yb-core/build.rs`: the recorded paths.

## Limits

- The dynamic loader's own search (step 3) follows the system's rules
  (`LD_LIBRARY_PATH` outside secure-execution mode, `ld.so.conf`, the
  binary's RUNPATH).
- A test build honors `YB_TEST_LIBRARY_ENV_ONLY` (invariant 0012), which
  keeps step 1 only.

## Regression tests

- `rust/yb-core/src/sys/mod.rs`: `the_environment_comes_first_then_the_recorded_path_then_the_soname`, `the_environment_is_ignored_in_secure_execution_mode`, `an_empty_variable_is_no_path`, `a_library_lacking_a_symbol_is_skipped`, `nothing_found_lists_every_place_tried`
- `rust/yb/tests/missing_library_tests.rs`: `without_libfido2_only_fido2_operations_fail`
