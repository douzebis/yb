// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0058: `yb format` makes stores of the current mechanism only
//! (legacy stores on Windows, for now); legacy stores are still read, with
//! a warning once per command.  Legacy stores are made with yb-core, never
//! through `yb format`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;
use yb::cli::format::FormatArgs;
use yb_core::piv::virtual_piv::fixtures;
use yb_core::store::Store;
use yb_core::{store_blob, Compression, Encryption, PivBackend, StoreOptions, VirtualPiv};

const MGMT: &str = "010203040506070801020304050607080102030405060708";
const PIN: &str = "654321";

/// A YubiKey with a legacy store holding the blob `present`, made with
/// yb-core; the fixture's path.
fn legacy_card(dir: &TempDir) -> PathBuf {
    let piv = VirtualPiv::from_fixture_yaml(fixtures::WITH_KEY).unwrap();
    let reader = piv.reader_name();
    piv.generate_certificate(&reader, 0x82, "CN=Test", MGMT, None)
        .unwrap();
    let mut store = Store::format(&reader, &piv, 4, 0x82, MGMT).unwrap();
    let plain = StoreOptions {
        encryption: Encryption::None,
        compression: Compression::None,
    };
    store_blob(&mut store, &piv, "present", b"x", plain, MGMT, Some(PIN)).unwrap();
    let path = dir.path().join("card.yaml");
    piv.save_fixture(&path).unwrap();
    path
}

/// Run `yb` on the simulated YubiKey, without a terminal.
fn yb(card: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_yb"))
        .env("YB_FIXTURE", card)
        .env("YB_PIN", PIN)
        .env_remove("YB_MANAGEMENT_KEY")
        .arg("--allow-defaults")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

/// Reading a legacy store: one warning per command, on standard error,
/// whatever the command reads; none with `--quiet` (S4).
#[test]
fn legacy_store_warns_once_per_command() {
    let dir = TempDir::new().unwrap();
    let card = legacy_card(&dir);
    for args in [
        &["ls"][..],
        &["ls", "-l"],
        &["fetch", "--stdout", "present"],
        &["fsck"],
        &["rm", "present"],
    ] {
        let out = yb(&card, args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{args:?}: {stderr}");
        assert_eq!(
            stderr
                .matches(
                    "Warning: this is a legacy store: less secure, it relies on public-key \
                          cryptography that a future quantum computer could break."
                )
                .count(),
            1,
            "{args:?}: {stderr}"
        );
        assert!(!stderr.contains("post-quantum"), "{args:?}: {stderr}");
    }
}

#[test]
fn quiet_silences_the_legacy_store_warning() {
    let dir = TempDir::new().unwrap();
    let card = legacy_card(&dir);
    let out = yb(&card, &["--quiet", "ls"]);
    assert!(out.status.success());
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `--post-quantum` no longer selects anything: not a format flag (S2).
#[test]
fn post_quantum_is_not_a_format_flag() {
    let args = FormatArgs {
        post_quantum: true,
        ..Default::default()
    };
    assert!(args.has_no_format_flags());
    assert!(!args.has_legacy_flags());
}

/// Invariant 0025: outside Windows, `yb format` refuses the legacy
/// format's flags before writing anything, and never makes a legacy store.
#[cfg(not(windows))]
#[test]
fn legacy_flags_are_refused_and_write_nothing() {
    use std::sync::Arc;
    use yb_core::Context;
    let legacy = [
        FormatArgs {
            generate: true,
            ..Default::default()
        },
        FormatArgs {
            protect: true,
            ..Default::default()
        },
        FormatArgs {
            key_slot: Some("0x82".to_owned()),
            ..Default::default()
        },
        FormatArgs {
            subject: Some("CN=x".to_owned()),
            ..Default::default()
        },
        FormatArgs {
            generate: true,
            post_quantum: true,
            yes: true,
            ..Default::default()
        },
    ];
    for args in legacy {
        let piv = Arc::new(VirtualPiv::from_fixture_yaml(fixtures::WITH_KEY).unwrap());
        let ctx = Context::with_backend(piv.clone(), Some(PIN.to_owned()), false).unwrap();
        let err = yb::cli::format::run(&ctx, &args).unwrap_err();
        assert!(
            format!("{err:#}").contains("which yb no longer creates"),
            "{args:?}: {err:#}"
        );
        assert_eq!(piv.write_count(), 0, "{args:?}");
        assert!(Store::from_device(&piv.reader_name(), piv.as_ref()).is_err());
    }
}

/// Invariant 0025, through the binary: no flag or answer makes a legacy
/// store; without legacy flags, the format of the current mechanism stops
/// on the factory management key, before writing.
#[cfg(not(windows))]
#[test]
fn yb_format_never_makes_a_legacy_store() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("card.yaml");
    std::fs::write(&path, fixtures::WITH_KEY).unwrap();
    for args in [
        &["format", "-g"][..],
        &["format", "--generate", "--protect"],
        &["format", "--yes", "-g", "-k", "0x82"],
    ] {
        let out = yb(&path, args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(
            stderr.contains("which yb no longer creates"),
            "{args:?}: {stderr}"
        );
        assert_untouched(&path, &format!("{args:?}"));
    }
    let out = Command::new(env!("CARGO_BIN_EXE_yb"))
        .env("YB_FIXTURE", &path)
        .env("YB_PIN", PIN)
        .env("YB_MANAGEMENT_KEY", MGMT)
        .args(["--allow-defaults", "format", "--post-quantum", "--yes"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("Warning: --post-quantum is deprecated and has no effect"),
        "{stderr}"
    );
    assert!(stderr.contains("factory default"), "{stderr}");
    assert_untouched(&path, "a refused --post-quantum format");
}

/// The simulated YubiKey still as `fixtures::WITH_KEY` has it: no store,
/// no certificate, no management key kept in PRINTED.
#[cfg(not(windows))]
fn assert_untouched(path: &Path, case: &str) {
    let piv = VirtualPiv::from_fixture(path).unwrap();
    let reader = piv.reader_name();
    assert!(
        piv.read_object(&reader, 0x5F_0000).is_err(),
        "{case}: a store"
    );
    assert!(
        piv.read_certificate(&reader, 0x82).is_err(),
        "{case}: a certificate"
    );
    assert!(
        piv.read_object(&reader, yb_core::auxiliaries::OBJ_PRINTED)
            .is_err(),
        "{case}: PRINTED"
    );
    piv.authenticate_management_key(&reader, MGMT)
        .unwrap_or_else(|e| panic!("{case}: the management key changed: {e:#}"));
}

/// The help shows neither the deprecated flag nor the legacy format's
/// (S2).
#[cfg(not(windows))]
#[test]
fn format_help_hides_legacy_and_deprecated_flags() {
    let out = Command::new(env!("CARGO_BIN_EXE_yb"))
        .args(["format", "--help"])
        .output()
        .unwrap();
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{help}");
    for flag in [
        "--post-quantum",
        "--generate",
        "--protect",
        "--key-slot",
        "--subject",
    ] {
        assert!(!help.contains(flag), "{flag} in:\n{help}");
    }
    assert!(help.contains("--object-count"), "{help}");
}
