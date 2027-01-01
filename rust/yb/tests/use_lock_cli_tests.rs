// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0066 S3.9.2 — yb's commands and the use lock, on a simulated key
//! that takes it (`YB_FIXTURE_LOCKS`, a private `XDG_RUNTIME_DIR`): an
//! admin command refuses while another program uses the key, and a data
//! command refuses while admin runs.  (One test: `XDG_RUNTIME_DIR` is
//! process-wide.)

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;
use yb_core::piv::virtual_piv::fixtures;
use yb_core::piv::DeviceFamily;
use yb_core::runtime::{device_name, Use, FIXTURE_LOCKS_ENV};
use yb_core::store::Store;
use yb_core::{PivBackend, VirtualPiv};

const MGMT: &str = "010203040506070801020304050607080102030405060708";

fn card(dir: &TempDir) -> (PathBuf, String) {
    let piv = VirtualPiv::from_fixture_yaml(fixtures::WITH_KEY).unwrap();
    let reader = piv.reader_name();
    let serial = piv.list_devices().unwrap()[0].serial.clone();
    piv.generate_certificate(&reader, 0x82, "CN=Test", MGMT, None)
        .unwrap();
    Store::format(&reader, &piv, 4, 0x82, MGMT).unwrap();
    let path = dir.path().join("card.yaml");
    piv.save_fixture(&path).unwrap();
    (path, serial)
}

fn yb(card: &Path, runtime: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_yb"))
        .env("YB_FIXTURE", card)
        .env(FIXTURE_LOCKS_ENV, "1")
        .env("XDG_RUNTIME_DIR", runtime)
        .env("YB_MANAGEMENT_KEY", MGMT)
        .env("YB_PIN", "654321")
        .arg("--allow-defaults")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn admin_and_data_commands_exclude_each_other() {
    let dir = TempDir::new().unwrap();
    let runtime = dir.path().join("run");
    std::fs::create_dir(&runtime).unwrap();
    std::env::set_var("XDG_RUNTIME_DIR", &runtime);
    let (card, serial) = card(&dir);
    let device = device_name(DeviceFamily::YubiKey, &serial);

    // Another program uses the key: admin refuses, at once, naming no
    // serial (invariant 0011); nothing changed.
    let before = std::fs::read(&card).unwrap();
    let user = Use::shared(&device).unwrap();
    let out = yb(&card, &runtime, &["rotate-management-key"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(err.contains("in use by another program"), "{err}");
    assert!(!err.contains(&serial), "{err}");
    assert_eq!(std::fs::read(&card).unwrap(), before);
    // A data command beside it runs.
    let out = yb(&card, &runtime, &["ls"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    drop(user);

    // Admin runs: a data command refuses.
    let admin = Use::alone(&device).unwrap();
    let out = yb(&card, &runtime, &["ls"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(err.contains("setting this security key up"), "{err}");
    drop(admin);
    let out = yb(&card, &runtime, &["ls"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
