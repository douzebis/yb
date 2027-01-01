// SPDX-FileCopyrightText: 2026, 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0062 S8a: while a `yb mount` holds a security key's lock, the
//! commands that would destroy its store or change its management key are
//! refused before anything is sent to the key; reads and writes go on.
//! Through the `yb` binary, on a simulated YubiKey (`YB_FIXTURE`).

// The mount's lock is Unix only.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;
use yb_core::piv::virtual_piv::fixtures;
use yb_core::piv::DeviceFamily;
use yb_core::runtime::{device_name, MountLock};
use yb_core::store::Store;
use yb_core::{PivBackend, VirtualPiv};

const MGMT: &str = "010203040506070801020304050607080102030405060708";
/// The serial of `fixtures::WITH_KEY`.
const SERIAL: &str = "88888888";

fn card(dir: &TempDir) -> PathBuf {
    let piv = VirtualPiv::from_fixture_yaml(fixtures::WITH_KEY).unwrap();
    let reader = piv.reader_name();
    piv.generate_certificate(&reader, 0x82, "CN=Test", MGMT, None)
        .unwrap();
    Store::format(&reader, &piv, 4, 0x82, MGMT).unwrap();
    let path = dir.path().join("card.yaml");
    piv.save_fixture(&path).unwrap();
    path
}

fn yb(card: &Path, runtime: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_yb"))
        .env("YB_FIXTURE", card)
        .env("XDG_RUNTIME_DIR", runtime)
        .env("YB_MANAGEMENT_KEY", MGMT)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn store_destroying_commands_are_refused_while_mounted() {
    let dir = TempDir::new().unwrap();
    let runtime = TempDir::new().unwrap();
    let card = card(&dir);
    std::env::set_var("XDG_RUNTIME_DIR", runtime.path());
    let lock =
        MountLock::acquire(&device_name(DeviceFamily::YubiKey, SERIAL), "/home/me/yb").unwrap();

    for args in [
        &["format"][..],
        &["management-key", "set"][..],
        &["rotate-management-key"][..],
    ] {
        let out = yb(&card, runtime.path(), args);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{args:?} went through");
        assert!(
            err.contains("YubiKey is mounted at /home/me/yb")
                && !err.contains("88888888")
                && err.contains("unmount it first"),
            "{args:?}: {err}"
        );
    }
    // Reads go on.
    let out = yb(&card, runtime.path(), &["ls"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Once the mount is gone, the guard lets them through (this one then
    // fails or succeeds on its own merits, not because of the guard).
    drop(lock);
    let out = yb(&card, runtime.path(), &["management-key", "set"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("is mounted at"), "{err}");
}
