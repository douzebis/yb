// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0064 S3, S4 — a locked-up eToken seen from the command line (a
//! simulated one, `YB_FIXTURE`): recovered with a notice, or reported with
//! what to do instead of "no connected security key".

use std::path::Path;
use std::process::{Command, Output};
use yb_core::piv::hardware::HardwarePiv;
use yb_core::piv::virtual_etoken::{SimBridge, SimLockUp, SimPcsc, VirtualETokenState};
use yb_core::piv::PivBackend;

fn fixture(dir: &Path, lock_up: SimLockUp) -> std::path::PathBuf {
    let path = dir.join("card.yaml");
    let state = VirtualETokenState {
        lock_up: Some(lock_up),
        ..VirtualETokenState::default()
    };
    HardwarePiv::virtual_etoken(state)
        .save_fixture(&path)
        .unwrap();
    path
}

fn yb(card: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_yb"))
        .env("YB_FIXTURE", card)
        .args(args)
        .output()
        .unwrap()
}

fn base() -> SimLockUp {
    SimLockUp {
        access: true,
        reset_works: true,
        listed_after_reset: true,
        connected_ms: 60_000,
        ..SimLockUp::default()
    }
}

#[test]
fn a_locked_up_etoken_without_access_says_what_to_do() {
    let dir = tempfile::tempdir().unwrap();
    let card = fixture(
        dir.path(),
        SimLockUp {
            access: false,
            pcsc: SimPcsc::Unavailable,
            ..base()
        },
    );
    let out = yb(&card, &["ls"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(err.contains("the eToken stopped answering"), "{err}");
    assert!(err.contains("udev rule"), "{err}");
    assert!(!err.contains("no connected security key"), "{err}");
}

#[test]
fn a_wedged_etoken_is_recovered_with_a_notice() {
    let dir = tempfile::tempdir().unwrap();
    let card = fixture(
        dir.path(),
        SimLockUp {
            bridge: SimBridge::Wedged,
            ..base()
        },
    );
    // fsck works on a token without a store.
    let out = yb(&card, &["fsck"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(err.contains("resetting it"), "{err}");
}

#[test]
fn a_token_pcscd_does_not_list_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let card = fixture(
        dir.path(),
        SimLockUp {
            bridge: SimBridge::Wedged,
            listed_after_reset: false,
            ..base()
        },
    );
    let out = yb(&card, &["ls"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(err.contains("pcscd doesn't see the eToken"), "{err}");
    assert!(err.contains("systemctl restart pcscd"), "{err}");
}
