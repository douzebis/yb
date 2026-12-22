// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0064 S2, S3, S7 — a locked-up eToken at discovery, simulated: each
//! verdict and its outcome.  Healthy and busy tokens are never drained nor
//! reset, the direct probe sends one command (invariant 0029); a wedged
//! token is drained, reset and listed; what can't be fixed is remembered.

use yb_core::piv::hardware::HardwarePiv;
use yb_core::piv::virtual_etoken::{SimBridge, SimLockUp, SimPcsc, VirtualETokenState};
use yb_core::piv::{EtokenUnavailable, PivBackend};

/// Discovery on a simulated eToken with `lock_up`: whether its reader is
/// listed, what discovery remembered, and what yb did.
fn discover(lock_up: SimLockUp) -> (bool, Option<EtokenUnavailable>, SimLockUp) {
    let state = VirtualETokenState {
        lock_up: Some(lock_up),
        ..VirtualETokenState::default()
    };
    let piv = HardwarePiv::virtual_etoken(state);
    let listed = !piv.list_readers().unwrap().is_empty();
    let unavailable = piv.unavailable_etoken();
    let record = piv.virtual_etoken_state().unwrap().lock_up.unwrap();
    (listed, unavailable, record)
}

fn lock_up() -> SimLockUp {
    SimLockUp {
        access: true,
        reset_works: true,
        listed_after_reset: true,
        connected_ms: 60_000,
        ..SimLockUp::default()
    }
}

#[test]
fn a_healthy_token_is_left_alone() {
    let (listed, unavailable, r) = discover(lock_up());
    assert!(listed);
    assert_eq!(unavailable, None);
    assert_eq!((r.commands, r.drains, r.resets), (1, 0, 0));
}

#[test]
fn a_wedged_token_is_drained_reset_and_listed() {
    let (listed, unavailable, r) = discover(SimLockUp {
        bridge: SimBridge::Wedged,
        ..lock_up()
    });
    assert!(listed);
    assert_eq!(unavailable, None);
    assert_eq!((r.drains, r.resets), (1, 1));
    // The probe, then the check after the reset.
    assert_eq!(r.commands, 2);
}

#[test]
fn a_busy_token_is_waited_for_without_writing() {
    let (listed, unavailable, r) = discover(SimLockUp {
        bridge: SimBridge::Busy,
        // Past the probe's first second: the busy wait.
        busy_ends_ms: 1500,
        busy_wait_ms: Some(3000),
        ..lock_up()
    });
    assert!(listed);
    assert_eq!(unavailable, None);
    // One command, its reply waited for; hidraw read-only; nothing reset.
    assert_eq!((r.commands, r.drains, r.resets), (1, 0, 0));
    assert_eq!(r.hidraw_opens, 1);
}

#[test]
fn a_token_busy_past_the_wait_is_recovered() {
    let (listed, _, r) = discover(SimLockUp {
        bridge: SimBridge::Busy,
        busy_ends_ms: 0,
        busy_wait_ms: Some(500),
        ..lock_up()
    });
    assert!(listed);
    assert_eq!((r.drains, r.resets), (1, 1));
}

#[test]
fn another_command_s_reply_means_wedged() {
    let (listed, _, r) = discover(SimLockUp {
        bridge: SimBridge::Stale,
        ..lock_up()
    });
    assert!(listed);
    assert_eq!((r.drains, r.resets), (1, 1));
}

#[test]
fn pcscd_s_unavailable_reader_is_recovered() {
    let (listed, unavailable, r) = discover(SimLockUp {
        pcscd_holds: true,
        pcsc: SimPcsc::Unavailable,
        ..lock_up()
    });
    assert!(listed);
    assert_eq!(unavailable, None);
    // Through PC/SC: no direct command.
    assert_eq!((r.commands, r.drains, r.resets), (0, 1, 1));
}

#[test]
fn pcscd_s_working_reader_is_left_alone() {
    let (listed, _, r) = discover(SimLockUp {
        pcscd_holds: true,
        ..lock_up()
    });
    assert!(listed);
    assert_eq!((r.commands, r.drains, r.resets), (0, 0, 0));
}

#[test]
fn without_access_yb_says_why() {
    let (listed, unavailable, r) = discover(SimLockUp {
        access: false,
        pcsc: SimPcsc::Unavailable,
        ..lock_up()
    });
    assert!(!listed);
    assert_eq!(unavailable, Some(EtokenUnavailable::NoAccess));
    assert_eq!((r.drains, r.resets), (0, 0));
}

#[test]
fn a_fresh_replug_is_given_time() {
    // Not listed yet, plugged in a second ago: pcscd may be setting it up.
    let (_, unavailable, _) = discover(SimLockUp {
        access: false,
        pcsc: SimPcsc::NotListed,
        connected_ms: 1000,
        ..lock_up()
    });
    assert_eq!(unavailable, None);
    let (_, unavailable, _) = discover(SimLockUp {
        access: false,
        pcsc: SimPcsc::NotListed,
        ..lock_up()
    });
    assert_eq!(unavailable, Some(EtokenUnavailable::NoAccess));
}

#[test]
fn a_reset_that_does_not_help_is_reported() {
    let (listed, unavailable, r) = discover(SimLockUp {
        bridge: SimBridge::Wedged,
        reset_works: false,
        ..lock_up()
    });
    assert!(!listed);
    assert_eq!(unavailable, Some(EtokenUnavailable::NotBack));
    assert_eq!(r.resets, 1);
}

#[test]
fn a_token_pcscd_does_not_list_is_reported() {
    // A running pcscd that failed to set the token up: the direct probe
    // fixes the bridge, but pcscd never lists it again.
    let (listed, unavailable, _) = discover(SimLockUp {
        bridge: SimBridge::Wedged,
        listed_after_reset: false,
        ..lock_up()
    });
    assert!(!listed);
    assert_eq!(unavailable, Some(EtokenUnavailable::NotListed));
}

#[test]
fn pcscd_gone_is_not_a_lock_up() {
    let (_, unavailable, r) = discover(SimLockUp {
        pcscd_holds: true,
        pcsc: SimPcsc::NoService,
        ..lock_up()
    });
    assert_eq!(unavailable, None);
    assert_eq!((r.drains, r.resets), (0, 0));
}

#[test]
fn the_check_runs_once_per_backend() {
    let state = VirtualETokenState {
        lock_up: Some(lock_up()),
        ..VirtualETokenState::default()
    };
    let piv = HardwarePiv::virtual_etoken(state);
    piv.list_readers().unwrap();
    piv.list_devices().unwrap();
    assert_eq!(
        piv.virtual_etoken_state()
            .unwrap()
            .lock_up
            .unwrap()
            .commands,
        1
    );
}
