// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0063 S1, S2: an eToken's touch requests run as cycles, each
//! cancelled and asked again, until the touch or the limit; any touch
//! request can be cancelled with `cancel_touch()`; one at a time.

// The cycles are Linux-only (spec 0063).
#![cfg(target_os = "linux")]

use std::sync::Mutex;
use std::time::{Duration, Instant};
use yb_core::fido2::ffi::FidoDevIo;
use yb_core::fido2::{cancel_touch, touch_pending, Device, Fido2Error, TouchInterrupted};
use yb_fido2_emulator::{self as emulator, Cancels, Touch};

const IO: FidoDevIo = FidoDevIo {
    open: emulator::io_open,
    close: emulator::io_close,
    read: emulator::io_read,
    write: emulator::io_write,
};
const PIN: &str = "654321";
const CYCLE: Duration = Duration::from_millis(300);
const HOLD: Duration = Duration::from_millis(100);
const LIMIT: Duration = Duration::from_millis(1500);
const BACKSTOP: Duration = Duration::from_millis(800);

/// yb-core's touch state is process-wide: these tests run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A device with a PIN on this thread's fresh emulator; an eToken with short
/// durations if `etoken`.
fn device(etoken: bool) -> Device {
    emulator::power_on(None);
    let dev = Device::open_with_io(&IO).unwrap();
    dev.set_pin(PIN).unwrap();
    if etoken {
        dev.as_etoken_for_tests(CYCLE, HOLD, LIMIT, BACKSTOP);
    }
    dev
}

/// Run `f` while another thread calls `cancel_touch()` after `after`.
fn cancelled_after<T>(after: Duration, f: impl FnOnce() -> T) -> T {
    std::thread::scope(|s| {
        s.spawn(move || {
            std::thread::sleep(after);
            assert!(cancel_touch(), "a touch request is pending");
        });
        f()
    })
}

#[test]
fn a_late_touch_is_caught_by_a_later_cycle() {
    let _s = serial();
    let dev = device(true);
    emulator::set_touch_mode(Touch::At(Instant::now() + Duration::from_millis(1000)));
    dev.make_credential(PIN).unwrap();
    let record = emulator::record();
    assert!(record.cancelled >= 2, "{record:?}");
    for p in &record.pending {
        assert!(*p <= CYCLE + Duration::from_millis(100), "{record:?}");
    }
    assert!(!touch_pending());
}

#[test]
fn no_touch_ends_at_the_limit() {
    let _s = serial();
    let dev = device(true);
    emulator::set_touch_mode(Touch::Never);
    let started = Instant::now();
    let err = dev.make_credential(PIN).unwrap_err();
    assert_eq!(err.downcast_ref::<Fido2Error>(), Some(&Fido2Error::NoTouch));
    assert!(started.elapsed() >= LIMIT);
    let record = emulator::record();
    assert!(record
        .pending
        .iter()
        .all(|p| *p <= CYCLE + Duration::from_millis(100)));
    assert_eq!(record.timed_out, 0);
}

#[test]
fn cancel_touch_ends_an_etoken_request_after_the_hold() {
    let _s = serial();
    let dev = device(true);
    emulator::set_touch_mode(Touch::Never);
    let started = Instant::now();
    let err = cancelled_after(Duration::from_millis(30), || {
        dev.make_credential(PIN).unwrap_err()
    });
    assert_eq!(
        err.downcast_ref::<TouchInterrupted>(),
        Some(&TouchInterrupted { signal: None })
    );
    // No cancel in the cycle's first part, even when asked.
    assert!(started.elapsed() >= HOLD, "{:?}", started.elapsed());
    assert!(started.elapsed() < CYCLE, "{:?}", started.elapsed());
    assert!(!touch_pending());
}

#[test]
fn cancel_touch_ends_a_yubikey_request() {
    let _s = serial();
    let dev = device(false);
    emulator::set_touch_mode(Touch::Never);
    let err = cancelled_after(Duration::from_millis(300), || {
        dev.make_credential(PIN).unwrap_err()
    });
    assert!(err.downcast_ref::<TouchInterrupted>().is_some(), "{err:#}");
    assert_eq!(emulator::record().cancelled, 1);
}

#[test]
fn a_yubikey_makes_one_call() {
    let _s = serial();
    let dev = device(false);
    emulator::set_touch_mode(Touch::At(Instant::now() + Duration::from_millis(700)));
    dev.make_credential(PIN).unwrap();
    let record = emulator::record();
    assert_eq!(record.pending.len(), 1, "{record:?}");
    assert_eq!(record.cancelled, 0);
}

#[test]
fn a_device_that_ignores_cancels_ends_at_the_backstop() {
    let _s = serial();
    let dev = device(true);
    emulator::set_touch_mode(Touch::Never);
    emulator::set_cancels(Cancels::Ignored);
    let started = Instant::now();
    let err = format!("{:#}", dev.make_credential(PIN).unwrap_err());
    assert!(err.contains("FIDO_ERR_RX (-2)"), "{err}");
    // The backstop, then one more second with the device open.
    assert!(started.elapsed() >= BACKSTOP + Duration::from_secs(1));
}

#[test]
fn early_cancels_are_repeated_until_one_counts() {
    let _s = serial();
    let dev = device(true);
    emulator::set_touch_mode(Touch::At(Instant::now() + Duration::from_millis(900)));
    // The first 250 ms of a request ignore cancels (the PIN exchange, J):
    // the timer's cancel at 300 ms counts, the requests stay short.
    emulator::set_cancels(Cancels::IgnoredFor(Duration::from_millis(250)));
    dev.make_credential(PIN).unwrap();
    let record = emulator::record();
    assert!(record.cancelled >= 1, "{record:?}");
    assert!(record
        .pending
        .iter()
        .all(|p| *p <= CYCLE + Duration::from_millis(150)));
}

#[test]
fn touch_requests_run_one_at_a_time() {
    let _s = serial();
    let soon = Instant::now() + Duration::from_millis(300);
    let ends: Vec<Instant> = std::thread::scope(|s| {
        let a = s.spawn(move || {
            let dev = device(false);
            emulator::set_touch_mode(Touch::At(soon));
            dev.make_credential(PIN).unwrap();
            (Instant::now(), emulator::record())
        });
        let b = s.spawn(move || {
            let dev = device(false);
            emulator::set_touch_mode(Touch::At(soon));
            dev.make_credential(PIN).unwrap();
            (Instant::now(), emulator::record())
        });
        let (ea, ra) = a.join().unwrap();
        let (eb, rb) = b.join().unwrap();
        // Each was pending alone: the second started after the first ended.
        assert_eq!(ra.pending.len() + rb.pending.len(), 2);
        vec![ea, eb]
    });
    assert!(ends.iter().all(|e| *e >= soon));
}
