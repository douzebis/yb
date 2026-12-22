// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0063 S4: the emulator holds a request that waits for a touch, with
//! keepalives, until the touch, a cancel from another thread, or the
//! token's timeout; a request without `up` is answered at once.

use std::time::{Duration, Instant};
use yb_core::fido2::ffi::FidoDevIo;
use yb_core::fido2::Device;
use yb_fido2_emulator::{self as emulator, Touch};

const IO: FidoDevIo = FidoDevIo {
    open: emulator::io_open,
    close: emulator::io_close,
    read: emulator::io_read,
    write: emulator::io_write,
};
const PIN: &str = "654321";

/// yb-core runs one touch request at a time per process (spec 0063 S2):
/// these tests, which time their requests, run one at a time too.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A device with a PIN, on this thread's fresh emulator.
fn device() -> Device {
    emulator::power_on(None);
    let dev = Device::open_with_io(&IO).unwrap();
    dev.set_pin(PIN).unwrap();
    dev
}

/// The device, for a thread of the test that only cancels.
struct Cancel(*const Device);
// SAFETY: only `Device::cancel` is called through it, while the device lives.
unsafe impl Send for Cancel {}

#[test]
fn a_touch_that_comes_later_ends_the_request() {
    let _s = serial();
    let dev = device();
    emulator::set_touch_mode(Touch::At(Instant::now() + Duration::from_millis(300)));
    let started = Instant::now();
    dev.make_credential(PIN).unwrap();
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(300), "{took:?}");
    let record = emulator::record();
    assert_eq!(record.pending.len(), 1);
    assert!(record.pending[0] >= Duration::from_millis(250));
    assert_eq!(record.cancelled, 0);
}

#[test]
fn a_cancel_from_another_thread_ends_the_request() {
    let _s = serial();
    let dev = device();
    emulator::set_touch_mode(Touch::Never);
    let cancel = Cancel(&dev);
    let result = std::thread::scope(|s| {
        s.spawn(move || {
            let cancel = cancel;
            std::thread::sleep(Duration::from_millis(200));
            // SAFETY: the device outlives the scope.
            unsafe { (*cancel.0).cancel() };
        });
        dev.make_credential(PIN)
    });
    let err = format!("{:#}", result.unwrap_err());
    assert!(err.contains("0x2d"), "{err}");
    let record = emulator::record();
    assert_eq!(record.cancelled, 1);
    assert!(record.pending[0] >= Duration::from_millis(150));
    // Nothing is left pending: the device answers at once.
    emulator::set_touch_mode(Touch::Now(true));
    dev.make_credential(PIN).unwrap();
}

#[test]
fn the_token_s_timeout_is_an_error_frame() {
    let _s = serial();
    let dev = device();
    emulator::set_touch_mode(Touch::Never);
    emulator::set_token_timeout(Some(Duration::from_millis(300)));
    let err = format!("{:#}", dev.make_credential(PIN).unwrap_err());
    // libfido2 turns a CTAPHID_ERROR frame into FIDO_ERR_RX (-2).
    assert!(err.contains("FIDO_ERR_RX"), "{err}");
    assert_eq!(emulator::record().timed_out, 1);
}

#[test]
fn ignored_cancels_leave_the_request_pending() {
    let _s = serial();
    let dev = device();
    emulator::set_touch_mode(Touch::Never);
    emulator::set_cancels(emulator::Cancels::IgnoredFor(Duration::from_millis(300)));
    let cancel = Cancel(&dev);
    let started = Instant::now();
    let result = std::thread::scope(|s| {
        s.spawn(move || {
            let cancel = cancel;
            // One cancel too early (ignored), then one that counts.
            std::thread::sleep(Duration::from_millis(100));
            // SAFETY: the device outlives the scope.
            unsafe { (*cancel.0).cancel() };
            std::thread::sleep(Duration::from_millis(300));
            unsafe { (*cancel.0).cancel() };
        });
        dev.make_credential(PIN)
    });
    assert!(result.is_err());
    assert!(started.elapsed() >= Duration::from_millis(400));
    let record = emulator::record();
    assert_eq!(record.cancelled, 1);
    assert_eq!(record.cancels_ignored, 1);
}

#[test]
fn a_request_without_up_is_answered_at_once() {
    let _s = serial();
    let dev = device();
    let credential = dev.make_credential(PIN).unwrap();
    emulator::set_touch_mode(Touch::Never);
    // `find_credential` asks with `up` false: never held.
    let found = dev
        .find_credential(&[credential.id.as_slice()], PIN)
        .unwrap();
    assert!(found.is_some());
    assert!(emulator::record().pending.is_empty());
}
