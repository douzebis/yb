// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0063 S3, S4 — the touch paths on a simulated eToken: no card
//! traffic while a touch request runs (invariant 0027), a slow touch
//! writes once, a missed touch writes nothing, and the cycles spend no
//! PIN try (invariant 0026).

// The cycles are Linux-only (spec 0063).
#![cfg(target_os = "linux")]

use std::cell::Cell;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use yb_core::fido2::ffi::FidoDevIo;
use yb_core::fido2::{Device, Fido2Error};
use yb_core::orchestrator::post_quantum::{create_post_quantum_store, PostQuantumProtection};
use yb_core::orchestrator::{fetch_blob_with, store_blob_with};
use yb_core::piv::hardware::HardwarePiv;
use yb_core::piv::virtual_etoken::{VirtualETokenState, VIRTUAL_ETOKEN_READER as READER};
use yb_core::piv::{MgmtAlgo, PivBackend};
use yb_core::store::Store;
use yb_core::Compression;
use yb_fido2_emulator::{self as emulator, Touch};

const IO: FidoDevIo = FidoDevIo {
    open: emulator::io_open,
    close: emulator::io_close,
    read: emulator::io_read,
    write: emulator::io_write,
};
const PIN: &str = "654321";
const FACTORY: &str = "01020304050607080102030405060708";
const MGMT: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90";

/// yb-core's touch state is process-wide: these tests run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A simulated eToken with a store, and its FIDO2 device (short cycles).
fn token() -> (HardwarePiv, Device, yb_core::store::Descriptor) {
    let piv = HardwarePiv::virtual_etoken(VirtualETokenState::default());
    piv.set_management_key(READER, FACTORY, MGMT, MgmtAlgo::Aes128)
        .unwrap();
    emulator::power_on(None);
    let dev = Device::open_with_io(&IO).unwrap();
    dev.set_pin(PIN).unwrap();
    dev.as_etoken_for_tests(
        Duration::from_millis(300),
        Duration::from_millis(100),
        Duration::from_millis(2000),
        Duration::from_millis(1500),
    );
    let store =
        create_post_quantum_store(&piv, READER, &dev, PIN, MGMT, MgmtAlgo::Aes128, 19, &|| {})
            .unwrap();
    let descriptor = store.descriptor().unwrap().clone();
    (piv, dev, descriptor)
}

/// The touch comes `ms` milliseconds from now.
fn touch_in(ms: u64) {
    emulator::set_touch_mode(Touch::At(Instant::now() + Duration::from_millis(ms)));
}

/// PUT DATA (INS 0xDB) APDUs sent to the simulated eToken.
fn writes(piv: &HardwarePiv) -> usize {
    piv.virtual_etoken_apdus()
        .iter()
        .filter(|a| a.len() > 1 && a[1] == 0xDB)
        .count()
}

#[test]
fn no_card_traffic_while_a_touch_request_runs() {
    let _s = serial();
    let (piv, dev, descriptor) = token();
    let apdus = || piv.virtual_etoken_apdus().len();
    let at_touch = Cell::new(0usize);
    let checked = Cell::new(0u32);
    let on_touch = || at_touch.set(apdus());
    let on_touched = || {
        assert_eq!(apdus(), at_touch.get(), "an APDU during a touch request");
        checked.set(checked.get() + 1);
    };
    let protection = PostQuantumProtection {
        piv: &piv,
        reader: READER,
        descriptor: &descriptor,
        fido2: &dev,
        pin: PIN,
        on_touch: &on_touch,
        on_touched: &on_touched,
        cache: None,
    };
    let mut store = Store::from_device(READER, &piv).unwrap();
    touch_in(500);
    store_blob_with(
        &mut store,
        &piv,
        &protection,
        "vault",
        b"secret",
        true,
        Compression::None,
        None,
    )
    .unwrap();
    let store = Store::from_device(READER, &piv).unwrap();
    touch_in(500);
    assert_eq!(
        fetch_blob_with(&store, &protection, "vault")
            .unwrap()
            .as_deref(),
        Some(&b"secret"[..])
    );
    touch_in(500);
    protection.management_key().unwrap();
    assert_eq!(checked.get(), 3);

    // The format's first request: nothing between its prompt and the
    // second one's.
    let piv = HardwarePiv::virtual_etoken(VirtualETokenState::default());
    piv.set_management_key(READER, FACTORY, MGMT, MgmtAlgo::Aes128)
        .unwrap();
    let counts = std::cell::RefCell::new(Vec::new());
    touch_in(500);
    create_post_quantum_store(&piv, READER, &dev, PIN, MGMT, MgmtAlgo::Aes128, 19, &|| {
        counts.borrow_mut().push(piv.virtual_etoken_apdus().len())
    })
    .unwrap();
    let counts = counts.into_inner();
    assert_eq!(counts.len(), 2);
    assert_eq!(
        counts[0], counts[1],
        "an APDU during the format's first touch"
    );
}

#[test]
fn a_slow_touch_writes_once() {
    let _s = serial();
    let (piv, dev, descriptor) = token();
    let protection = PostQuantumProtection {
        piv: &piv,
        reader: READER,
        descriptor: &descriptor,
        fido2: &dev,
        pin: PIN,
        on_touch: &|| {},
        on_touched: &|| {},
        cache: None,
    };
    let mut store = Store::from_device(READER, &piv).unwrap();
    touch_in(1000);
    store_blob_with(
        &mut store,
        &piv,
        &protection,
        "vault",
        b"secret",
        true,
        Compression::None,
        None,
    )
    .unwrap();
    // Several cycles, one touch.
    assert!(emulator::record().cancelled >= 2);
    let store = Store::from_device(READER, &piv).unwrap();
    emulator::set_touch_mode(Touch::Now(true));
    assert!(fetch_blob_with(&store, &protection, "vault")
        .unwrap()
        .is_some());
}

#[test]
fn a_missed_touch_writes_nothing() {
    let _s = serial();
    let (piv, dev, descriptor) = token();
    let protection = PostQuantumProtection {
        piv: &piv,
        reader: READER,
        descriptor: &descriptor,
        fido2: &dev,
        pin: PIN,
        on_touch: &|| {},
        on_touched: &|| {},
        cache: None,
    };
    let mut store = Store::from_device(READER, &piv).unwrap();
    let before = writes(&piv);
    emulator::set_touch_mode(Touch::Never);
    let err = store_blob_with(
        &mut store,
        &piv,
        &protection,
        "vault",
        b"secret",
        true,
        Compression::None,
        None,
    )
    .unwrap_err();
    assert_eq!(err.downcast_ref::<Fido2Error>(), Some(&Fido2Error::NoTouch));
    assert_eq!(writes(&piv), before, "a write after a missed touch");
}

#[test]
fn the_cycles_spend_no_pin_try() {
    let _s = serial();
    let (_piv, dev, _descriptor) = token();
    let before = dev.pin_retries().unwrap();
    emulator::set_touch_mode(Touch::Never);
    // About 7 cycles, each with the PIN exchange, until "no touch".
    assert!(dev.make_credential(PIN).is_err());
    assert!(emulator::record().cancelled >= 5);
    assert_eq!(dev.pin_retries().unwrap(), before);
}
