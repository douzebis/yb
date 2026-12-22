// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0054 S6b — a post-quantum store on the virtual eToken: the
//! management key is AES-128 (wrapped in the descriptor, authenticated with
//! the challenge flow), the layout allows 19 chunks, objects up to 32,763
//! bytes.

use yb_core::fido2::ffi::FidoDevIo;
use yb_core::fido2::Device;
use yb_core::orchestrator::post_quantum::{create_post_quantum_store, PostQuantumProtection};
use yb_core::orchestrator::{fetch_blob_with, store_blob_with};
use yb_core::piv::hardware::HardwarePiv;
use yb_core::piv::virtual_etoken::{VirtualETokenState, VIRTUAL_ETOKEN_READER as READER};
use yb_core::piv::{MgmtAlgo, PivBackend};
use yb_core::store::Store;
use yb_core::Compression;
use yb_fido2_emulator as emulator;

const IO: FidoDevIo = FidoDevIo {
    open: emulator::io_open,
    close: emulator::io_close,
    read: emulator::io_read,
    write: emulator::io_write,
};
const PIN: &str = "654321";
const FACTORY: &str = "01020304050607080102030405060708";
const MGMT: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90";

#[test]
fn post_quantum_store_on_an_etoken() {
    let piv = HardwarePiv::virtual_etoken(VirtualETokenState::default());
    piv.set_management_key(READER, FACTORY, MGMT, MgmtAlgo::Aes128)
        .unwrap();
    emulator::power_on(Some(1));
    emulator::set_touch(true);
    let dev = Device::open_with_io(&IO).unwrap();
    dev.set_pin(PIN).unwrap();

    // 20 chunks don't fit next to the descriptor in 20 objects.
    assert!(
        create_post_quantum_store(&piv, READER, &dev, PIN, MGMT, MgmtAlgo::Aes128, 20, &|| {})
            .is_err()
    );
    let store =
        create_post_quantum_store(&piv, READER, &dev, PIN, MGMT, MgmtAlgo::Aes128, 19, &|| {})
            .unwrap();
    assert_eq!(store.layout.base, 0x5F_FF20);
    let descriptor = store.descriptor().unwrap().clone();
    assert_eq!(descriptor.mgmt_algo, MgmtAlgo::Aes128);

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
    let secret: Vec<u8> = (0..25_000u32).map(|i| (i * 13 % 256) as u8).collect();
    let mut store = Store::from_device(READER, &piv).unwrap();
    assert!(store_blob_with(
        &mut store,
        &piv,
        &protection,
        "vault",
        &secret,
        true,
        Compression::None,
        None,
    )
    .unwrap());
    let store = Store::from_device(READER, &piv).unwrap();
    assert_eq!(
        fetch_blob_with(&store, &protection, "vault")
            .unwrap()
            .as_deref(),
        Some(&secret[..])
    );
    // A management key changed behind yb's back is detected (invariant
    // 0015), at the cost of one of the eToken's tries.
    piv.set_management_key(READER, MGMT, FACTORY, MgmtAlgo::Aes128)
        .unwrap();
    assert!(fetch_blob_with(&store, &protection, "vault").is_err());
    assert_eq!(piv.virtual_etoken_state().unwrap().management_key_tries, 15);
}

#[test]
fn a_deactivated_management_key_stops_before_the_touch() {
    // Spec 0060 S6: a store on an eToken whose management key was later
    // deactivated says so, before any touch, instead of reporting a
    // mismatch after one.
    let piv = HardwarePiv::virtual_etoken(VirtualETokenState::default());
    piv.set_management_key(READER, FACTORY, MGMT, MgmtAlgo::Aes128)
        .unwrap();
    emulator::power_on(Some(1));
    emulator::set_touch(true);
    let dev = Device::open_with_io(&IO).unwrap();
    dev.set_pin(PIN).unwrap();
    let store =
        create_post_quantum_store(&piv, READER, &dev, PIN, MGMT, MgmtAlgo::Aes128, 4, &|| {})
            .unwrap();
    let descriptor = store.descriptor().unwrap().clone();

    let mut state = piv.virtual_etoken_state().unwrap();
    state.management_key_state = 0x04;
    let piv = HardwarePiv::virtual_etoken(state);
    let touches = std::cell::Cell::new(0);
    let on_touch = || touches.set(touches.get() + 1);
    let protection = PostQuantumProtection {
        piv: &piv,
        reader: READER,
        descriptor: &descriptor,
        fido2: &dev,
        pin: PIN,
        on_touch: &on_touch,
        on_touched: &|| {},
        cache: None,
    };
    let err = format!("{:#}", protection.management_key().unwrap_err());
    assert!(err.contains("deactivated"), "{err}");
    assert!(!err.contains("does not match"), "{err}");
    let mut store = Store::from_device(READER, &piv).unwrap();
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
    assert!(format!("{err:#}").contains("deactivated"), "{err:#}");
    assert_eq!(touches.get(), 0, "no touch asked");
}
