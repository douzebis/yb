// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0066 S3.11 — the emulator started without a serial is paired by
//! `decide`, as a YubiKey whose serial can't be read: alone on both sides
//! it is used at once; beside another YubiKey on the PIV side, yb asks the
//! selection touch.  (One test in this file: `YB_FIDO2_SOCKET` is
//! process-wide.)

use std::cell::Cell;
use yb_core::fido2::pairing::open_yubikey;
use yb_core::fido2::socket::SOCKET_ENV;
use yb_core::fido2::Fido2Error;
use yb_fido2_emulator::server::Server;

#[test]
fn an_emulator_without_a_serial_goes_through_the_pairing_rules() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(&dir.path().join("emulator.sock"), None).unwrap();
    std::env::set_var(SOCKET_ENV, &server.path);
    let asked = Cell::new(0);
    let on_select = || asked.set(asked.get() + 1);

    // One YubiKey on each side: that device, no touch.
    let dev = open_yubikey(4242, 1, &on_select).unwrap();
    assert_eq!((asked.get(), server.touches()), (0, 0));
    drop(dev);

    // Two YubiKeys on the PIV side: the selection touch, asked once.
    let dev = open_yubikey(4242, 2, &on_select).unwrap();
    assert_eq!((asked.get(), server.touches()), (1, 1));
    // The device chosen is usable.
    dev.set_pin("654321").unwrap();
    drop(dev);

    // The touch refused: no device.
    server.set_touch(false);
    let Err(err) = open_yubikey(4242, 2, &on_select) else {
        panic!("paired without the touch");
    };
    assert_eq!(asked.get(), 2);
    assert_eq!(
        err.downcast_ref::<Fido2Error>(),
        Some(&Fido2Error::NoTouch),
        "{err:#}"
    );
}
