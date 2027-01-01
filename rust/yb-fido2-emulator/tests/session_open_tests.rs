// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0066 S3.5, S3.9.2: a session opened as an application opens it,
//! on a simulated key that takes the real locks, in a private runtime
//! directory: its writes count in the device's change counter, which a
//! mount reads, and it holds the use lock until it closes.  (One test: the
//! variables are process-wide.)

use yb_core::piv::virtual_piv::fixtures;
use yb_core::piv::{DeviceFamily, PivBackend, VirtualPiv};
use yb_core::runtime::{changes, device_name, Turn, Use, FIXTURE_LOCKS_ENV};
use yb_core::session::{kind_of, Kind, PutOptions, SessionOptions, StoreSession};
use yb_core::store::Store;

const MGMT: &str = "010203040506070801020304050607080102030405060708";
const PIN: &str = "654321";

#[test]
fn an_opened_session_counts_its_writes_and_holds_the_use_lock() {
    let dir = tempfile::tempdir().unwrap();
    let piv = VirtualPiv::from_fixture_yaml(fixtures::WITH_KEY).unwrap();
    let reader = piv.reader_name();
    let serial = piv.list_devices().unwrap()[0].serial.clone();
    piv.generate_certificate(&reader, 0x82, "CN=Test", MGMT, None)
        .unwrap();
    Store::format(&reader, &piv, 4, 0x82, MGMT).unwrap();
    let card = dir.path().join("card.yaml");
    piv.save_fixture(&card).unwrap();
    std::env::set_var("YB_FIXTURE", &card);
    std::env::set_var(FIXTURE_LOCKS_ENV, "1");
    std::env::set_var("XDG_RUNTIME_DIR", dir.path());
    let device = device_name(DeviceFamily::YubiKey, &serial);
    let options = || SessionOptions {
        management_key: Some(MGMT.to_owned().into()),
        allow_defaults: true,
        ..SessionOptions::default()
    };

    let mut s = StoreSession::open(options(), None).unwrap();
    assert!(!Turn::held(), "no turn between calls");
    let before = changes(&device);
    s.put("a", b"words", Some(PIN), PutOptions::default(), None)
        .unwrap();
    assert_eq!(changes(&device), before + 1, "a mount sees the write");

    // Admin is refused while the session lives, and refuses it meanwhile.
    assert!(Use::alone(&device).is_err());
    drop(s);
    let admin = Use::alone(&device).unwrap();
    let refused = StoreSession::open(options(), None).err().unwrap();
    assert_eq!(kind_of(&refused).0, Kind::Busy);
    drop(admin);
    let s = StoreSession::open(options(), None).unwrap();
    assert_eq!(s.fetch_unencrypted("a").unwrap().0, b"words");
}
