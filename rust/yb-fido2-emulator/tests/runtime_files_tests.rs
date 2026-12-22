// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0062 S4b, S8a — the host-side files of a security key: the change
//! counter that registered front ends increment after each write, and the
//! mount's lock.  One test: `XDG_RUNTIME_DIR` is process-wide.

use std::path::Path;
use yb_core::fido2::ffi::FidoDevIo;
use yb_core::fido2::Device;
use yb_core::orchestrator::post_quantum::{create_post_quantum_store, PostQuantumProtection};
use yb_core::orchestrator::store_blob_with;
use yb_core::piv::{DeviceFamily, MgmtAlgo, PivBackend, VirtualPiv};
use yb_core::runtime::{self, MountLock};
use yb_core::store::Store;
use yb_core::{remove_blobs, Compression};
use yb_fido2_emulator as emulator;

const IO: FidoDevIo = FidoDevIo {
    open: emulator::io_open,
    close: emulator::io_close,
    read: emulator::io_read,
    write: emulator::io_write,
};
const PIN: &str = "654321";
const FACTORY_MGMT: &str = "010203040506070801020304050607080102030405060708";
const MGMT: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718";

#[test]
fn the_counter_and_the_mount_lock() {
    let dir = tempfile::tempdir().unwrap();
    std::env::set_var("XDG_RUNTIME_DIR", dir.path());
    let device = runtime::device_name(DeviceFamily::YubiKey, "77777777");

    // The counter: 0 without a file; each increment returns before/after.
    assert_eq!(runtime::changes(&device), 0);
    assert_eq!(runtime::bump_changes(&device), Some((0, 1)));
    assert_eq!(runtime::changes(&device), 1);

    // A store write by a registered front end increments it; an
    // unregistered one doesn't.
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../yb-core/tests/fixtures/with_key.yaml");
    let piv = VirtualPiv::from_fixture(&fixture).unwrap();
    let reader = piv.reader_name();
    piv.set_management_key(&reader, FACTORY_MGMT, MGMT, MgmtAlgo::Tdes)
        .unwrap();
    emulator::power_on(Some(77_777_777));
    emulator::set_touch(true);
    let dev = Device::open_with_io(&IO).unwrap();
    dev.set_pin(PIN).unwrap();
    let store =
        create_post_quantum_store(&piv, &reader, &dev, PIN, MGMT, MgmtAlgo::Tdes, 16, &|| {})
            .unwrap();
    let descriptor = store.descriptor().unwrap().clone();
    let protection = PostQuantumProtection {
        piv: &piv,
        reader: &reader,
        descriptor: &descriptor,
        fido2: &dev,
        pin: PIN,
        on_touch: &|| {},
        on_touched: &|| {},
        cache: None,
    };
    let write = |name: &str| {
        let mut store = Store::from_device(&reader, &piv).unwrap();
        store_blob_with(
            &mut store,
            &piv,
            &protection,
            name,
            b"x",
            false,
            Compression::None,
            None,
        )
        .unwrap()
    };
    assert!(write("a"));
    assert_eq!(runtime::changes(&device), 1, "not registered: not counted");
    runtime::register_device(&reader, DeviceFamily::YubiKey, "77777777");
    assert!(write("b"));
    assert_eq!(runtime::changes(&device), 2);
    assert_eq!(runtime::take_last_change(&reader), Some((1, 2)));
    assert_eq!(runtime::take_last_change(&reader), None, "taken");
    let mut store = Store::from_device(&reader, &piv).unwrap();
    assert_eq!(remove_blobs(&mut store, &piv, &["b"], MGMT).unwrap(), 1);
    assert_eq!(runtime::changes(&device), 3, "a removal counts too");

    // The mount's lock: held, then found; a second mount is refused; free
    // again once dropped.
    assert_eq!(runtime::mounted(&device), None);
    let lock = MountLock::acquire(&device, "/home/me/yb").unwrap();
    let m = runtime::mounted(&device).expect("held");
    assert_eq!(m.mount_point, "/home/me/yb");
    assert_eq!(m.pid, std::process::id());
    let e = MountLock::acquire(&device, "/elsewhere").err().unwrap();
    assert!(
        format!("{e:#}").contains("already mounted at /home/me/yb"),
        "{e:#}"
    );
    drop(lock);
    assert_eq!(runtime::mounted(&device), None);

    // The files are the user's alone.
    use std::os::unix::fs::PermissionsExt;
    let yb_dir = dir.path().join("yb");
    let mode = std::fs::metadata(&yb_dir).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
    let mode = std::fs::metadata(yb_dir.join(format!("{device}.changes")))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}
