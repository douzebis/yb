// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0066 S3.5, S3.8 — the session layer on a store (the FIDO2 side is
//! the emulator, served on a socket): the PIN table's store column, with
//! and without the management key kept, one touch per assertion, and the
//! cancel token during a touch.  (One test: `YB_FIDO2_SOCKET` is
//! process-wide.)

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use yb_core::fido2::socket::{SOCKET_ENV, SOCKET_IO};
use yb_core::fido2::Device;
use yb_core::orchestrator::post_quantum::create_post_quantum_store;
use yb_core::piv::{MgmtAlgo, PivBackend, VirtualPiv};
use yb_core::session::{
    devices_on, kind_of, Kind, PutOptions, RemoveOptions, SessionOptions, StoreSession,
    TouchObserver, TouchReason,
};
use yb_core::Cancel;
use yb_fido2_emulator::server::Server;
use yb_fido2_emulator::Touch;

const PIN: &str = "654321";
const FACTORY_MGMT: &str = "010203040506070801020304050607080102030405060708";
const MGMT: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718";

fn kind<T: std::fmt::Debug>(r: anyhow::Result<T>) -> Kind {
    kind_of(&r.unwrap_err()).0
}

fn session(piv: &Arc<VirtualPiv>, cache: bool) -> StoreSession {
    StoreSession::with_backend(
        piv.clone() as Arc<dyn PivBackend>,
        SessionOptions {
            cache_management_key: cache,
            ..SessionOptions::default()
        },
    )
    .unwrap()
}

struct Watch {
    seen: Arc<Mutex<Vec<String>>>,
    piv: Arc<VirtualPiv>,
}

impl TouchObserver for Watch {
    fn waiting(&mut self, reason: TouchReason) {
        let inside = kind(devices_on(self.piv.as_ref(), None));
        let line = format!("{reason:?}, inside: {inside:?}");
        self.seen.lock().unwrap().push(line);
    }
    fn done(&mut self) {
        self.seen.lock().unwrap().push("done".to_owned());
    }
}

#[test]
fn the_pin_table_of_a_store() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(&dir.path().join("fido2"), Some(88_888_888)).unwrap();
    std::env::set_var(SOCKET_ENV, &server.path);
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../yb-core/tests/fixtures/with_key.yaml");
    let piv = VirtualPiv::from_fixture(&fixture).unwrap();
    let reader = piv.reader_name();
    piv.set_management_key(&reader, FACTORY_MGMT, MGMT, MgmtAlgo::Tdes)
        .unwrap();
    {
        let dev = Device::open_with_io_path(server.path.to_str().unwrap(), &SOCKET_IO).unwrap();
        dev.set_pin(PIN).unwrap();
        create_post_quantum_store(&piv, &reader, &dev, PIN, MGMT, MgmtAlgo::Tdes, 8, &|| {})
            .unwrap();
    }
    let piv = Arc::new(piv);
    let encrypted = PutOptions {
        encrypt: true,
        ..PutOptions::default()
    };

    // Without the management key kept: the PIN (and a touch) for all.
    let mut s = session(&piv, false);
    s.put(
        "plain",
        b"plain words",
        Some(PIN),
        PutOptions::default(),
        None,
    )
    .unwrap();
    s.put("secret", b"secret words", Some(PIN), encrypted, None)
        .unwrap();
    let touches = server.touches();
    assert_eq!(kind(s.fetch("plain", None, None)), Kind::PinRequired);
    assert_eq!(kind(s.fetch("secret", None, None)), Kind::PinRequired);
    assert_eq!(
        kind(s.put("other", b"x", None, PutOptions::default(), None)),
        Kind::PinRequired
    );
    assert_eq!(
        kind(s.remove(&["plain"], None, RemoveOptions::default(), None)),
        Kind::PinRequired
    );
    assert_eq!(server.touches(), touches, "no touch before PinRequired");
    assert_eq!(&*s.fetch("plain", Some(PIN), None).unwrap(), b"plain words");
    assert_eq!(server.touches(), touches + 1, "one touch per assertion");
    // Without any PIN, from the copy: the checksum only.
    assert_eq!(s.fetch_unencrypted("plain").unwrap().0, b"plain words");

    // With it kept: one assertion fills it; then unencrypted blobs need
    // no PIN and no touch, encrypted ones still do.
    let mut k = session(&piv, true);
    assert_eq!(
        &*k.fetch("secret", Some(PIN), None).unwrap(),
        b"secret words"
    );
    let touches = server.touches();
    k.put("notes", b"kept key", None, PutOptions::default(), None)
        .unwrap();
    assert_eq!(&*k.fetch("notes", None, None).unwrap(), b"kept key");
    assert_eq!(&*k.fetch("plain", None, None).unwrap(), b"plain words");
    k.remove(&["notes"], None, RemoveOptions::default(), None)
        .unwrap();
    assert_eq!(server.touches(), touches, "no touch with the key kept");
    assert_eq!(kind(k.fetch("secret", None, None)), Kind::PinRequired);
    assert_eq!(
        kind(k.put("s2", b"x", None, encrypted, None)),
        Kind::PinRequired
    );
    // Forgotten: the PIN again.
    k.forget_management_key();
    assert_eq!(kind(k.fetch("plain", None, None)), Kind::PinRequired);

    // A wrong PIN tells the attempts left.
    let wrong = s.fetch("secret", Some("000000"), None).unwrap_err();
    assert_eq!(kind_of(&wrong), (Kind::WrongPin, Some(7)), "{wrong:#}");
    s.fetch("secret", Some(PIN), None).unwrap();

    // The observer: each touch announced, and its end, whatever it is; a
    // device call from inside it is refused.
    let seen = Arc::new(Mutex::new(Vec::new()));
    s.set_touch_observer(Some(Box::new(Watch {
        seen: seen.clone(),
        piv: piv.clone(),
    })));
    s.fetch("secret", Some(PIN), None).unwrap();
    server.set_touch(false);
    assert_eq!(kind(s.fetch("secret", Some(PIN), None)), Kind::NoTouch);
    server.set_touch(true);
    s.set_touch_observer(None);
    s.fetch("secret", Some(PIN), None).unwrap();
    let refused = "Confirm, inside: InvalidArgument";
    assert_eq!(*seen.lock().unwrap(), [refused, "done", refused, "done"]);

    // The devices, and whether they are set up.
    let listed = devices_on(piv.as_ref(), None).unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].has_store);

    // A cancel during a touch ends the call: Canceled, nothing written
    // (Linux: the touch ends early; elsewhere when it returns).
    if cfg!(target_os = "linux") {
        server.set_touch_mode(Touch::Never);
        let cancel = Cancel::new();
        let c = cancel.clone();
        let canceler = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            c.cancel();
        });
        let start = Instant::now();
        let writes = piv.write_count();
        assert_eq!(
            kind(s.put("late", b"x", Some(PIN), encrypted, Some(&cancel))),
            Kind::Canceled
        );
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(piv.write_count(), writes, "nothing written");
        canceler.join().unwrap();
        server.set_touch_mode(Touch::Now(true));
        assert!(!s.list().iter().any(|b| b.name == "late"));
    }
}
