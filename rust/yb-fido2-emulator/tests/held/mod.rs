// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! The emulator's touches, held for the seeded scheduler (spec 0066
//! S3.13.1), and the key they are asked on: shared by the fuzz tests.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use yb_core::fido2::socket::{SOCKET_ENV, SOCKET_IO};
use yb_core::fido2::Device;
use yb_core::orchestrator::post_quantum::create_post_quantum_store;
use yb_core::piv::{MgmtAlgo, PivBackend, VirtualPiv};
use yb_core::session::{PutOptions, SessionOptions, StoreSession};
use yb_core::test_utils::fuzz::{Ending, HeldTouches};
use yb_fido2_emulator::server::Server;
use yb_fido2_emulator::Touch;

pub const PIN: &str = "654321";
const FACTORY_MGMT: &str = "010203040506070801020304050607080102030405060708";
const MGMT: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718";

/// The emulator holds a request that waits for a touch until the
/// scheduler ends it.
pub struct ServerTouches {
    pub server: Arc<Server>,
    /// Whether a touch may end by the process-wide cancel.
    pub cancels: bool,
}

impl HeldTouches for ServerTouches {
    fn endings(&self) -> &'static [Ending] {
        if self.cancels && cfg!(target_os = "linux") {
            &[Ending::Touched, Ending::TimedOut, Ending::Canceled]
        } else {
            &[Ending::Touched, Ending::TimedOut]
        }
    }

    fn pending(&self) -> bool {
        self.server.pending_since().is_some()
    }

    fn end(&self, ending: Ending) {
        let server = &self.server;
        match ending {
            Ending::Touched => server.set_touch_mode(Touch::At(Instant::now())),
            Ending::TimedOut => server.set_token_timeout(Some(Duration::ZERO)),
            Ending::Canceled => assert!(yb_core::fido2::cancel_touch(), "no touch request"),
            // yb-core's timer ends the request.
            Ending::Token => {}
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while server.pending_since().is_some() {
            assert!(Instant::now() < deadline, "the emulator kept the request");
            std::thread::sleep(Duration::from_millis(1));
        }
        server.set_touch_mode(Touch::Never);
        server.set_token_timeout(None);
    }
}

/// A store on a simulated YubiKey, its FIDO2 side served by the emulator
/// (`YB_FIDO2_SOCKET`, process-wide: one setup per test binary).
pub struct Setup {
    pub piv: Arc<VirtualPiv>,
    pub server: Arc<Server>,
    _dir: tempfile::TempDir,
}

impl Setup {
    /// A store holding the encrypted blob "a".
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let server = Arc::new(Server::start(&dir.path().join("fido2"), Some(88_888_888)).unwrap());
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
        let mut s = StoreSession::with_backend(
            piv.clone() as Arc<dyn PivBackend>,
            SessionOptions::default(),
        )
        .unwrap();
        let encrypted = PutOptions {
            encrypt: true,
            ..PutOptions::default()
        };
        s.put("a", b"the secret of blob a", Some(PIN), encrypted, None)
            .unwrap();
        Self {
            piv,
            server,
            _dir: dir,
        }
    }
}
