// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0066 S3.13.1 — sessions at once on one simulated YubiKey, ordered
//! by the seeded scheduler, which is the card's scheduler, the turn's test
//! hook and the emulator socket's hooks: it sees every exchange, every
//! touch and the turn, and checks invariants 0027 (no exchange during
//! another's touch) and 0036 (every exchange inside the turn).  Without
//! the turn, some seed breaks them: the checks can fail.  (One test:
//! `YB_FIDO2_SOCKET` is process-wide.)

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use yb_core::fido2::socket::{set_io_hooks, SOCKET_ENV, SOCKET_IO};
use yb_core::fido2::Device;
use yb_core::orchestrator::post_quantum::create_post_quantum_store;
use yb_core::piv::lock::ThreadLock;
use yb_core::piv::{MgmtAlgo, PivBackend, VirtualPiv};
use yb_core::runtime::turn::set_test_hook;
use yb_core::session::{kind_of, PutOptions, SessionOptions, StoreSession};
use yb_core::test_utils::fuzz::{Ending, HeldTouches, Scheduler};
use yb_fido2_emulator::server::Server;
use yb_fido2_emulator::Touch;

const PIN: &str = "654321";
const FACTORY_MGMT: &str = "010203040506070801020304050607080102030405060708";
const MGMT: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718";
const SECRET: &[u8] = b"the secret of blob a";

/// The emulator holds a request that waits for a touch until the
/// scheduler ends it.
struct ServerTouches(Arc<Server>);

impl HeldTouches for ServerTouches {
    fn endings(&self) -> &'static [Ending] {
        if cfg!(target_os = "linux") {
            &[Ending::Touched, Ending::TimedOut, Ending::Canceled]
        } else {
            &[Ending::Touched, Ending::TimedOut]
        }
    }

    fn pending(&self) -> bool {
        self.0.pending_since().is_some()
    }

    fn end(&self, ending: Ending) {
        let server = &self.0;
        match ending {
            Ending::Touched => server.set_touch_mode(Touch::At(Instant::now())),
            Ending::TimedOut => server.set_token_timeout(Some(Duration::ZERO)),
            Ending::Canceled => assert!(yb_core::fido2::cancel_touch(), "no touch request"),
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

struct Setup {
    piv: Arc<VirtualPiv>,
    server: Arc<Server>,
    _dir: tempfile::TempDir,
}

impl Setup {
    /// A store holding the encrypted blob "a", its FIDO2 side served by
    /// the emulator.
    fn new() -> Self {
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
        let mut s = session(&piv);
        let encrypted = PutOptions {
            encrypt: true,
            ..PutOptions::default()
        };
        s.put("a", SECRET, Some(PIN), encrypted, None).unwrap();
        Self {
            piv,
            server,
            _dir: dir,
        }
    }
}

fn session(piv: &Arc<VirtualPiv>) -> StoreSession {
    StoreSession::with_backend(
        piv.clone() as Arc<dyn PivBackend>,
        SessionOptions::default(),
    )
    .unwrap()
}

fn answer<T>(r: anyhow::Result<T>, ok: &str) -> String {
    match r {
        Ok(_) => ok.to_owned(),
        Err(e) => format!("{:?}", kind_of(&e).0),
    }
}

struct Run {
    trace: Vec<String>,
    violations: Vec<String>,
    answers: Vec<Vec<String>>,
}

/// One seed: two clients fetch "a" (a touch each time), one refreshes
/// (PIV only); with the turn, or without it.
fn run(setup: &Setup, seed: u64, turn: bool) -> Run {
    const CLIENTS: usize = 3;
    let touches = Arc::new(ServerTouches(Arc::clone(&setup.server)));
    let sched = Scheduler::with_touches(seed, CLIENTS, 0.0, true, touches);
    sched.use_turn(turn);
    setup.server.set_touch_mode(Touch::Never);
    setup.piv.set_scheduler(sched.clone());
    set_test_hook(Some(sched.clone()));
    set_io_hooks(Some(sched.clone()));
    let answers = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..CLIENTS)
            .map(|c| {
                let (sched, piv) = (&sched, &setup.piv);
                scope.spawn(move || {
                    sched.run_client(c, || {
                        let mut s = session(piv);
                        if c < 2 {
                            (0..2)
                                .map(|_| answer(s.fetch("a", Some(PIN), None), "fetched"))
                                .collect::<Vec<_>>()
                        } else {
                            (0..3)
                                .map(|_| answer(s.refresh(None), "refreshed"))
                                .collect::<Vec<_>>()
                        }
                    })
                })
            })
            .collect();
        sched.release(CLIENTS);
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Vec<_>>()
    });
    set_io_hooks(None);
    set_test_hook(None);
    setup.piv.set_scheduler(Arc::new(ThreadLock::default()));
    setup.server.set_touch_mode(Touch::Now(true));
    Run {
        trace: sched.trace(),
        violations: sched.violations(),
        answers,
    }
}

#[test]
fn sessions_take_turns_and_nothing_crosses_a_touch() {
    let setup = Setup::new();
    let mut overlaps = 0;
    for seed in 0..10 {
        let first = run(&setup, seed, true);
        assert!(
            first.violations.is_empty(),
            "seed {seed}: {:#?}\n{:#?}",
            first.violations,
            first.trace
        );
        let second = run(&setup, seed, true);
        assert_eq!(first.trace, second.trace, "seed {seed}: the trace differs");
        assert_eq!(
            first.answers, second.answers,
            "seed {seed}: the answers differ"
        );
        // A fetch succeeds exactly when its touch was given.
        let touched = first
            .trace
            .iter()
            .filter(|e| e.ends_with("Touched"))
            .count();
        let fetched = first
            .answers
            .iter()
            .flatten()
            .filter(|a| *a == "fetched")
            .count();
        assert_eq!(touched, fetched, "seed {seed}: {:#?}", first.trace);
        overlaps += first.trace.iter().filter(|e| e.contains("during")).count();
    }
    assert_eq!(overlaps, 0, "an exchange during another's touch");

    // Without the turn, some seed breaks a guarantee.
    let broken = (0..10)
        .filter(|&seed| !run(&setup, seed, false).violations.is_empty())
        .count();
    assert!(broken > 0, "without the turn, no seed broke a guarantee");
}
