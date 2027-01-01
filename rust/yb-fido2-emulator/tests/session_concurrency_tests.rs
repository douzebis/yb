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
use yb_core::piv::{DeviceFamily, MgmtAlgo, PivBackend, VirtualPiv};
use yb_core::runtime::turn::set_test_hook;
use yb_core::runtime::{device_name, Turn, Use};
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

/// What a seed runs with.
#[derive(Clone, Copy)]
struct Config {
    turn: bool,
    use_lock: bool,
    crash: f64,
}

const ON: Config = Config {
    turn: true,
    use_lock: true,
    crash: 0.002,
};

/// One seed: two clients fetch "a" (a touch each time), one refreshes
/// (PIV only), one is a yb command that asks the PIN after
/// `PinRequired`, one is admin on the key.
fn run(setup: &Setup, seed: u64, config: Config) -> Run {
    const CLIENTS: usize = 5;
    let touches = Arc::new(ServerTouches(Arc::clone(&setup.server)));
    let sched = Scheduler::with_touches(seed, CLIENTS, config.crash, true, touches);
    sched.use_turn(config.turn);
    sched.use_lock(config.use_lock);
    setup.server.set_touch_mode(Touch::Never);
    setup.piv.set_scheduler(sched.clone());
    set_test_hook(Some(sched.clone()));
    set_io_hooks(Some(sched.clone()));
    let device = device_name(DeviceFamily::YubiKey, "88888888");
    let answers = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..CLIENTS)
            .map(|c| {
                let (sched, piv, device) = (&sched, &setup.piv, &device);
                scope.spawn(move || sched.run_client(c, || client(c, sched, piv, device)))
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

fn client(c: usize, sched: &Scheduler, piv: &Arc<VirtualPiv>, device: &str) -> Vec<String> {
    if c == 4 {
        // Admin: the use lock alone, then its device work in a turn.
        return (0..2)
            .map(|round| {
                sched.idle(c, 5 + 10 * round);
                Use::alone(device)
            })
            .map(|taken| match taken {
                Ok(_admin) => {
                    let done = Turn::take_here()
                        .and_then(|_turn| piv.read_object(&piv.reader_name(), 0x5F_0000));
                    answer(done.map(|_| ()), "admin")
                }
                Err(e) => format!("admin {:?}", kind_of(&e).0),
            })
            .collect();
    }
    let mut s = match StoreSession::with_backend(
        piv.clone() as Arc<dyn PivBackend>,
        SessionOptions::default(),
    ) {
        Ok(s) => s,
        Err(e) => return vec![format!("open {:?}", kind_of(&e).0)],
    };
    match c {
        0 | 1 => (0..2)
            .map(|_| answer(s.fetch("a", Some(PIN), None), "fetched"))
            .collect(),
        2 => (0..3)
            .map(|_| answer(s.refresh(None), "refreshed"))
            .collect(),
        _ => {
            // A yb command: no PIN given, asked after PinRequired.
            let first = answer(s.fetch("a", None, None), "fetched");
            sched.typing(c, 3);
            vec![first, answer(s.fetch("a", Some(PIN), None), "fetched")]
        }
    }
}

#[test]
fn sessions_take_turns_and_nothing_crosses_a_touch() {
    let setup = Setup::new();
    let (mut admin_ran, mut admin_refused) = (0, 0);
    for seed in 0..10 {
        let first = run(&setup, seed, ON);
        admin_ran += first.answers[4].iter().filter(|a| *a == "admin").count();
        admin_refused += first.answers[4]
            .iter()
            .filter(|a| *a == "admin Busy")
            .count();
        assert!(
            first.violations.is_empty(),
            "seed {seed}: {:#?}\n{:#?}",
            first.violations,
            first.trace
        );
        let second = run(&setup, seed, ON);
        assert_eq!(first.trace, second.trace, "seed {seed}: the trace differs");
        assert_eq!(
            first.answers, second.answers,
            "seed {seed}: the answers differ"
        );
        // A fetch succeeds only if its touch was given (a crash may end
        // one after its touch).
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
        assert!(fetched <= touched, "seed {seed}: {:#?}", first.trace);
        // The yb command's first call asked nothing of the key, unless
        // admin held the key when it opened (Busy, at once).
        assert!(
            ["PinRequired", "open Busy"].contains(&first.answers[3][0].as_str()),
            "seed {seed}: {:?}",
            first.answers[3]
        );
    }

    // The seeds reached both sides of the use lock.
    assert!(
        admin_ran > 0 && admin_refused > 0,
        "admin ran {admin_ran} times, was refused {admin_refused} times"
    );

    // Without the turn, some seed breaks 0027 or 0036.
    let no_turn = Config { turn: false, ..ON };
    let broken = (0..10)
        .filter(|&seed| !run(&setup, seed, no_turn).violations.is_empty())
        .count();
    assert!(broken > 0, "without the turn, no seed broke a guarantee");

    // Without the use lock, some seed runs admin beside a session (0037).
    let no_use = Config {
        use_lock: false,
        ..ON
    };
    let beside = (0..10)
        .filter(|&seed| {
            run(&setup, seed, no_use)
                .violations
                .iter()
                .any(|v| v.contains("0037"))
        })
        .count();
    assert!(
        beside > 0,
        "without the use lock, admin never ran beside a session"
    );
}
