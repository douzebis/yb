// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0066 S3.13.1 — concurrent access with the FIDO2 side.
//!
//! The clients share one simulated YubiKey: its PIV side (`VirtualPiv`)
//! and its FIDO2 side, the emulator's server, in process, which serves one
//! connection at a time, as one device does.  The seeded scheduler of
//! `yb_core::test_utils::fuzz` orders them: the clients' libfido2 talks to
//! the emulator through I/O functions of this file, which call its FIDO2
//! hooks.  A request that waits for a touch is held (`Touch::Never`) until
//! the scheduler ends it at a seeded step, with a touch, the token's
//! timeout, or a cancel (`yb_core::fido2::cancel_touch`).
//!
//! The first test is the prototype of step 3.2 of spec 0066's order of
//! work: a seed replays when a client is blocked inside libfido2 during a
//! touch.  `YB_FUZZ_TRACE` prints each seed's trace.

use std::collections::BTreeSet;
use std::ffi::{c_char, c_int, c_void, CStr};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use yb_core::fido2::ffi::FidoDevIo;
use yb_core::fido2::Device;
use yb_core::orchestrator::post_quantum::{create_post_quantum_store, PostQuantumProtection};
use yb_core::orchestrator::{store_blob_with_options, WriteOptions};
use yb_core::piv::{MgmtAlgo, PivBackend, VirtualPiv};
use yb_core::store::Store;
use yb_core::test_utils::fuzz::{me, Ending, HeldTouches, Scheduler};
use yb_core::{list_blobs, Compression};
use yb_fido2_emulator::server::Server;
use yb_fido2_emulator::Touch;

const PIN: &str = "654321";
const FACTORY_MGMT: &str = "010203040506070801020304050607080102030405060708";
const MGMT: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718";
const SECRET: &[u8] = b"the secret of blob a";
const REPORT_LEN: usize = 64;

// ---------------------------------------------------------------------------
// The emulator's touches, held for the scheduler
// ---------------------------------------------------------------------------

/// The scheduler of the running seed, for the I/O functions (C callbacks
/// with no context).
static CURRENT: Mutex<Option<Arc<Scheduler>>> = Mutex::new(None);

fn current() -> Option<Arc<Scheduler>> {
    CURRENT.lock().unwrap().clone()
}

/// The emulator's server holds a request that waits for a touch
/// (`Touch::Never`) until the scheduler ends it.
struct ServerTouches(Arc<Server>);

impl HeldTouches for ServerTouches {
    fn endings(&self) -> &'static [Ending] {
        if cfg!(target_os = "linux") {
            &[Ending::Touched, Ending::TimedOut, Ending::Canceled]
        } else {
            // Ending a touch early is Linux only (spec 0063).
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
            // No client of this test has a token.
            Ending::Token => unreachable!("no token given"),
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

fn readable(stream: &UnixStream) -> bool {
    let mut fd = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd, no wait.
    unsafe { libc::poll(&mut fd, 1, 0) > 0 }
}

// ---------------------------------------------------------------------------
// libfido2's I/O functions over the emulator's socket, with the hooks
// ---------------------------------------------------------------------------

unsafe extern "C" fn io_open(path: *const c_char) -> *mut c_void {
    let Ok(path) = CStr::from_ptr(path).to_str() else {
        return std::ptr::null_mut();
    };
    if let (Some(c), Some(sched)) = (me(), current()) {
        sched.opened(c);
    }
    match UnixStream::connect(path) {
        Ok(stream) => Box::into_raw(Box::new(stream)).cast(),
        Err(_) => std::ptr::null_mut(),
    }
}

unsafe extern "C" fn io_close(handle: *mut c_void) {
    if handle.is_null() {
        return;
    }
    drop(Box::from_raw(handle.cast::<UnixStream>()));
    if let (Some(c), Some(sched)) = (me(), current()) {
        sched.closed(c);
    }
}

unsafe extern "C" fn io_write(handle: *mut c_void, buf: *const u8, len: usize) -> c_int {
    // A cancel comes from yb-core's timer thread, which is no client.
    if let (Some(c), Some(sched)) = (me(), current()) {
        sched.before_write(c);
    }
    let mut stream = &*handle.cast::<UnixStream>();
    match stream.write_all(std::slice::from_raw_parts(buf, len)) {
        Ok(()) => len as c_int,
        Err(_) => -1,
    }
}

unsafe extern "C" fn io_read(handle: *mut c_void, buf: *mut u8, len: usize, ms: c_int) -> c_int {
    let mut stream = &*handle.cast::<UnixStream>();
    if let (Some(c), Some(sched)) = (me(), current()) {
        sched.before_read(c, || readable(stream));
    }
    let timeout = (ms > 0).then(|| Duration::from_millis(ms as u64));
    if stream.set_read_timeout(timeout).is_err() {
        return -1;
    }
    let mut report = [0u8; REPORT_LEN];
    match stream.read_exact(&mut report) {
        Ok(()) => {
            let n = len.min(REPORT_LEN);
            std::ptr::copy_nonoverlapping(report.as_ptr(), buf, n);
            n as c_int
        }
        Err(_) => -1,
    }
}

const IO: FidoDevIo = FidoDevIo {
    open: io_open,
    close: io_close,
    read: io_read,
    write: io_write,
};

// ---------------------------------------------------------------------------
// The setup and the clients
// ---------------------------------------------------------------------------

struct Setup {
    piv: VirtualPiv,
    reader: String,
    server: Arc<Server>,
    _dir: tempfile::TempDir,
}

impl Setup {
    /// A store on a simulated YubiKey, its FIDO2 side served by the
    /// emulator, holding the encrypted blob "a".
    fn new() -> Self {
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../yb-core/tests/fixtures/with_key.yaml");
        let piv = VirtualPiv::from_fixture(&fixture).unwrap();
        let reader = piv.reader_name();
        piv.set_management_key(&reader, FACTORY_MGMT, MGMT, MgmtAlgo::Tdes)
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let server = Arc::new(Server::start(&dir.path().join("fido2"), Some(77_777_777)).unwrap());
        server.set_touch(true);
        {
            let dev = Device::open_with_io_path(server.path.to_str().unwrap(), &IO).unwrap();
            dev.set_pin(PIN).unwrap();
            let mut store = create_post_quantum_store(
                &piv,
                &reader,
                &dev,
                PIN,
                MGMT,
                MgmtAlgo::Tdes,
                16,
                &|| {},
            )
            .unwrap();
            let protection = PostQuantumProtection {
                piv: &piv,
                reader: &reader,
                descriptor: &store.descriptor().unwrap().clone(),
                fido2: &dev,
                pin: PIN,
                on_touch: &|| {},
                on_touched: &|| {},
                cache: None,
            };
            let stored = store_blob_with_options(
                &mut store,
                &piv,
                &protection,
                "a",
                SECRET,
                true,
                Compression::Auto,
                None,
                WriteOptions::default(),
            )
            .unwrap();
            assert!(stored);
        }
        server.set_touch_mode(Touch::Never);
        Self {
            piv,
            reader,
            server,
            _dir: dir,
        }
    }

    /// A fetch of "a", as `yb fetch` does it: read the store, open the
    /// FIDO2 side, one assertion, close.
    fn fetch(&self) -> String {
        let r = (|| -> anyhow::Result<Vec<u8>> {
            let store = Store::from_device(&self.reader, &self.piv)?;
            let dev = Device::open_with_io_path(self.server.path.to_str().unwrap(), &IO)?;
            let descriptor = store.descriptor().expect("a store").clone();
            let protection = PostQuantumProtection {
                piv: &self.piv,
                reader: &self.reader,
                descriptor: &descriptor,
                fido2: &dev,
                pin: PIN,
                on_touch: &|| {},
                on_touched: &|| {},
                cache: None,
            };
            let mut got = protection.fetch_batch(&store, &["a"])?;
            got.remove(0).unwrap()
        })();
        match r {
            Ok(content) if content == SECRET => "fetched".into(),
            Ok(other) => format!("wrong content: {other:?}"),
            Err(e) => format!("failed: {e:#}"),
        }
    }

    /// A listing, PIV only.
    fn list(&self) -> String {
        match Store::from_device(&self.reader, &self.piv) {
            Ok(store) => {
                let names: Vec<String> = list_blobs(&store).into_iter().map(|b| b.name).collect();
                format!("listed {names:?}")
            }
            Err(e) => format!("failed: {e:#}"),
        }
    }
}

/// Run one seed: two clients fetch "a" (one touch each time), one lists.
fn run(setup: &Setup, seed: u64) -> (Vec<String>, Vec<Vec<String>>) {
    const CLIENTS: usize = 3;
    const OPS: usize = 3;
    let touches = Arc::new(ServerTouches(Arc::clone(&setup.server)));
    let sched = Scheduler::with_touches(seed, CLIENTS, 0.0, true, touches);
    setup.piv.set_scheduler(sched.clone());
    *CURRENT.lock().unwrap() = Some(sched.clone());
    let answers = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..CLIENTS)
            .map(|c| {
                let sched = &sched;
                scope.spawn(move || {
                    sched.run_client(c, || {
                        (0..OPS)
                            .map(|_| if c < 2 { setup.fetch() } else { setup.list() })
                            .collect::<Vec<_>>()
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
    *CURRENT.lock().unwrap() = None;
    let trace = sched.trace();
    (trace, answers)
}

#[test]
fn a_seed_replays_with_a_client_blocked_in_libfido2_during_a_touch() {
    let setup = Setup::new();
    let mut seen_touch_overlap = false;
    let mut seen_device_wait = false;
    let mut endings = BTreeSet::new();
    for seed in 0..12 {
        let first = run(&setup, seed);
        let second = run(&setup, seed);
        assert_eq!(first.0, second.0, "seed {seed}: the trace differs");
        assert_eq!(first.1, second.1, "seed {seed}: the answers differ");
        let trace = &first.0;
        if std::env::var_os("YB_FUZZ_TRACE").is_some() {
            eprintln!("seed {seed}: {trace:#?}\n{:#?}", first.1);
        }
        seen_touch_overlap |= trace.iter().any(|e| e.contains("during"));
        seen_device_wait |= trace.iter().any(|e| e.contains("waits for the device"));
        for e in trace {
            for ending in ["Touched", "TimedOut", "Canceled"] {
                if e.ends_with(ending) {
                    endings.insert(ending);
                }
            }
        }
        // A fetch succeeds exactly when its touch was given.
        let touched = trace.iter().filter(|e| e.ends_with("Touched")).count();
        let fetched = first.1.iter().flatten().filter(|a| *a == "fetched").count();
        assert_eq!(touched, fetched, "seed {seed}: {trace:#?}\n{:#?}", first.1);
    }
    assert!(
        seen_touch_overlap,
        "no seed ran a PIV client during a touch"
    );
    assert!(seen_device_wait, "no seed had a client wait for the device");
    let playable = ServerTouches(Arc::clone(&setup.server)).endings().len();
    assert_eq!(endings.len(), playable, "endings seen: {endings:?}");
}
