// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0066 S3.13.1, step 3.2 of its order of work: the prototype of the
//! fuzzer's FIDO2 part.
//!
//! The question: can a seed replay when a client is blocked inside
//! libfido2 during a touch?  Today's scheduler (`yb-core/tests/
//! concurrency_tests.rs`) runs one client at a time and switches at card
//! commands; a client waiting for a touch waits inside libfido2, where no
//! card hook runs.
//!
//! How this prototype answers it:
//!
//! - one emulator for every client: the emulator's server
//!   (`yb_fido2_emulator::server`), in process, which serves one
//!   connection at a time, first come first served, as one device would;
//! - the clients' libfido2 talks to it through I/O functions of this file,
//!   which are the FIDO2 hooks: each report written is a point where the
//!   scheduler may switch; a read finds the reply, or the request pending
//!   for a touch, or the device serving another client;
//! - a pending touch is held (`Touch::Never`) until the scheduler ends it,
//!   at a seeded step, with a touch, the token's timeout, or a cancel
//!   (`yb_core::fido2::cancel_touch`, as a cancel token will); it then
//!   waits until the emulator has answered, and resumes the client alone;
//! - reads are not switching points: the keepalives a held request gets
//!   depend on time, so the number of reads does too.
//!
//! The test runs each seed twice and asks for the same trace and the same
//! answers, then checks that the seeds reached the cases that matter: a
//! PIV client running during a touch, a client waiting for the device, and
//! each way a touch ends.

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use std::cell::Cell;
use std::collections::{BTreeSet, VecDeque};
use std::ffi::{c_char, c_int, c_void, CStr};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use yb_core::fido2::ffi::FidoDevIo;
use yb_core::fido2::Device;
use yb_core::orchestrator::post_quantum::{create_post_quantum_store, PostQuantumProtection};
use yb_core::orchestrator::{store_blob_with_options, WriteOptions};
use yb_core::piv::{CardScheduler, MgmtAlgo, PivBackend, VirtualPiv};
use yb_core::store::Store;
use yb_core::{list_blobs, Compression};
use yb_fido2_emulator::server::Server;
use yb_fido2_emulator::Touch;

const PIN: &str = "654321";
const FACTORY_MGMT: &str = "010203040506070801020304050607080102030405060708";
const MGMT: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718";
const SECRET: &[u8] = b"the secret of blob a";
const REPORT_LEN: usize = 64;

// ---------------------------------------------------------------------------
// The scheduler
// ---------------------------------------------------------------------------

thread_local! {
    static CLIENT: Cell<Option<usize>> = const { Cell::new(None) };
}

fn me() -> Option<usize> {
    CLIENT.with(Cell::get)
}

/// The scheduler of the running seed, for the I/O functions (C callbacks
/// with no context).
static CURRENT: Mutex<Option<Arc<Scheduler>>> = Mutex::new(None);

fn current() -> Option<Arc<Scheduler>> {
    CURRENT.lock().unwrap().clone()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ending {
    Touched,
    TimedOut,
    Canceled,
}

struct State {
    rng: StdRng,
    running: Option<usize>,
    ready: BTreeSet<usize>,
    /// Clients waiting for the card lock.
    card_blocked: BTreeSet<usize>,
    card_owner: Option<usize>,
    depth: Vec<usize>,
    /// The client whose touch request is pending, held by the emulator.
    touching: Option<usize>,
    /// The FIDO2 connections, in the order the emulator serves them.
    conns: VecDeque<usize>,
    /// Clients whose connection waits for the emulator.
    device_blocked: BTreeSet<usize>,
    trace: Vec<String>,
}

struct Scheduler {
    state: Mutex<State>,
    turn: Condvar,
    server: Arc<Server>,
}

impl Scheduler {
    fn new(seed: u64, clients: usize, server: Arc<Server>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                rng: StdRng::seed_from_u64(seed),
                running: None,
                ready: BTreeSet::new(),
                card_blocked: BTreeSet::new(),
                card_owner: None,
                depth: vec![0; clients],
                touching: None,
                conns: VecDeque::new(),
                device_blocked: BTreeSet::new(),
                trace: Vec::new(),
            }),
            turn: Condvar::new(),
            server,
        })
    }

    /// Choose what happens next: a ready client runs, or the pending touch
    /// ends (and its client runs).
    fn schedule(&self, s: &mut State) {
        let ready: Vec<usize> = s.ready.iter().copied().collect();
        let choices = ready.len() + usize::from(s.touching.is_some());
        if choices == 0 {
            assert!(
                s.card_blocked.is_empty() && s.device_blocked.is_empty(),
                "every client waits: {:?}",
                s.trace
            );
            s.running = None;
            return;
        }
        let pick = s.rng.gen_range(0..choices);
        if pick < ready.len() {
            let next = ready[pick];
            s.ready.remove(&next);
            s.running = Some(next);
            return;
        }
        let c = s.touching.take().unwrap();
        let ending = match s.rng.gen_range(0..3) {
            0 => Ending::Touched,
            1 => Ending::TimedOut,
            _ => Ending::Canceled,
        };
        s.trace.push(format!("{c}: touch ends, {ending:?}"));
        self.end_touch(ending);
        s.running = Some(c);
    }

    /// End the held request, and wait until the emulator has answered it.
    fn end_touch(&self, ending: Ending) {
        match ending {
            Ending::Touched => self.server.set_touch_mode(Touch::At(Instant::now())),
            Ending::TimedOut => self.server.set_token_timeout(Some(Duration::ZERO)),
            Ending::Canceled => assert!(yb_core::fido2::cancel_touch(), "no touch request"),
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.server.pending_since().is_some() {
            assert!(Instant::now() < deadline, "the emulator kept the request");
            std::thread::sleep(Duration::from_millis(1));
        }
        self.server.set_touch_mode(Touch::Never);
        self.server.set_token_timeout(None);
    }

    fn wait_turn<'a>(&'a self, mut s: MutexGuard<'a, State>, c: usize) -> MutexGuard<'a, State> {
        self.turn.notify_all();
        while s.running != Some(c) {
            s = self.turn.wait(s).unwrap();
        }
        s
    }

    fn yield_turn<'a>(&'a self, mut s: MutexGuard<'a, State>, c: usize) -> MutexGuard<'a, State> {
        s.ready.insert(c);
        self.schedule(&mut s);
        self.wait_turn(s, c)
    }

    fn run_client<T>(&self, c: usize, body: impl FnOnce() -> T) -> T {
        CLIENT.with(|cell| cell.set(Some(c)));
        {
            let mut s = self.state.lock().unwrap();
            s.ready.insert(c);
            drop(self.wait_turn(s, c));
        }
        let result = body();
        let mut s = self.state.lock().unwrap();
        s.trace.push(format!("{c}: done"));
        assert_eq!(s.depth[c], 0, "client {c} ended holding the card lock");
        self.schedule(&mut s);
        self.turn.notify_all();
        result
    }

    fn release(&self, clients: usize) {
        loop {
            let mut s = self.state.lock().unwrap();
            if s.ready.len() == clients {
                self.schedule(&mut s);
                self.turn.notify_all();
                return;
            }
            drop(s);
            std::thread::yield_now();
        }
    }

    // --- The FIDO2 hooks -------------------------------------------------

    fn opened(&self, c: usize) {
        let mut s = self.state.lock().unwrap();
        s.conns.push_back(c);
        s.trace.push(format!("{c}: opens"));
    }

    fn closed(&self, c: usize) {
        let mut s = self.state.lock().unwrap();
        s.conns.retain(|&x| x != c);
        s.trace.push(format!("{c}: closes"));
        if let Some(&next) = s.conns.front() {
            if s.device_blocked.remove(&next) {
                s.ready.insert(next);
            }
        }
    }

    fn before_write(&self, c: usize) {
        let mut s = self.yield_turn(self.state.lock().unwrap(), c);
        s.trace.push(format!("{c}: fido2"));
    }

    /// Before a read: wait for the device, or hold the touch, or go on
    /// once the reply is there.
    fn before_read(&self, c: usize, stream: &UnixStream) {
        let mut s = self.state.lock().unwrap();
        if s.conns.front() != Some(&c) {
            s.trace.push(format!("{c}: waits for the device"));
            s.device_blocked.insert(c);
            self.schedule(&mut s);
            s = self.wait_turn(s, c);
        }
        drop(s);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if self.server.pending_since().is_some() {
                let mut s = self.state.lock().unwrap();
                s.trace.push(format!("{c}: touch pending"));
                s.touching = Some(c);
                self.schedule(&mut s);
                drop(self.wait_turn(s, c));
                continue;
            }
            if readable(stream) {
                return;
            }
            assert!(Instant::now() < deadline, "no reply from the emulator");
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

impl CardScheduler for Scheduler {
    fn lock(&self) {
        let Some(c) = me() else { return };
        let mut s = self.yield_turn(self.state.lock().unwrap(), c);
        loop {
            if s.card_owner.is_none() || s.card_owner == Some(c) {
                s.card_owner = Some(c);
                s.depth[c] += 1;
                return;
            }
            s.card_blocked.insert(c);
            self.schedule(&mut s);
            s = self.wait_turn(s, c);
        }
    }

    fn unlock(&self) {
        let Some(c) = me() else { return };
        let mut s = self.state.lock().unwrap();
        s.depth[c] -= 1;
        if s.depth[c] == 0 && s.card_owner == Some(c) {
            s.card_owner = None;
            let blocked = std::mem::take(&mut s.card_blocked);
            s.ready.extend(blocked);
        }
    }

    fn command(&self) -> anyhow::Result<()> {
        let Some(c) = me() else { return Ok(()) };
        let mut s = self.yield_turn(self.state.lock().unwrap(), c);
        let during = match s.touching {
            Some(t) => format!(" (during {t}'s touch)"),
            None => String::new(),
        };
        s.trace.push(format!("{c}: card{during}"));
        Ok(())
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
        sched.before_read(c, stream);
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
    let sched = Scheduler::new(seed, CLIENTS, Arc::clone(&setup.server));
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
    let trace = std::mem::take(&mut sched.state.lock().unwrap().trace);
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
        if std::env::var_os("YB_PROTOTYPE_TRACE").is_some() {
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
    assert_eq!(endings.len(), 3, "endings seen: {endings:?}");
}
