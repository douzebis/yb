// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! A FIDO2 authenticator in memory, for yb's tests (spec 0028, "Tests").
//!
//! Google's OpenSK (`TestEnv`) answers libfido2 through its custom I/O
//! functions ([`io_open`], [`io_close`], [`io_read`], [`io_write`]): no USB
//! device, no root, and it runs in the Nix build sandbox.  It also answers
//! Yubico's `READ_CONFIG` vendor command with a configured serial, as a
//! YubiKey does, which OpenSK does not know.
//!
//! One emulator per thread (tests run in parallel threads).  The touch is
//! scripted ([`set_touch`], [`set_touch_mode`]); [`power_cycle`] simulates
//! unplugging and replugging; [`save_state`] and [`restore_state`] carry the
//! persistent state across processes (the command-line tests).
//!
//! Requests that wait for a touch can stay pending (spec 0063 S4): with
//! [`Touch::At`] or [`Touch::Never`], a makeCredential, or a getAssertion
//! whose `up` option isn't false, is held, with keepalives every 100 ms,
//! until the touch, a `CTAPHID_CANCEL` (answered with the CBOR status
//! 0x2D, as a real authenticator does; OpenSK ignores cancels), or the
//! token's timeout ([`set_token_timeout`]: a `CTAPHID_ERROR 0x2F` frame, as
//! the eToken sends).  The state of an open device lives in a port shared
//! by its handle, so a cancel written from another thread (yb's timer)
//! reaches it; OpenSK itself stays on the emulator's thread.

use opensk::api::persist::Persist;
use opensk::api::user_presence::UserPresenceError;
use opensk::env::test::TestEnv;
use opensk::env::Env;
use opensk::{Ctap, Transport};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::ffi::{c_char, c_int, c_void};
use std::rc::Rc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const REPORT_LEN: usize = 64;
const TYPE_INIT: u8 = 0x80;
/// CTAPHID commands (without the INIT bit).
const CMD_CBOR: u8 = 0x10;
const CMD_CANCEL: u8 = 0x11;
const CMD_KEEPALIVE: u8 = 0x3b;
const CMD_ERROR: u8 = 0x3f;
/// Yubico's vendor command `READ_CONFIG`.
const YK_READ_CONFIG: u8 = 0x42;
/// CTAP2 commands that wait for a touch.
const CTAP_MAKE_CREDENTIAL: u8 = 0x01;
const CTAP_GET_ASSERTION: u8 = 0x02;
/// The CTAP2 status of a cancelled request (`CTAP2_ERR_KEEPALIVE_CANCEL`).
const STATUS_KEEPALIVE_CANCEL: u8 = 0x2d;
/// The eToken's timeout status (`CTAP2_ERR_USER_ACTION_TIMEOUT`).
const STATUS_ACTION_TIMEOUT: u8 = 0x2f;
/// A keepalive's status: waiting for the user (`STATUS_UPNEEDED`).
const KEEPALIVE_UP_NEEDED: u8 = 0x02;
const KEEPALIVE_EVERY: Duration = Duration::from_millis(100);

/// How a request that waits for a touch is answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Touch {
    /// At once: given (`true`) or refused, as OpenSK's test environment
    /// does (the default: given).
    Now(bool),
    /// The finger comes at this instant and stays: the first such request
    /// pending at or after it is touched then.
    At(Instant),
    /// Never: the request stays pending until a cancel or the token's
    /// timeout.
    Never,
}

/// What a pending request does with a `CTAPHID_CANCEL`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cancels {
    /// Ends it (the default).
    Honored,
    /// Ignored during the request's first part (the eToken ignores cancels
    /// during the PIN exchange, spec 0063), honored after.
    IgnoredFor(Duration),
    /// Always ignored (a stuck device, for yb's backstop).
    Ignored,
}

#[derive(Clone, Copy)]
struct Config {
    touch: Touch,
    cancels: Cancels,
    token_timeout: Option<Duration>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            touch: Touch::Now(true),
            cancels: Cancels::Honored,
            token_timeout: None,
        }
    }
}

struct Emulator {
    ctap: Ctap<TestEnv>,
    serial: Option<u32>,
}

thread_local! {
    static EMULATOR: RefCell<Option<Emulator>> = const { RefCell::new(None) };
    static CONFIG: Cell<Config> = Cell::new(Config::default());
    /// Whether OpenSK's user-presence check is given right now.
    static PRESENCE: Rc<Cell<bool>> = Rc::new(Cell::new(true));
    static TOUCHES: Rc<Cell<u32>> = Rc::new(Cell::new(0));
    static RECORD: RefCell<Record> = RefCell::new(Record::default());
}

/// What the emulator saw of the requests that waited for a touch, on this
/// thread.
#[derive(Clone, Debug, Default)]
pub struct Record {
    /// How long each request stayed pending, in order.
    pub pending: Vec<Duration>,
    /// Requests ended by a cancel.
    pub cancelled: u32,
    /// Requests ended by the token's timeout.
    pub timed_out: u32,
    /// Cancels received while nothing was pending, or ignored.
    pub cancels_ignored: u32,
}

fn new_ctap(mut env: TestEnv) -> Ctap<TestEnv> {
    let presence = PRESENCE.with(Rc::clone);
    let touches = TOUCHES.with(Rc::clone);
    env.user_presence().set(move || {
        touches.set(touches.get() + 1);
        if presence.get() {
            Ok(())
        } else {
            Err(UserPresenceError::Declined)
        }
    });
    Ctap::new(env)
}

fn with<T>(f: impl FnOnce(&mut Emulator) -> T) -> T {
    EMULATOR.with(|e| {
        let mut e = e.borrow_mut();
        f(e.as_mut().expect("yb-fido2-emulator: power_on first"))
    })
}

/// A brand-new authenticator (no PIN, no credential) on this thread,
/// reporting `serial` to `READ_CONFIG` (`None`: no serial, as a non-Yubico
/// device), with a fresh [`record`].
pub fn power_on(serial: Option<u32>) {
    RECORD.with(|r| *r.borrow_mut() = Record::default());
    EMULATOR.with(|e| {
        *e.borrow_mut() = Some(Emulator {
            ctap: new_ctap(TestEnv::default()),
            serial,
        })
    });
}

/// Unplug and replug: same persistent state, fresh runtime state (the
/// 3-wrong-PINs block is lifted).
pub fn power_cycle() {
    with(|emu| {
        let env = std::mem::take(emu.ctap.env());
        emu.ctap = new_ctap(env);
    });
}

/// Whether the next touches are given (`true`, the default) or refused, at
/// once: `set_touch_mode(Touch::Now(given))`.
pub fn set_touch(given: bool) {
    set_touch_mode(Touch::Now(given));
}

/// How the next requests that wait for a touch are answered.
pub fn set_touch_mode(touch: Touch) {
    CONFIG.with(|c| c.set(Config { touch, ..c.get() }));
}

/// What a pending request does with a cancel.
pub fn set_cancels(cancels: Cancels) {
    CONFIG.with(|c| c.set(Config { cancels, ..c.get() }));
}

/// The token's own timeout for a pending request (`None`, the default:
/// it waits forever), ended with a `CTAPHID_ERROR 0x2F` frame.
pub fn set_token_timeout(timeout: Option<Duration>) {
    CONFIG.with(|c| {
        c.set(Config {
            token_timeout: timeout,
            ..c.get()
        })
    });
}

/// The touches asked for so far on this thread.
pub fn touches() -> u32 {
    TOUCHES.with(|t| t.get())
}

/// What the emulator saw so far on this thread.
pub fn record() -> Record {
    RECORD.with(|r| r.borrow().clone())
}

/// The authenticator's persistent state, as key/value pairs.
pub fn save_state() -> Vec<(usize, Vec<u8>)> {
    with(|emu| {
        let persist = emu.ctap.env().persist();
        let keys: Vec<usize> = persist
            .iter()
            .expect("emulator storage")
            .map(|k| k.expect("emulator storage"))
            .collect();
        keys.into_iter()
            .map(|k| {
                let v = persist
                    .find(k)
                    .expect("emulator storage")
                    .unwrap_or_default();
                (k, v)
            })
            .collect()
    })
}

/// A new authenticator from saved state, as another process would start it.
pub fn restore_state(state: &[(usize, Vec<u8>)], serial: Option<u32>) {
    let mut env = TestEnv::default();
    for (k, v) in state {
        env.persist().insert(*k, v).expect("emulator storage");
    }
    EMULATOR.with(|e| {
        *e.borrow_mut() = Some(Emulator {
            ctap: new_ctap(env),
            serial,
        })
    });
}

/// The reply to `READ_CONFIG` page 0: a length byte, then TLVs (serial
/// under tag 0x02, firmware version under 0x05).
fn device_info(serial: Option<u32>) -> Vec<u8> {
    let mut tlvs = vec![0x05, 0x03, 0x05, 0x07, 0x01];
    if let Some(serial) = serial {
        tlvs.extend_from_slice(&[0x02, 0x04]);
        tlvs.extend_from_slice(&serial.to_be_bytes());
    }
    let mut info = vec![tlvs.len() as u8];
    info.extend_from_slice(&tlvs);
    info
}

/// One report for a reply that fits in it.
fn single_report(cid: [u8; 4], cmd: u8, data: &[u8]) -> [u8; REPORT_LEN] {
    let mut report = [0u8; REPORT_LEN];
    report[..4].copy_from_slice(&cid);
    report[4] = TYPE_INIT | cmd;
    report[5..7].copy_from_slice(&(data.len() as u16).to_be_bytes());
    report[7..7 + data.len()].copy_from_slice(data);
    report
}

/// Whether a CTAPHID CBOR message waits for a touch: a makeCredential, or a
/// getAssertion whose options don't say `"up": false` (CBOR `62 75 70 f4`).
fn needs_touch(cbor: &[u8]) -> bool {
    match cbor.first() {
        Some(&CTAP_MAKE_CREDENTIAL) => true,
        Some(&CTAP_GET_ASSERTION) => !cbor.windows(4).any(|w| w == [0x62, 0x75, 0x70, 0xf4]),
        _ => false,
    }
}

/// A CTAPHID message being received: its reports, in order.
struct Message {
    cid: [u8; 4],
    cmd: u8,
    len: usize,
    data: Vec<u8>,
    reports: Vec<[u8; REPORT_LEN]>,
}

/// A request held while it waits for a touch.
struct Pending {
    cid: [u8; 4],
    reports: Vec<[u8; REPORT_LEN]>,
    since: Instant,
    cancels: Cancels,
    cancelled: bool,
    last_keepalive: Instant,
}

#[derive(Default)]
struct PortState {
    /// Reports waiting to be read by libfido2.
    out: VecDeque<[u8; REPORT_LEN]>,
    receiving: Option<Message>,
    pending: Option<Pending>,
    cancels_ignored: u32,
}

/// The state of one open device, shared by its handle with every thread.
#[derive(Default)]
struct Port {
    state: Mutex<PortState>,
    wake: Condvar,
}

impl Port {
    /// A `CTAPHID_CANCEL` from any thread.
    fn cancel(&self, cid: [u8; 4]) {
        let mut s = self.state.lock().unwrap();
        let honored = match &s.pending {
            Some(p) if p.cid == cid => match p.cancels {
                Cancels::Honored => true,
                Cancels::IgnoredFor(d) => p.since.elapsed() >= d,
                Cancels::Ignored => false,
            },
            _ => false,
        };
        if honored {
            s.pending.as_mut().unwrap().cancelled = true;
            self.wake.notify_all();
        } else {
            s.cancels_ignored += 1;
        }
    }
}

/// Run OpenSK on `reports`, with the touch given or not, queuing its reply.
fn process(port: &Port, reports: &[[u8; REPORT_LEN]], given: bool) {
    PRESENCE.with(|p| p.set(given));
    let replies: Vec<[u8; REPORT_LEN]> = with(|emu| {
        reports
            .iter()
            .flat_map(|r| {
                emu.ctap
                    .process_hid_packet(r, Transport::MainHid)
                    .collect::<Vec<_>>()
            })
            .collect()
    });
    port.state.lock().unwrap().out.extend(replies);
}

/// A complete message, on the emulator's thread.
fn complete(port: &Port, msg: Message) {
    if msg.cmd == YK_READ_CONFIG {
        let serial = with(|emu| emu.serial);
        let reply = single_report(msg.cid, YK_READ_CONFIG, &device_info(serial));
        port.state.lock().unwrap().out.push_back(reply);
        return;
    }
    let config = CONFIG.with(Cell::get);
    let waits = msg.cmd == CMD_CBOR && needs_touch(&msg.data);
    match (waits, config.touch) {
        (true, Touch::At(_) | Touch::Never) => {
            let now = Instant::now();
            port.state.lock().unwrap().pending = Some(Pending {
                cid: msg.cid,
                reports: msg.reports,
                since: now,
                cancels: config.cancels,
                cancelled: false,
                last_keepalive: now,
            });
        }
        (true, Touch::Now(given)) => process(port, &msg.reports, given),
        (false, _) => process(port, &msg.reports, true),
    }
}

fn port_of<'a>(handle: *mut c_void) -> &'a Port {
    // SAFETY: the handle comes from `io_open` and lives until `io_close`.
    unsafe { &*handle.cast::<Arc<Port>>() }
}

/// libfido2's `open`: a new port on the thread's emulator.
///
/// # Safety
/// Called by libfido2 with a C string (unused).
pub unsafe extern "C" fn io_open(_path: *const c_char) -> *mut c_void {
    Box::into_raw(Box::new(Arc::new(Port::default()))).cast()
}

/// libfido2's `close`.
///
/// # Safety
/// Called by libfido2 with the handle from [`io_open`], once.
pub unsafe extern "C" fn io_close(handle: *mut c_void) {
    if !handle.is_null() {
        drop(Box::from_raw(handle.cast::<Arc<Port>>()));
    }
}

/// libfido2's `write`: one report, prefixed with the report ID (0).  A
/// cancel may come from any thread; every other report, from the
/// emulator's thread.
///
/// # Safety
/// `handle` comes from [`io_open`]; `buf` points to `len` readable bytes.
pub unsafe extern "C" fn io_write(handle: *mut c_void, buf: *const u8, len: usize) -> c_int {
    if len != REPORT_LEN + 1 {
        return -1;
    }
    let data = std::slice::from_raw_parts(buf, len);
    let mut report = [0u8; REPORT_LEN];
    report.copy_from_slice(&data[1..]);
    let port = port_of(handle);
    let cid = [report[0], report[1], report[2], report[3]];
    if report[4] == TYPE_INIT | CMD_CANCEL {
        port.cancel(cid);
        return len as c_int;
    }
    let done = {
        let mut s = port.state.lock().unwrap();
        if report[4] & TYPE_INIT != 0 {
            let len = u16::from_be_bytes([report[5], report[6]]) as usize;
            s.receiving = Some(Message {
                cid,
                cmd: report[4] & !TYPE_INIT,
                len,
                data: report[7..7 + len.min(REPORT_LEN - 7)].to_vec(),
                reports: vec![report],
            });
        } else if let Some(m) = s.receiving.as_mut() {
            let rest = m.len.saturating_sub(m.data.len()).min(REPORT_LEN - 5);
            m.data.extend_from_slice(&report[5..5 + rest]);
            m.reports.push(report);
        }
        match &s.receiving {
            Some(m) if m.data.len() >= m.len => s.receiving.take(),
            _ => None,
        }
    };
    if let Some(msg) = done {
        complete(port, msg);
    }
    len as c_int
}

/// What a pending request does now, if anything.
enum Due {
    Touched(Vec<[u8; REPORT_LEN]>),
    Reply([u8; REPORT_LEN]),
    Nothing(Duration),
}

fn due(p: &mut Pending, config: &Config, record: &mut Record) -> Due {
    let now = Instant::now();
    if p.cancelled {
        record.pending.push(p.since.elapsed());
        record.cancelled += 1;
        return Due::Reply(single_report(p.cid, CMD_CBOR, &[STATUS_KEEPALIVE_CANCEL]));
    }
    let mut next = KEEPALIVE_EVERY.saturating_sub(now - p.last_keepalive);
    if let Touch::At(at) = config.touch {
        if now >= at {
            record.pending.push(p.since.elapsed());
            return Due::Touched(std::mem::take(&mut p.reports));
        }
        next = next.min(at - now);
    }
    if let Some(t) = config.token_timeout {
        let end = p.since + t;
        if now >= end {
            record.pending.push(p.since.elapsed());
            record.timed_out += 1;
            return Due::Reply(single_report(p.cid, CMD_ERROR, &[STATUS_ACTION_TIMEOUT]));
        }
        next = next.min(end - now);
    }
    if now - p.last_keepalive >= KEEPALIVE_EVERY {
        p.last_keepalive = now;
        return Due::Reply(single_report(p.cid, CMD_KEEPALIVE, &[KEEPALIVE_UP_NEEDED]));
    }
    Due::Nothing(next)
}

/// libfido2's `read`: the next report, waiting up to `ms` milliseconds (-1:
/// forever) while a request is pending; -1 if none comes.  On the
/// emulator's thread.
///
/// # Safety
/// `handle` comes from [`io_open`]; `buf` points to `len` writable bytes.
pub unsafe extern "C" fn io_read(
    handle: *mut c_void,
    buf: *mut u8,
    len: usize,
    ms: c_int,
) -> c_int {
    let port = port_of(handle);
    let deadline = (ms >= 0).then(|| Instant::now() + Duration::from_millis(ms as u64));
    let config = CONFIG.with(Cell::get);
    let mut s = port.state.lock().unwrap();
    loop {
        if let Some(report) = s.out.pop_front() {
            let n = len.min(REPORT_LEN);
            std::ptr::copy_nonoverlapping(report.as_ptr(), buf, n);
            return n as c_int;
        }
        let ignored = std::mem::take(&mut s.cancels_ignored);
        RECORD.with(|r| r.borrow_mut().cancels_ignored += ignored);
        let Some(p) = s.pending.as_mut() else {
            // Every reply is queued when its request is written.
            return -1;
        };
        let step = RECORD.with(|r| due(p, &config, &mut r.borrow_mut()));
        match step {
            Due::Reply(report) => {
                if report[4] != TYPE_INIT | CMD_KEEPALIVE {
                    s.pending = None;
                }
                s.out.push_back(report);
            }
            Due::Touched(reports) => {
                s.pending = None;
                drop(s);
                process(port, &reports, true);
                s = port.state.lock().unwrap();
            }
            Due::Nothing(next) => {
                let wait = match deadline {
                    Some(d) => {
                        let now = Instant::now();
                        if now >= d {
                            return -1;
                        }
                        next.min(d - now)
                    }
                    None => next,
                };
                s = port.wake.wait_timeout(s, wait).unwrap().0;
            }
        }
    }
}

/// The emulator served on a Unix socket, for processes that are not the
/// test (the `yb` binaries run by the command-line tests): one thread owns
/// the emulator, so its state lasts for the whole run.  See
/// `yb_core::fido2::socket` for the protocol.  A reader thread per
/// connection forwards the client's reports, so a cancel is read while a
/// request is pending.
#[cfg(unix)]
pub mod server {
    use super::{Cancels, Touch};
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    #[derive(Clone, Copy)]
    struct Settings {
        touch: Touch,
        cancels: Cancels,
        token_timeout: Option<Duration>,
    }

    /// A running emulator server.
    pub struct Server {
        pub path: PathBuf,
        settings: Arc<Mutex<Settings>>,
        touches: Arc<AtomicU32>,
        replug: Arc<AtomicBool>,
        record: Arc<Mutex<super::Record>>,
        pending_since: Arc<Mutex<Option<Instant>>>,
    }

    impl Server {
        /// Serve a brand-new emulator reporting `serial`, on a socket at
        /// `path` (removed first if it exists).
        pub fn start(path: &Path, serial: Option<u32>) -> std::io::Result<Self> {
            let _ = std::fs::remove_file(path);
            let listener = UnixListener::bind(path)?;
            let settings = Arc::new(Mutex::new(Settings {
                touch: Touch::Now(true),
                cancels: Cancels::Honored,
                token_timeout: None,
            }));
            let touches = Arc::new(AtomicU32::new(0));
            let replug = Arc::new(AtomicBool::new(false));
            let record = Arc::new(Mutex::new(super::Record::default()));
            let pending_since = Arc::new(Mutex::new(None));
            let (st, n, r, rec, ps) = (
                Arc::clone(&settings),
                Arc::clone(&touches),
                Arc::clone(&replug),
                Arc::clone(&record),
                Arc::clone(&pending_since),
            );
            std::thread::spawn(move || {
                super::power_on(serial);
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { continue };
                    if r.swap(false, Ordering::SeqCst) {
                        super::power_cycle();
                    }
                    let Ok(mut reader) = stream.try_clone() else {
                        continue;
                    };
                    let (tx, rx) = mpsc::channel::<[u8; super::REPORT_LEN + 1]>();
                    std::thread::spawn(move || {
                        let mut buf = [0u8; super::REPORT_LEN + 1];
                        while reader.read_exact(&mut buf).is_ok() {
                            if tx.send(buf).is_err() {
                                break;
                            }
                        }
                    });
                    // SAFETY: `io_open` takes no meaningful path.
                    let port = unsafe { super::io_open(std::ptr::null()) };
                    'conn: loop {
                        let s = *st.lock().unwrap();
                        super::set_touch_mode(s.touch);
                        super::set_cancels(s.cancels);
                        super::set_token_timeout(s.token_timeout);
                        match rx.recv_timeout(Duration::from_millis(10)) {
                            // SAFETY: `buf` holds REPORT_LEN + 1 bytes.
                            Ok(buf) => unsafe {
                                super::io_write(port, buf.as_ptr(), buf.len());
                            },
                            Err(RecvTimeoutError::Timeout) => {}
                            Err(RecvTimeoutError::Disconnected) => break 'conn,
                        }
                        let mut report = [0u8; super::REPORT_LEN];
                        // SAFETY: `report` holds REPORT_LEN writable bytes.
                        while unsafe { super::io_read(port, report.as_mut_ptr(), report.len(), 0) }
                            > 0
                        {
                            // Counted before the reply leaves: a client
                            // that got it sees the touch (spec 0028).
                            n.store(super::touches(), Ordering::SeqCst);
                            *rec.lock().unwrap() = super::record();
                            if stream.write_all(&report).is_err() {
                                break 'conn;
                            }
                        }
                        *ps.lock().unwrap() = super::port_of(port)
                            .state
                            .lock()
                            .unwrap()
                            .pending
                            .as_ref()
                            .map(|p| p.since);
                        *rec.lock().unwrap() = super::record();
                    }
                    *ps.lock().unwrap() = None;
                    // SAFETY: `port` comes from `io_open`, closed once.
                    unsafe { super::io_close(port) };
                }
            });
            Ok(Self {
                path: path.to_owned(),
                settings,
                touches,
                replug,
                record,
                pending_since,
            })
        }

        /// Unplug and replug the emulated key before the next connection
        /// (lifts the block after 3 wrong PINs in a row).
        pub fn replug(&self) {
            self.replug.store(true, Ordering::SeqCst);
        }

        /// Whether the next touches are given (default) or refused, at once.
        pub fn set_touch(&self, given: bool) {
            self.set_touch_mode(Touch::Now(given));
        }

        /// How the next requests that wait for a touch are answered.
        pub fn set_touch_mode(&self, touch: Touch) {
            self.settings.lock().unwrap().touch = touch;
        }

        /// What a pending request does with a cancel.
        pub fn set_cancels(&self, cancels: Cancels) {
            self.settings.lock().unwrap().cancels = cancels;
        }

        /// The token's own timeout for a pending request.
        pub fn set_token_timeout(&self, timeout: Option<Duration>) {
            self.settings.lock().unwrap().token_timeout = timeout;
        }

        /// The touches asked for so far.
        pub fn touches(&self) -> u32 {
            self.touches.load(Ordering::SeqCst)
        }

        /// What the emulator saw so far.
        pub fn record(&self) -> super::Record {
            self.record.lock().unwrap().clone()
        }

        /// Since when a request has been pending, if one is.
        pub fn pending_since(&self) -> Option<Instant> {
            *self.pending_since.lock().unwrap()
        }
    }
}
