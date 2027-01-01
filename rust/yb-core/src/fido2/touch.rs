// SPDX-FileCopyrightText: 2026, 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Touch requests without the eToken's USB lock-up (spec 0063).
//!
//! A touch request is one call of [`Device::hmac_secret`] or
//! [`Device::make_credential`] that waits for a touch.  On Linux:
//!
//! - on an eToken, it runs as cycles: each libfido2 call is cancelled
//!   from a timer thread 2.0 s after it started (never in its first
//!   500 ms), then asked again, until the touch or 30 s, so no CCID command
//!   waits long enough for pcscd's next one to wedge the token's bridge;
//! - on any device, the calling thread blocks every signal but the
//!   synchronous ones, so no signal interrupts libfido2's `ppoll` (which
//!   would abandon the request); with [`cancel_touch_on_signals`], the
//!   timer thread receives SIGINT, SIGTERM and SIGHUP instead, and the
//!   host's handler can call [`cancel_touch_by_signal`].
//!
//! One touch request at a time per process; elsewhere than Linux, one call
//! as before.

use super::{Code, Device, Fido2Error};
use anyhow::Result;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};
// The cycles and the signal block are Linux-only (spec 0063).
#[cfg(target_os = "linux")]
use std::sync::{Mutex, PoisonError};
use std::time::Duration;
#[cfg(target_os = "linux")]
use std::time::Instant;

const IDLE: u32 = 0;
const PENDING: u32 = 1;
/// `INTERRUPTED | signo` (0 when no signal).
const INTERRUPTED: u32 = 0x1_0000;

/// The touch request's state: `IDLE`, `PENDING`, or `INTERRUPTED | signo`.
static STATE: AtomicU32 = AtomicU32::new(IDLE);
thread_local! {
    /// The token of the call that runs on this thread (spec 0066 S3.8):
    /// its touch requests end early when it is canceled (Linux).
    static TOUCH_CANCEL: std::cell::RefCell<Option<crate::cancel::Cancel>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `f` with `cancel` as the token of this thread's touch requests: a
/// request doesn't start under a canceled token, and on Linux a pending
/// one is ended when it is canceled (spec 0066 S3.8).
pub fn with_touch_cancel<T>(cancel: Option<&crate::cancel::Cancel>, f: impl FnOnce() -> T) -> T {
    let before = TOUCH_CANCEL.with(|t| t.replace(cancel.cloned()));
    struct Restore(Option<crate::cancel::Cancel>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let before = self.0.take();
            TOUCH_CANCEL.with(|t| *t.borrow_mut() = before);
        }
    }
    let _restore = Restore(before);
    f()
}

/// This thread's touch token, if any.
pub(crate) fn touch_token() -> Option<crate::cancel::Cancel> {
    TOUCH_CANCEL.with(|t| t.borrow().clone())
}

/// Whether the timer threads take SIGINT, SIGTERM and SIGHUP.
static ON_SIGNALS: AtomicBool = AtomicBool::new(false);
/// One touch request at a time (spec 0063 S2).
#[cfg(target_os = "linux")]
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// Ask the pending touch request to end; it then returns
/// [`TouchInterrupted`].  `false` when no touch request is pending (or it
/// was already interrupted).  Safe from any thread and from a signal
/// handler.  Inert elsewhere than Linux.
pub fn cancel_touch() -> bool {
    STATE
        .compare_exchange(PENDING, INTERRUPTED, SeqCst, SeqCst)
        .is_ok()
}

/// [`cancel_touch`], recording the signal that asked for it.
pub fn cancel_touch_by_signal(signo: i32) -> bool {
    let code = INTERRUPTED | (signo as u32 & 0xffff);
    STATE
        .compare_exchange(PENDING, code, SeqCst, SeqCst)
        .is_ok()
}

/// Whether a touch request is running (interrupted or not).
pub fn touch_pending() -> bool {
    STATE.load(SeqCst) != IDLE
}

/// Let the timer threads of touch requests take SIGINT, SIGTERM and SIGHUP,
/// so the host's handlers run there and can call
/// [`cancel_touch_by_signal`] (the CLI does; libyubiblob doesn't).
pub fn cancel_touch_on_signals() {
    ON_SIGNALS.store(true, SeqCst);
}

#[cfg(target_os = "linux")]
fn interrupted() -> bool {
    STATE.load(SeqCst) & INTERRUPTED != 0
}

/// A touch request ended by [`cancel_touch`] or [`cancel_touch_by_signal`]:
/// nothing was changed on the security key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TouchInterrupted {
    /// The signal that asked for it, if any.
    pub signal: Option<i32>,
}

impl std::fmt::Display for TouchInterrupted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("interrupted while waiting for a touch: nothing was changed")
    }
}

impl std::error::Error for TouchInterrupted {}

/// The durations of a touch request (spec 0063 S1); shorter in the tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TouchTiming {
    /// When the timer cancels a cycle.
    pub cycle: Duration,
    /// No cancel before this, in a cycle.
    pub hold: Duration,
    /// Cycles end with "no touch" after this.
    pub limit: Duration,
    /// libfido2's own timeout for a call (`fido_dev_set_timeout`).
    pub backstop: Duration,
}

impl Default for TouchTiming {
    fn default() -> Self {
        Self {
            cycle: Duration::from_millis(2000),
            hold: Duration::from_millis(500),
            limit: Duration::from_secs(30),
            backstop: Duration::from_secs(10),
        }
    }
}

/// The device's pointer, for the timer thread, which only cancels.
#[cfg(target_os = "linux")]
struct CancelHandle(*mut super::ffi::FidoDev);
// SAFETY: used only for `fido_dev_cancel`, which writes one frame, while
// the device lives (inside the scope of the call): outside libfido2's
// documented thread safety, an accepted risk (spec 0063 S1).
#[cfg(target_os = "linux")]
unsafe impl Send for CancelHandle {}

#[cfg(target_os = "linux")]
impl CancelHandle {
    fn cancel(&self) {
        // SAFETY: see the type.
        unsafe { super::ffi::fido_dev_cancel(self.0) };
    }
}

/// The calling thread's signal mask while a touch request runs.
#[cfg(target_os = "linux")]
pub(crate) struct SignalBlock(libc::sigset_t);

#[cfg(target_os = "linux")]
impl SignalBlock {
    /// Block every signal but the synchronous ones (so a crash still
    /// reports), on this thread.
    pub(crate) fn all() -> Self {
        // SAFETY: plain signal-set calls on local sets.
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigfillset(&mut set);
            for s in [
                libc::SIGSEGV,
                libc::SIGBUS,
                libc::SIGILL,
                libc::SIGFPE,
                libc::SIGABRT,
                libc::SIGTRAP,
            ] {
                libc::sigdelset(&mut set, s);
            }
            let mut old: libc::sigset_t = std::mem::zeroed();
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut old);
            Self(old)
        }
    }

    /// Unblock SIGINT, SIGTERM and SIGHUP on this thread (the timer's).
    fn take_cancel_signals() {
        // SAFETY: plain signal-set calls on a local set.
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            for s in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                libc::sigaddset(&mut set, s);
            }
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for SignalBlock {
    fn drop(&mut self) {
        // SAFETY: restores the mask saved by `all`.
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &self.0, std::ptr::null_mut()) };
    }
}

/// The timer of one call: cancels it at `cancel_at` (never before `hold`),
/// or as soon as the request is interrupted or its call's token canceled
/// (after `hold`), then every 100 ms until the call returns.
#[cfg(target_os = "linux")]
fn timer(
    handle: CancelHandle,
    done: &AtomicBool,
    start: Instant,
    hold: Duration,
    cancel_at: Option<Duration>,
    token: Option<crate::cancel::Cancel>,
) {
    #[cfg(target_os = "linux")]
    if ON_SIGNALS.load(SeqCst) {
        SignalBlock::take_cancel_signals();
    }
    let mut last_cancel: Option<Instant> = None;
    while !done.load(SeqCst) {
        let elapsed = start.elapsed();
        // The process-wide interrupt, the call's token (spec 0066 S3.8),
        // or an eToken's cycle.
        let canceled = token
            .as_ref()
            .is_some_and(crate::cancel::Cancel::is_canceled);
        let due = elapsed >= hold
            && (interrupted() || canceled || cancel_at.is_some_and(|c| elapsed >= c));
        if due && last_cancel.is_none_or(|t| t.elapsed() >= Duration::from_millis(100)) {
            handle.cancel();
            last_cancel = Some(Instant::now());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// libfido2's code in a call's error, if it has one.
fn code_of(e: &anyhow::Error) -> Option<i32> {
    e.downcast_ref::<Code>().map(|c| c.0)
}

/// Map a call's raw code to [`Fido2Error`] (once its cycles are done).
fn mapped<T>(r: Result<T>) -> Result<T> {
    r.map_err(|e| match code_of(&e) {
        Some(c) => Fido2Error::from_code(c).into(),
        None => e,
    })
}

impl Device {
    /// Run a touch request: `call` is one libfido2 call (spec 0063).
    pub(super) fn touch_request<T>(&self, call: impl Fn() -> Result<T>) -> Result<T> {
        use crate::trace::{event, Event};
        // A request under a canceled token doesn't start.
        crate::cancel::Cancel::check(touch_token().as_ref())?;
        event(Event::TouchStart);
        self.record_touch(true);
        let result = self.run_touch_request(call);
        self.record_touch(false);
        event(Event::TouchEnd);
        result
    }

    fn run_touch_request<T>(&self, call: impl Fn() -> Result<T>) -> Result<T> {
        #[cfg(not(target_os = "linux"))]
        return mapped(call());
        #[cfg(target_os = "linux")]
        {
            let _one = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
            STATE.store(PENDING, SeqCst);
            let block = SignalBlock::all();
            let result = if self.is_etoken() {
                self.cycles(&call)
            } else {
                self.one_call(&call, None)
            };
            let state = STATE.swap(IDLE, SeqCst);
            drop(block);
            if state & INTERRUPTED != 0 {
                let signo = (state & 0xffff) as i32;
                return Err(TouchInterrupted {
                    signal: (signo != 0).then_some(signo),
                }
                .into());
            }
            mapped(result)
        }
    }

    /// One call with its timer thread; the timer is joined before it
    /// returns.
    #[cfg(target_os = "linux")]
    fn one_call<T>(&self, call: &impl Fn() -> Result<T>, cancel_at: Option<Duration>) -> Result<T> {
        let done = AtomicBool::new(false);
        let start = Instant::now();
        let hold = self.timing().hold;
        let handle = CancelHandle(self.dev);
        let token = touch_token();
        std::thread::scope(|s| {
            let done = &done;
            s.spawn(move || timer(handle, done, start, hold, cancel_at, token));
            let r = call();
            done.store(true, SeqCst);
            r
        })
    }

    /// An eToken's cycles (spec 0063 S1).
    #[cfg(target_os = "linux")]
    fn cycles<T>(&self, call: &impl Fn() -> Result<T>) -> Result<T> {
        let timing = self.timing();
        let started = Instant::now();
        loop {
            let cycle_start = Instant::now();
            let r = self.one_call(call, Some(timing.cycle));
            match r.as_ref().err().and_then(code_of) {
                Some(super::ffi::FIDO_ERR_KEEPALIVE_CANCEL) => {
                    if interrupted() || touch_token().is_some_and(|t| t.is_canceled()) {
                        return r;
                    }
                    if started.elapsed() >= timing.limit {
                        return Err(Fido2Error::NoTouch.into());
                    }
                }
                Some(super::ffi::FIDO_ERR_RX) if cycle_start.elapsed() >= timing.backstop => {
                    // Every cancel ignored: one more, then the device stays
                    // open 1 s so the token can deliver its last frame.
                    CancelHandle(self.dev).cancel();
                    std::thread::sleep(Duration::from_secs(1));
                    return r;
                }
                _ => return r,
            }
        }
    }
}
