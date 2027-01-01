// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! The event trace (spec 0066 S3.11, S3.13.3): what yb does with the
//! security keys, in time, for a checker that merges the traces of several
//! processes and verifies the guarantees across them.
//!
//! In builds with the `trace` feature (yb's `self-test`, test builds of
//! the clients), each event is a line appended to the file named by
//! `YB_TRACE_FILE`: a `CLOCK_MONOTONIC` time in nanoseconds (which the
//! processes of a machine share), the process, a thread number of the
//! process, and the event.  Never a content, a serial, a reader's name or
//! a path.  The variable is ignored in secure-execution mode; the file is
//! opened `O_APPEND`, `O_CLOEXEC` and `O_NOFOLLOW`, and each event is one
//! write, so that lines from several processes don't mix.  Without the
//! feature, or without the variable, [`event`] does nothing.
//!
//! A lock's "taken" is written after it is taken, its "released" before it
//! is released, so that two holders' intervals never overlap in the trace
//! unless they overlapped in fact.

/// What happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// A command sent to a PIV application (a smart card's APDU, or a
    /// simulated YubiKey's command).
    PivExchange,
    /// A FIDO2 device opened.
    Fido2Open,
    /// A FIDO2 device closed.
    Fido2Close,
    /// A request that waits for a touch begins (an assertion, a
    /// credential, the selection touch).
    TouchStart,
    /// It ended, however it ended.
    TouchEnd,
    /// The turn taken (written after taking it).
    TurnTaken,
    /// The turn released (written before releasing it).
    TurnReleased,
    /// The use lock taken shared (a session, a mount, a data command).
    UseShared,
    /// The use lock taken alone (admin).
    UseAlone,
    /// The use lock released.
    UseReleased,
}

impl Event {
    /// The event's name in the trace.
    pub fn name(self) -> &'static str {
        match self {
            Event::PivExchange => "piv.exchange",
            Event::Fido2Open => "fido2.open",
            Event::Fido2Close => "fido2.close",
            Event::TouchStart => "touch.start",
            Event::TouchEnd => "touch.end",
            Event::TurnTaken => "turn.taken",
            Event::TurnReleased => "turn.released",
            Event::UseShared => "use.shared",
            Event::UseAlone => "use.alone",
            Event::UseReleased => "use.released",
        }
    }
}

/// The variable naming the trace file.
pub const TRACE_FILE_ENV: &str = "YB_TRACE_FILE";

/// Record `event`, if tracing.
#[cfg(all(unix, feature = "trace"))]
pub fn event(event: Event) {
    imp::event(event);
}

/// Record `event`, if tracing (never, in this build).
#[cfg(not(all(unix, feature = "trace")))]
pub fn event(_event: Event) {}

#[cfg(all(unix, feature = "trace"))]
mod imp {
    use super::{Event, TRACE_FILE_ENV};
    use std::cell::Cell;
    use std::fs::File;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::OnceLock;

    static FILE: OnceLock<Option<File>> = OnceLock::new();
    static THREADS: AtomicU64 = AtomicU64::new(0);

    thread_local! {
        static THREAD: Cell<u64> = const { Cell::new(0) };
    }

    fn file() -> Option<&'static File> {
        FILE.get_or_init(|| {
            if crate::sys::secure_execution() {
                return None;
            }
            let path = std::env::var_os(TRACE_FILE_ENV).filter(|p| !p.is_empty())?;
            std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                .open(path)
                .ok()
        })
        .as_ref()
    }

    /// This thread's number in the process, from 1.
    fn thread() -> u64 {
        THREAD.with(|t| {
            if t.get() == 0 {
                t.set(THREADS.fetch_add(1, Ordering::Relaxed) + 1);
            }
            t.get()
        })
    }

    pub(super) fn event(event: Event) {
        let Some(mut file) = file() else { return };
        let mut now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `now` is a valid timespec to fill.
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
        let ns = now.tv_sec as u128 * 1_000_000_000 + now.tv_nsec as u128;
        let line = format!(
            "{ns} {} {} {}\n",
            std::process::id(),
            thread(),
            event.name()
        );
        // One write of a short line, appended: lines don't mix.
        let _ = file.write_all(line.as_bytes());
    }
}
