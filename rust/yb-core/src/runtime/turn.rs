// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! The turn (spec 0066 S3.8, S3.9.2): one device call at a time for the
//! user, across the threads of a process, across the processes that
//! coordinate, across keys.
//!
//! On Unix it is an exclusive `flock` on `turn` in yb's runtime directory.
//! Each taker opens the file itself, so the lock of one descriptor
//! excludes the others inside one process too: one mechanism for threads
//! and processes.  It is reentrant for the thread that holds it; [`Turn`]
//! is not `Send` (a connection keeps a `Send` ticket of its thread's
//! turn).  A taker polls every 10 ms, so that it can look at its
//! token and its bound; after taking the lock, it checks that the path
//! still names the file it locked.  The kernel releases the lock when its
//! holder dies.
//!
//! **Hand-over.**  A waiter holds `turn.next` shared while it polls.  A
//! taker that released the turn less than 50 ms ago first tries
//! `turn.next` alone, without waiting; if that fails, someone waits, and
//! the taker sleeps two poll periods before its first try.
//!
//! **A touch in progress is recorded** in the `turn` file (the device and
//! when it began, `CLOCK_MONOTONIC`), and cleared after.  A record found
//! by a taker was left by a holder that died during its touch: until 30 s
//! after its start, PIV work on that eToken waits ([`Turn::abandoned_touch`]).
//!
//! On Windows the turn is a mutex inside the process (spec 0066 S3.9.8).

use crate::cancel::{Cancel, Canceled};
use crate::piv::CardScheduler;
use crate::trace::{event, Event};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::marker::PhantomData;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

/// A library call's or a mount operation's bound on waiting for the turn
/// and the card, in all (spec 0066 S3.8).
pub const BOUND: Duration = Duration::from_secs(90);

/// How long a taker polls between tries.
const POLL: Duration = Duration::from_millis(10);
/// A taker that released the turn this recently lets waiters in first.
const RECENT: Duration = Duration::from_millis(50);
/// How long PIV work on an eToken waits after a touch abandoned by a dead
/// holder began: the token's own end of the request.
pub const ABANDONED_TOUCH: Duration = Duration::from_secs(30);

/// How a taker waits for the turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    /// A library call or a mount's operation: `Busy` after this (90 s,
    /// [`BOUND`]; shorter in tests), or `Canceled` by its token.
    Bounded(Duration),
    /// A yb command: until the holder is done, with its notice after a
    /// second; a signal ends it.
    Unbounded,
    /// A blink, shell completion: `Busy` at once if the turn is taken.
    Never,
}

/// Another program is in the way; nothing was written (spec 0066 S3.10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Busy {
    /// The turn didn't come in time (or at once, for a taker that doesn't
    /// wait).
    Turn,
    /// The card didn't come in what was left of the bound: a program
    /// outside the boundary holds it.
    Card,
    /// `open`: yb is formatting the key or changing its keys.
    Admin,
    /// A program outside the boundary holds the reader exclusively.
    ExclusiveReader,
    /// A program outside the boundary has the key's FIDO2 side open.
    Fido2Held,
}

impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Busy::Turn => {
                "another program is using a security key: nothing was changed; \
                 try again when it is done"
            }
            Busy::Card => {
                "another program holds the security key: nothing was changed; \
                 try again when it is done"
            }
            Busy::Admin => {
                "yb is setting this security key up (format or key change): \
                 try again when it is done"
            }
            Busy::ExclusiveReader => {
                "another program holds this security key's reader for itself: \
                 nothing was changed; close it and try again"
            }
            Busy::Fido2Held => {
                "another program is using this security key's FIDO2 side: \
                 nothing was changed; close it and try again"
            }
        })
    }
}

impl std::error::Error for Busy {}

/// A touch left pending by a holder of the turn that died (spec 0066
/// S3.9.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbandonedTouch {
    /// The device's name in the runtime directory (`etoken-605NBN60`).
    pub device: String,
    /// How long PIV work on that device must still wait.
    pub remaining: Duration,
}

/// The turn, held until dropped.  Reentrant per thread; not `Send`.
pub struct Turn {
    ticket: Ticket,
    _not_send: PhantomData<*const ()>,
}

/// A hold on the turn by the thread that took it, which a connection or a
/// FIDO2 device keeps while open (so it is `Send`); released when dropped.
pub(crate) struct Ticket {
    owner: ThreadId,
}

struct Held {
    depth: usize,
    /// The turn's file (`None`: held through the test hook, or switched
    /// off by a test).
    lock: Option<imp::Locked>,
    abandoned: Option<AbandonedTouch>,
}

/// A test's scheduler, which orders the turn instead of its file.
static TEST_HOOK: Mutex<Option<Arc<dyn CardScheduler>>> = Mutex::new(None);

pub(crate) fn test_hook() -> Option<Arc<dyn CardScheduler>> {
    TEST_HOOK
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// Let `hook` order the turn in this process instead of its file (the
/// seeded fuzzer, spec 0066 S3.13.1), or stop (`None`).  While a hook is
/// installed, sessions on simulated devices take the turn too.
pub fn set_test_hook(hook: Option<Arc<dyn CardScheduler>>) {
    *TEST_HOOK.lock().unwrap_or_else(PoisonError::into_inner) = hook;
}

/// Whether a test's scheduler orders the turn.
pub fn test_hook_installed() -> bool {
    test_hook().is_some()
}

/// Who holds the turn in this process, by thread.
fn holders() -> MutexGuard<'static, HashMap<ThreadId, Held>> {
    static HOLDERS: OnceLock<Mutex<HashMap<ThreadId, Held>>> = OnceLock::new();
    HOLDERS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

thread_local! {
    static LAST_RELEASE: Cell<Option<Instant>> = const { Cell::new(None) };
    /// How this thread's doors wait, when a caller says ([`with_wait`]),
    /// and since when (a bound covers the turn and the card, in all).
    static SCOPED: RefCell<Option<Scope>> = const { RefCell::new(None) };
}

#[derive(Clone)]
struct Scope {
    wait: Wait,
    cancel: Option<Cancel>,
    since: Instant,
}

/// How doors wait when no caller says: a library's bound, until a yb
/// command sets [`Wait::Unbounded`] ([`set_default_wait`]).
static DEFAULT_WAIT: Mutex<Wait> = Mutex::new(Wait::Bounded(BOUND));

/// How yb-core's doors wait for the turn in this process when no caller
/// says otherwise: yb's commands wait without bound (spec 0066 S3.8).
pub fn set_default_wait(wait: Wait) {
    *DEFAULT_WAIT.lock().unwrap_or_else(PoisonError::into_inner) = wait;
}

/// Run `f` with this thread's doors waiting as `wait` says, with `cancel`
/// (a mount's operation: bounded; its start-up: as a yb command).
pub fn with_wait<T>(wait: Wait, cancel: Option<&Cancel>, f: impl FnOnce() -> T) -> T {
    let scope = Scope {
        wait,
        cancel: cancel.cloned(),
        since: Instant::now(),
    };
    let before = SCOPED.with(|s| s.replace(Some(scope)));
    struct Restore(Option<Scope>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let before = self.0.take();
            SCOPED.with(|s| *s.borrow_mut() = before);
        }
    }
    let _restore = Restore(before);
    f()
}

/// The turn at one of yb-core's doors to a device (spec 0066 S3.9.2 rule
/// 1), waiting as this thread's caller says, else as the process's
/// default.  Reentrant: a thread that holds the turn goes on.
pub(crate) fn door() -> anyhow::Result<Ticket> {
    let scope = current_scope(Instant::now());
    Ticket::take(scope.wait, scope.cancel.as_ref())
}

/// The turn at a simulated device's door, as at a real one's, when a test
/// asks for the locks (spec 0066 S3.13.3).
pub(crate) fn fixture_door() -> anyhow::Result<Option<Ticket>> {
    super::fixture_locks().then(door).transpose()
}

fn current_scope(now: Instant) -> Scope {
    SCOPED
        .with(|s| s.borrow().clone())
        .unwrap_or_else(|| Scope {
            wait: *DEFAULT_WAIT.lock().unwrap_or_else(PoisonError::into_inner),
            cancel: None,
            since: now,
        })
}

/// How long a door crossed at `door_started` may still wait for the card,
/// and with which token: `None` for a yb command, which waits without
/// bound (spec 0066 S3.9.2, "the card lock, bounded").
pub(crate) fn card_bound(door_started: Instant) -> Option<(Instant, Option<Cancel>)> {
    let scope = current_scope(door_started);
    match scope.wait {
        Wait::Bounded(bound) => Some((scope.since + bound, scope.cancel)),
        // A taker that doesn't wait for the turn (a blink, completion)
        // still gives a free card the moment it takes.
        Wait::Never => Some((door_started + Duration::from_secs(1), scope.cancel)),
        Wait::Unbounded => None,
    }
}

/// The turn at a door that never waits (a blink): `None` when it is taken.
pub(crate) fn door_now() -> anyhow::Result<Option<Ticket>> {
    match Ticket::take(Wait::Never, None) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.downcast_ref::<Busy>() == Some(&Busy::Turn) => Ok(None),
        Err(e) => Err(e),
    }
}

impl Turn {
    /// Take the turn, waiting as `wait` says.  Errors: [`Busy::Turn`],
    /// [`Canceled`], or the runtime directory's
    /// [`Unavailable`](super::Unavailable).
    pub fn take(wait: Wait, cancel: Option<&Cancel>) -> anyhow::Result<Turn> {
        Ok(Turn {
            ticket: Ticket::take(wait, cancel)?,
            _not_send: PhantomData,
        })
    }

    /// Take the turn waiting as this thread's caller says ([`with_wait`]),
    /// else as the process's default ([`set_default_wait`]).
    pub fn take_here() -> anyhow::Result<Turn> {
        Ok(Turn {
            ticket: door()?,
            _not_send: PhantomData,
        })
    }

    /// Whether the calling thread holds the turn.
    pub fn held() -> bool {
        holders().contains_key(&std::thread::current().id())
    }

    /// A touch left pending by a holder that died, still within its 30 s,
    /// as found when this turn was taken.
    pub fn abandoned_touch(&self) -> Option<AbandonedTouch> {
        self.ticket.abandoned_touch()
    }

    /// Record that this holder waits for a touch on `device` (its PIV
    /// reader), until [`touch_ended`](Self::touch_ended).
    pub fn touch_started(&self, device: &str) {
        self.ticket.record_touch(Some(device));
    }

    /// The touch recorded by [`touch_started`](Self::touch_started) ended.
    pub fn touch_ended(&self) {
        self.ticket.record_touch(None);
    }
}

impl Ticket {
    pub(crate) fn take(wait: Wait, cancel: Option<&Cancel>) -> anyhow::Result<Ticket> {
        let owner = std::thread::current().id();
        if let Some(held) = holders().get_mut(&owner) {
            held.depth += 1;
            return Ok(Ticket { owner });
        }
        Cancel::check(cancel)?;
        let (lock, abandoned) = match test_hook() {
            Some(hook) => {
                hook.turn_lock(wait, cancel)?;
                (None, None)
            }
            None if super::turn_switched_off() => (None, None),
            None => {
                let start = Instant::now();
                let (lock, abandoned) = crate::piv::lock::waiting(|| acquire(wait, cancel, start))?;
                (Some(lock), abandoned)
            }
        };
        event(Event::TurnTaken);
        holders().insert(
            owner,
            Held {
                depth: 1,
                lock,
                abandoned,
            },
        );
        Ok(Ticket { owner })
    }

    pub(crate) fn abandoned_touch(&self) -> Option<AbandonedTouch> {
        holders()
            .get(&self.owner)
            .and_then(|held| held.abandoned.clone())
    }

    pub(crate) fn record_touch(&self, device: Option<&str>) {
        if let Some(held) = holders().get_mut(&self.owner) {
            if let Some(lock) = held.lock.as_mut() {
                lock.record_touch(device);
            }
        }
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut holders = holders();
        let Some(held) = holders.get_mut(&self.owner) else {
            return;
        };
        held.depth -= 1;
        if held.depth == 0 {
            // "Released" is written before the lock is released.
            event(Event::TurnReleased);
            let held = holders.remove(&self.owner);
            drop(holders);
            if held.is_some_and(|h| h.lock.is_none()) {
                if let Some(hook) = test_hook() {
                    hook.turn_unlock();
                }
            }
            if std::thread::current().id() == self.owner {
                LAST_RELEASE.with(|t| t.set(Some(Instant::now())));
            }
        }
    }
}

fn acquire(
    wait: Wait,
    cancel: Option<&Cancel>,
    start: Instant,
) -> anyhow::Result<(imp::Locked, Option<AbandonedTouch>)> {
    let mut lock = imp::Lock::open()?;
    // Hand-over: a program that just had the turn lets waiters in.
    let recent = LAST_RELEASE
        .with(Cell::get)
        .is_some_and(|t| t.elapsed() < RECENT);
    if recent && wait != Wait::Never && imp::anyone_waiting()? {
        std::thread::sleep(2 * POLL);
    }
    let mut mark = None;
    loop {
        match lock.try_take()? {
            imp::Try::Taken(locked) => {
                drop(mark);
                let abandoned = locked.abandoned_touch();
                return Ok((locked, abandoned));
            }
            imp::Try::Busy(same) => lock = same,
        }
        if wait == Wait::Never {
            return Err(Busy::Turn.into());
        }
        if mark.is_none() {
            mark = imp::mark_waiting();
        }
        if Cancel::check(cancel).is_err() {
            return Err(Canceled.into());
        }
        if let Wait::Bounded(bound) = wait {
            if start.elapsed() >= bound {
                return Err(Busy::Turn.into());
            }
        }
        std::thread::sleep(POLL);
    }
}

// ---------------------------------------------------------------------------
// Unix: flock on files of the runtime directory
// ---------------------------------------------------------------------------

#[cfg(unix)]
mod imp {
    use super::{AbandonedTouch, ABANDONED_TOUCH};
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::os::unix::io::AsRawFd;
    use std::path::PathBuf;

    fn open(path: &PathBuf) -> std::io::Result<File> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(path)
    }

    fn try_flock(file: &File, op: libc::c_int) -> std::io::Result<bool> {
        loop {
            // SAFETY: a valid open file descriptor.
            if unsafe { libc::flock(file.as_raw_fd(), op | libc::LOCK_NB) } == 0 {
                return Ok(true);
            }
            let e = std::io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EWOULDBLOCK) => return Ok(false),
                Some(libc::EINTR) => continue,
                _ => return Err(e),
            }
        }
    }

    fn dir() -> anyhow::Result<PathBuf> {
        Ok(crate::runtime::runtime_dir()?)
    }

    /// The `turn` file, opened by this taker.
    pub(super) struct Lock {
        path: PathBuf,
        file: File,
    }

    pub(super) enum Try {
        Taken(Locked),
        Busy(Lock),
    }

    impl Lock {
        pub(super) fn open() -> anyhow::Result<Lock> {
            let path = dir()?.join("turn");
            let file = open(&path).map_err(|e| crate::runtime::Unavailable {
                path: path.clone(),
                reason: e.to_string(),
            })?;
            Ok(Lock { path, file })
        }

        pub(super) fn try_take(self) -> anyhow::Result<Try> {
            let mut lock = self;
            loop {
                if !try_flock(&lock.file, libc::LOCK_EX)? {
                    return Ok(Try::Busy(lock));
                }
                // A cleaner may have removed the file while this taker
                // waited: start over with the file the path names now.
                let same = match (std::fs::symlink_metadata(&lock.path), lock.file.metadata()) {
                    (Ok(p), Ok(f)) => p.dev() == f.dev() && p.ino() == f.ino(),
                    _ => false,
                };
                if same {
                    return Ok(Try::Taken(Locked { file: lock.file }));
                }
                lock = Lock::open()?;
            }
        }
    }

    /// The turn, taken: closing the file releases it.
    pub(super) struct Locked {
        file: File,
    }

    fn now_ns() -> u128 {
        let mut now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `now` is a valid timespec to fill.
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
        now.tv_sec as u128 * 1_000_000_000 + now.tv_nsec as u128
    }

    impl Locked {
        /// The touch record a dead holder left, if still within its 30 s;
        /// an older one is cleared.
        pub(super) fn abandoned_touch(&self) -> Option<AbandonedTouch> {
            let mut text = String::new();
            let mut file = &self.file;
            file.seek(SeekFrom::Start(0)).ok()?;
            file.read_to_string(&mut text).ok()?;
            let mut lines = text.lines();
            let device = lines.next()?.to_owned();
            let started: u128 = lines.next()?.trim().parse().ok()?;
            let elapsed = now_ns().saturating_sub(started);
            let limit = ABANDONED_TOUCH.as_nanos();
            if elapsed >= limit {
                let _ = self.file.set_len(0);
                return None;
            }
            Some(AbandonedTouch {
                device,
                remaining: std::time::Duration::from_nanos((limit - elapsed) as u64),
            })
        }

        /// Write the touch record (`Some`), or clear it.
        pub(super) fn record_touch(&mut self, device: Option<&str>) {
            let _ = self.file.set_len(0);
            if let Some(device) = device {
                let _ = self.file.seek(SeekFrom::Start(0));
                let _ = write!(self.file, "{device}\n{}\n", now_ns());
                let _ = self.file.flush();
            }
        }
    }

    /// Whether a taker waits for the turn: `turn.next` can't be taken
    /// alone.
    pub(super) fn anyone_waiting() -> anyhow::Result<bool> {
        let file = open(&dir()?.join("turn.next"))?;
        Ok(!try_flock(&file, libc::LOCK_EX)?)
    }

    /// This taker waits: `turn.next` held shared while the returned file
    /// lives.  `None` if it can't be taken now (a taker checking, for an
    /// instant): the next poll tries again.
    pub(super) fn mark_waiting() -> Option<File> {
        let file = open(&dir().ok()?.join("turn.next")).ok()?;
        try_flock(&file, libc::LOCK_SH)
            .ok()
            .filter(|&taken| taken)
            .map(|_| file)
    }
}

// ---------------------------------------------------------------------------
// Elsewhere: a mutex inside the process
// ---------------------------------------------------------------------------

#[cfg(not(unix))]
mod imp {
    use super::AbandonedTouch;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    static TAKEN: AtomicBool = AtomicBool::new(false);
    static WAITING: AtomicUsize = AtomicUsize::new(0);

    pub(super) struct Lock;

    pub(super) enum Try {
        Taken(Locked),
        Busy(Lock),
    }

    impl Lock {
        pub(super) fn open() -> anyhow::Result<Lock> {
            Ok(Lock)
        }

        pub(super) fn try_take(self) -> anyhow::Result<Try> {
            if TAKEN
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                Ok(Try::Taken(Locked))
            } else {
                Ok(Try::Busy(self))
            }
        }
    }

    pub(super) struct Locked;

    impl Locked {
        pub(super) fn abandoned_touch(&self) -> Option<AbandonedTouch> {
            None
        }

        pub(super) fn record_touch(&mut self, _device: Option<&str>) {}
    }

    impl Drop for Locked {
        fn drop(&mut self) {
            TAKEN.store(false, Ordering::SeqCst);
        }
    }

    pub(super) struct Mark;

    impl Drop for Mark {
        fn drop(&mut self) {
            WAITING.fetch_sub(1, Ordering::SeqCst);
        }
    }

    pub(super) fn anyone_waiting() -> anyhow::Result<bool> {
        Ok(WAITING.load(Ordering::SeqCst) > 0)
    }

    pub(super) fn mark_waiting() -> Option<Mark> {
        WAITING.fetch_add(1, Ordering::SeqCst);
        Some(Mark)
    }
}
