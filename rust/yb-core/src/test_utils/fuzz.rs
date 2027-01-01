// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! The seeded scheduler and the oracle of the concurrency tests (specs
//! 0048 and 0049; spec 0066 S3.13.1).
//!
//! Several clients, each on its own thread, use one simulated device.  The
//! [`Scheduler`] runs one client at a time and lets a seeded generator
//! choose who runs next at every point where another client may run: each
//! card command and each request for the card lock ([`CardScheduler`]),
//! and, when the test plugs a FIDO2 device in, each report written to it.
//! A seed therefore replays the same interleaving.
//!
//! A FIDO2 device serves one client at a time (as one device does); a
//! request that waits for a touch is held by the device, and the scheduler
//! ends it at a seeded step ([`HeldTouches`]), with a touch, the token's
//! timeout or a cancel.  The test's libfido2 I/O functions call
//! [`Scheduler::opened`], [`Scheduler::closed`], [`Scheduler::before_write`]
//! and [`Scheduler::before_read`].  Reads are not switching points: how
//! many keepalives a held request gets depends on time.
//!
//! The oracle ([`check`]) replays the operations in the order of the card
//! lock on a model (name → content) and checks every answer and the final
//! store: operations are serializable (invariant 0020), and snapshot
//! sessions answer as of their snapshot and detect conflicts exactly
//! (invariant 0021).

use crate::piv::CardScheduler;
use rand::rngs::SmallRng;
use rand::{Rng, SeedableRng};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// The scheduler
// ---------------------------------------------------------------------------

thread_local! {
    static CLIENT: Cell<Option<usize>> = const { Cell::new(None) };
}

/// The calling thread's client, if it is one.
pub fn me() -> Option<usize> {
    CLIENT.with(Cell::get)
}

/// How the scheduler ends a held touch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ending {
    /// The user touches.
    Touched,
    /// The token's own timeout.
    TimedOut,
    /// The request is canceled (`yb_core::fido2::cancel_touch`).
    Canceled,
    /// The client's own token was canceled: yb-core ends the request, and
    /// the device's [`HeldTouches::end`] only waits for that.  Never
    /// chosen from [`HeldTouches::endings`].
    Token,
}

/// The FIDO2 device of a run, which holds the requests that wait for a
/// touch until the scheduler ends them.
pub trait HeldTouches: Send + Sync {
    /// Whether a request waits for a touch.
    fn pending(&self) -> bool;
    /// End the waiting request, and return once the device has answered.
    fn end(&self, ending: Ending);
    /// The endings this device can play.  A cancel ends a touch early on
    /// Linux only (spec 0063): elsewhere, leave [`Ending::Canceled`] out.
    fn endings(&self) -> &'static [Ending] {
        &[Ending::Touched, Ending::TimedOut, Ending::Canceled]
    }
}

struct State {
    rng: SmallRng,
    /// The client whose turn it is.
    running: Option<usize>,
    /// Clients waiting for their turn.
    ready: BTreeSet<usize>,
    /// Clients waiting for the card lock.
    blocked: BTreeSet<usize>,
    owner: Option<usize>,
    depth: Vec<usize>,
    /// The lock order: how many outermost locks were taken so far.
    seq: u64,
    /// Each client's last outermost lock.
    last: Vec<u64>,
    /// The chance that a command interrupts its client.
    crash: f64,
    /// Whether the lock excludes anyone (off: a test that the oracle can
    /// fail).
    locking: bool,
    /// The client whose touch request the device holds.
    touching: Option<usize>,
    /// The FIDO2 connections, in the order the device serves them.
    conns: VecDeque<usize>,
    /// Clients whose connection waits for the device.
    device_blocked: BTreeSet<usize>,
    /// The turn (spec 0066 S3.9.2), when the scheduler is its test hook.
    turn_owner: Option<usize>,
    /// Clients waiting for the turn.
    turn_blocked: BTreeSet<usize>,
    /// Clients waiting for the turn with a bound, and those whose bound
    /// passed.
    bounded: BTreeSet<usize>,
    expired: BTreeSet<usize>,
    /// The client stopped while holding the turn.
    frozen: Option<usize>,
    /// The token of each client's call, canceled at a seeded step.
    tokens: BTreeMap<usize, crate::cancel::Cancel>,
    /// Whether the turn excludes anyone (off: a test that the checks can
    /// fail).
    turn_on: bool,
    /// Whether the clients take the turn (the scheduler is its hook):
    /// then every exchange must be the holder's.
    turn_used: bool,
    /// The use lock, by device: its shared holders, its admin.
    uses: BTreeMap<String, (usize, Option<usize>)>,
    /// Whether the use lock refuses anyone (off: a test that the checks
    /// can fail).
    use_on: bool,
    /// Guarantees seen broken, in order (spec 0066 S3.13.1).
    violations: Vec<String>,
    /// What happened, in order: the same for the same seed.
    trace: Vec<String>,
}

/// A deterministic [`CardScheduler`]: one client runs at a time, and the
/// seeded generator picks the next one at every switching point.
pub struct Scheduler {
    state: Mutex<State>,
    turn: Condvar,
    touches: Option<Arc<dyn HeldTouches>>,
}

impl Scheduler {
    /// A scheduler for `clients` clients on a PIV device.  `crash` is the
    /// chance that a card command interrupts its client; `locking` off
    /// lets clients ignore the card lock.
    pub fn new(seed: u64, clients: usize, crash: f64, locking: bool) -> Arc<Self> {
        Self::build(seed, clients, crash, locking, None)
    }

    /// The same, with a FIDO2 device whose touches the scheduler ends.
    pub fn with_touches(
        seed: u64,
        clients: usize,
        crash: f64,
        locking: bool,
        touches: Arc<dyn HeldTouches>,
    ) -> Arc<Self> {
        Self::build(seed, clients, crash, locking, Some(touches))
    }

    fn build(
        seed: u64,
        clients: usize,
        crash: f64,
        locking: bool,
        touches: Option<Arc<dyn HeldTouches>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                rng: SmallRng::seed_from_u64(seed),
                running: None,
                ready: BTreeSet::new(),
                blocked: BTreeSet::new(),
                owner: None,
                depth: vec![0; clients],
                seq: 0,
                last: vec![0; clients],
                crash,
                locking,
                touching: None,
                conns: VecDeque::new(),
                device_blocked: BTreeSet::new(),
                turn_owner: None,
                turn_blocked: BTreeSet::new(),
                bounded: BTreeSet::new(),
                expired: BTreeSet::new(),
                frozen: None,
                tokens: BTreeMap::new(),
                turn_on: true,
                turn_used: false,
                uses: BTreeMap::new(),
                use_on: true,
                violations: Vec::new(),
                trace: Vec::new(),
            }),
            turn: Condvar::new(),
            touches,
        })
    }

    /// Choose what happens next: a ready client runs, or the held touch
    /// ends and its client runs.
    fn schedule(&self, s: &mut State) {
        self.cancel_some(s);
        let ready: Vec<usize> = s.ready.iter().copied().collect();
        let base = ready.len() + usize::from(s.touching.is_some());
        // Behind a stopped holder: it goes on, or a waiter's bound passes.
        let waiting: Vec<usize> = match s.frozen {
            Some(_) => s.turn_blocked.intersection(&s.bounded).copied().collect(),
            None => Vec::new(),
        };
        let choices = base + usize::from(s.frozen.is_some()) + waiting.len();
        if choices == 0 {
            assert!(
                s.blocked.is_empty() && s.device_blocked.is_empty() && s.turn_blocked.is_empty(),
                "every client waits: {:?}",
                s.trace.last()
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
        if pick > base {
            let c = waiting[pick - base - 1];
            s.trace.push(format!("{c}: bound passes"));
            s.turn_blocked.remove(&c);
            s.expired.insert(c);
            s.running = Some(c);
            return;
        }
        if pick == base {
            let c = s.frozen.take().expect("a stopped client");
            s.trace.push(format!("{c}: goes on"));
            s.running = Some(c);
            return;
        }
        let c = s.touching.take().expect("a held touch");
        let touches = self.touches.as_ref().expect("a FIDO2 device");
        let endings = touches.endings();
        let ending = endings[s.rng.gen_range(0..endings.len())];
        s.trace.push(format!("{c}: touch ends, {ending:?}"));
        touches.end(ending);
        s.running = Some(c);
    }

    /// Cancel a call's token now and then, as the seed decides.  Its
    /// client leaves its wait for the turn, or its touch.
    fn cancel_some(&self, s: &mut State) {
        let live: Vec<usize> = s
            .tokens
            .iter()
            .filter(|(_, t)| !t.is_canceled())
            .map(|(c, _)| *c)
            .collect();
        for c in live {
            if !s.rng.gen_bool(0.03) {
                continue;
            }
            s.tokens[&c].cancel();
            s.trace.push(format!("{c}: token canceled"));
            if s.touching == Some(c) {
                s.touching = None;
                let touches = self.touches.as_ref().expect("a FIDO2 device");
                touches.end(Ending::Token);
                s.ready.insert(c);
            } else if s.turn_blocked.remove(&c) {
                s.ready.insert(c);
            }
        }
    }

    /// Client `c`'s next call runs with `token`, which the seed may cancel
    /// until [`end_token`](Self::end_token).
    pub fn give_token(&self, c: usize, token: &crate::cancel::Cancel) {
        self.state().tokens.insert(c, token.clone());
    }

    /// Client `c`'s call is over: whether its token was canceled.
    pub fn end_token(&self, c: usize) -> bool {
        let token = self.state().tokens.remove(&c);
        token.is_some_and(|t| t.is_canceled())
    }

    /// Client `c`, which holds the turn, is stopped (SIGSTOP) until the
    /// seed lets it go on.
    pub fn freeze(&self, c: usize) {
        let mut s = self.state();
        assert_eq!(s.turn_owner, Some(c), "only a holder is stopped");
        s.trace.push(format!("{c}: stopped"));
        s.frozen = Some(c);
        self.schedule(&mut s);
        drop(self.wait_turn(s, c));
    }

    /// The state; a client's panic doesn't poison it for the others, so
    /// that the first panic is the one reported.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait_turn<'a>(&'a self, mut s: MutexGuard<'a, State>, c: usize) -> MutexGuard<'a, State> {
        self.turn.notify_all();
        while s.running != Some(c) {
            s = self.turn.wait(s).unwrap_or_else(PoisonError::into_inner);
        }
        s
    }

    /// Let another ready client run, then wait for the turn again.
    fn yield_turn<'a>(&'a self, mut s: MutexGuard<'a, State>, c: usize) -> MutexGuard<'a, State> {
        s.ready.insert(c);
        self.schedule(&mut s);
        self.wait_turn(s, c)
    }

    /// Run `body` as client `c`: it starts on its turn, and gives the turn
    /// away when done.
    pub fn run_client<T>(&self, c: usize, body: impl FnOnce() -> T) -> T {
        CLIENT.with(|cell| cell.set(Some(c)));
        {
            let mut s = self.state();
            s.ready.insert(c);
            drop(self.wait_turn(s, c));
        }
        let result = body();
        let mut s = self.state();
        assert_eq!(s.depth[c], 0, "client {c} ended holding the lock");
        s.trace.push(format!("{c}: done"));
        self.schedule(&mut s);
        self.turn.notify_all();
        result
    }

    /// Client `c`'s last outermost lock (0: none yet).
    pub fn last_lock(&self, c: usize) -> u64 {
        self.state().last[c]
    }

    /// Give the first turn, once all `clients` are ready: the run then
    /// depends on the seed only.
    pub fn release(&self, clients: usize) {
        loop {
            let mut s = self.state();
            if s.ready.len() == clients {
                self.schedule(&mut s);
                self.turn.notify_all();
                return;
            }
            drop(s);
            std::thread::yield_now();
        }
    }

    /// What happened so far, in order.
    pub fn trace(&self) -> Vec<String> {
        self.state().trace.clone()
    }

    /// The clients take the turn through this scheduler (it is the turn's
    /// test hook): every exchange must then be the holder's (invariant
    /// 0036).  `on` false: the turn excludes nobody, a test that the
    /// checks can fail.
    pub fn use_turn(&self, on: bool) {
        let mut s = self.state();
        s.turn_used = true;
        s.turn_on = on;
    }

    /// The guarantees seen broken so far (invariants 0027, 0036, 0037).
    pub fn violations(&self) -> Vec<String> {
        self.state().violations.clone()
    }

    /// `on` false: the use lock refuses nobody, a test that the checks can
    /// fail.
    pub fn use_lock(&self, on: bool) {
        self.state().use_on = on;
    }

    /// Client `c` lets others run for `steps` switching points (a client
    /// that does something else meanwhile).
    pub fn idle(&self, c: usize, steps: usize) {
        let mut s = self.state();
        for _ in 0..steps {
            s = self.yield_turn(s, c);
        }
    }

    /// Client `c` waits for the user's typing (a PIN prompt) for `steps`
    /// switching points: it must hold no turn meanwhile (invariant 0036).
    pub fn typing(&self, c: usize, steps: usize) {
        let mut s = self.state();
        s.trace.push(format!("{c}: typing"));
        if s.turn_owner == Some(c) {
            let v = format!("{c}: typing while holding the turn (invariant 0036)");
            s.violations.push(v);
        }
        for _ in 0..steps {
            s = self.yield_turn(s, c);
        }
    }

    /// Whether the client crashes here, as the seed decides.
    fn crashes(s: &mut State) -> bool {
        let crash = s.crash;
        crash > 0.0 && s.rng.gen_bool(crash)
    }

    /// Client `c` sends something to a device: check the guarantees.
    fn exchange(s: &mut State, c: usize, what: &str) {
        if let Some(t) = s.touching {
            if t != c {
                let v = format!("{c}: {what} during {t}'s touch (invariant 0027)");
                s.violations.push(v);
            }
        }
        if s.turn_used && s.turn_owner != Some(c) {
            let v = format!("{c}: {what} outside the turn (invariant 0036)");
            s.violations.push(v);
        }
        let beside = s
            .uses
            .values()
            .any(|(shared, admin)| *admin == Some(c) && *shared > 0);
        if beside {
            let v = format!("{c}: admin {what} beside a session (invariant 0037)");
            s.violations.push(v);
        }
    }

    // --- The FIDO2 hooks, called by the test's libfido2 I/O functions ---

    /// Client `c` opened a connection to the device.
    pub fn opened(&self, c: usize) {
        let mut s = self.state();
        s.conns.push_back(c);
        s.trace.push(format!("{c}: opens"));
    }

    /// Client `c` closed its connection: the next one is served.
    pub fn closed(&self, c: usize) {
        let mut s = self.state();
        s.conns.retain(|&x| x != c);
        s.trace.push(format!("{c}: closes"));
        if let Some(&next) = s.conns.front() {
            if s.device_blocked.remove(&next) {
                s.ready.insert(next);
            }
        }
    }

    /// Before client `c` writes a report: a switching point.  `false`: the
    /// client crashes there, the report unsent.
    pub fn before_write(&self, c: usize) -> bool {
        let mut s = self.yield_turn(self.state(), c);
        s.trace.push(format!("{c}: fido2"));
        Self::exchange(&mut s, c, "fido2");
        !Self::crashes(&mut s)
    }

    /// Before client `c` reads a report: it waits while the device serves
    /// another client, leaves the running clients while its request waits
    /// for a touch, and goes on once `readable` says the reply is there.
    pub fn before_read(&self, c: usize, readable: impl Fn() -> bool) {
        let touches = self.touches.as_ref().expect("a FIDO2 device");
        let mut s = self.state();
        if s.conns.front() != Some(&c) {
            s.trace.push(format!("{c}: waits for the device"));
            s.device_blocked.insert(c);
            self.schedule(&mut s);
            s = self.wait_turn(s, c);
        }
        drop(s);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if touches.pending() {
                let mut s = self.state();
                // Canceled while the request was being sent.
                if s.tokens.get(&c).is_some_and(|t| t.is_canceled()) {
                    touches.end(Ending::Token);
                    continue;
                }
                s.trace.push(format!("{c}: touch pending"));
                s.touching = Some(c);
                self.schedule(&mut s);
                drop(self.wait_turn(s, c));
                continue;
            }
            if readable() {
                return;
            }
            assert!(Instant::now() < deadline, "no reply from the device");
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

impl CardScheduler for Scheduler {
    fn lock(&self) {
        let Some(c) = me() else { return };
        let mut s = self.yield_turn(self.state(), c);
        loop {
            if !s.locking || s.owner.is_none() || s.owner == Some(c) {
                if s.locking {
                    s.owner = Some(c);
                }
                s.depth[c] += 1;
                return;
            }
            s.blocked.insert(c);
            self.schedule(&mut s);
            s = self.wait_turn(s, c);
        }
    }

    /// An outermost lock for a sequence (a whole read, a write): the
    /// operation's position in lock order.
    fn sequence(&self) {
        let Some(c) = me() else { return };
        let mut s = self.state();
        if s.depth[c] == 1 {
            s.seq += 1;
            s.last[c] = s.seq;
        }
    }

    fn unlock(&self) {
        let Some(c) = me() else { return };
        let mut s = self.state();
        s.depth[c] -= 1;
        if s.depth[c] == 0 && s.owner == Some(c) {
            s.owner = None;
            let blocked = std::mem::take(&mut s.blocked);
            s.ready.extend(blocked);
        }
    }

    fn turn_lock(
        &self,
        wait: crate::runtime::Wait,
        cancel: Option<&crate::cancel::Cancel>,
    ) -> anyhow::Result<()> {
        use crate::runtime::{Busy, Wait};
        let Some(c) = me() else { return Ok(()) };
        let mut s = self.yield_turn(self.state(), c);
        if Self::crashes(&mut s) {
            anyhow::bail!("simulated crash");
        }
        loop {
            if !s.turn_on || s.turn_owner.is_none() {
                if s.turn_on {
                    s.turn_owner = Some(c);
                }
                s.trace.push(format!("{c}: turn"));
                return Ok(());
            }
            crate::cancel::Cancel::check(cancel)?;
            if wait == Wait::Never || s.expired.remove(&c) {
                return Err(Busy::Turn.into());
            }
            if let Wait::Bounded(_) = wait {
                s.bounded.insert(c);
            } else {
                s.bounded.remove(&c);
            }
            s.turn_blocked.insert(c);
            self.schedule(&mut s);
            s = self.wait_turn(s, c);
        }
    }

    fn use_take(&self, device: &str, alone: bool) -> anyhow::Result<()> {
        let Some(c) = me() else { return Ok(()) };
        let mut s = self.state();
        if Self::crashes(&mut s) {
            anyhow::bail!("simulated crash");
        }
        let on = s.use_on;
        let entry = s.uses.entry(device.to_owned()).or_insert((0, None));
        if alone {
            if on && (entry.0 > 0 || entry.1.is_some()) {
                s.trace.push(format!("{c}: admin refused"));
                return Err(crate::runtime::InUse { mount_point: None }.into());
            }
            entry.1 = Some(c);
        } else {
            if on && entry.1.is_some() {
                s.trace.push(format!("{c}: use refused"));
                return Err(crate::runtime::Busy::Admin.into());
            }
            entry.0 += 1;
        }
        s.trace.push(format!(
            "{c}: use {}",
            if alone { "alone" } else { "shared" }
        ));
        Ok(())
    }

    fn use_release(&self, device: &str, alone: bool) {
        let Some(c) = me() else { return };
        let mut s = self.state();
        if let Some(entry) = s.uses.get_mut(device) {
            if alone {
                if entry.1 == Some(c) {
                    entry.1 = None;
                }
            } else {
                entry.0 = entry.0.saturating_sub(1);
            }
        }
    }

    fn turn_unlock(&self) {
        let Some(c) = me() else { return };
        let mut s = self.state();
        if s.turn_owner == Some(c) {
            s.turn_owner = None;
        }
        s.trace.push(format!("{c}: turn released"));
        let blocked = std::mem::take(&mut s.turn_blocked);
        s.ready.extend(blocked);
    }

    fn command(&self) -> anyhow::Result<()> {
        let Some(c) = me() else { return Ok(()) };
        let mut s = self.yield_turn(self.state(), c);
        let event = match s.touching {
            Some(t) => format!("{c}: card (during {t}'s touch)"),
            None => format!("{c}: card"),
        };
        s.trace.push(event);
        Self::exchange(&mut s, c, "card");
        if Self::crashes(&mut s) {
            anyhow::bail!("simulated crash");
        }
        Ok(())
    }
}

/// The exchanges with the emulator's socket, seen by the scheduler (the
/// clients' sessions open the FIDO2 side through yb-core's socket I/O).
#[cfg(all(unix, feature = "test-fixture"))]
impl crate::fido2::socket::IoHooks for Scheduler {
    fn opened(&self) {
        if let Some(c) = me() {
            Scheduler::opened(self, c);
        }
    }
    fn closed(&self) {
        if let Some(c) = me() {
            Scheduler::closed(self, c);
        }
    }
    fn before_write(&self) -> bool {
        me().is_none_or(|c| Scheduler::before_write(self, c))
    }
    fn before_read(&self, readable: &dyn Fn() -> bool) {
        if let Some(c) = me() {
            Scheduler::before_read(self, c, readable);
        }
    }
}

// ---------------------------------------------------------------------------
// The operations and their log
// ---------------------------------------------------------------------------

/// A client's operation.
#[derive(Clone, Debug)]
pub enum Op {
    Store(String, Vec<u8>),
    Remove(String),
    Fetch(String),
    List,
    /// Snapshot sessions (spec 0049): refresh the snapshot.
    Refresh,
    /// A question to the snapshot: the blob's content.
    SnapFetch(String),
    /// A store from the snapshot, with or without `IF_UNCHANGED`.
    SnapStore(String, Vec<u8>, bool),
}

/// What an operation answered.
#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    Stored,
    Full,
    Removed(usize),
    Content(Option<Vec<u8>>),
    Names(Vec<String>),
    Changed,
    Refreshed,
    /// Interrupted (a simulated crash): took effect or not.
    Interrupted,
    Failed(String),
}

/// One operation of one client, with its place in lock order.
#[derive(Clone, Debug)]
pub struct Record {
    pub client: usize,
    pub op: Op,
    pub outcome: Outcome,
    /// The op's last outermost lock (0: it took none).
    pub pos: u64,
    /// For a snapshot op: the position of the snapshot it used.
    pub snap_pos: u64,
}

// ---------------------------------------------------------------------------
// The oracle
// ---------------------------------------------------------------------------

/// What a blob may hold: several candidates after an interrupted write
/// (old or new), one otherwise.  Each candidate carries the version (the
/// count of writes to the blob) that made it.
type Candidates = Vec<(Option<Vec<u8>>, u32)>;

#[derive(Clone, Default, Debug)]
struct Model {
    blobs: BTreeMap<String, Candidates>,
}

impl Model {
    fn get(&mut self, name: &str) -> &mut Candidates {
        self.blobs
            .entry(name.to_owned())
            .or_insert_with(|| vec![(None, 0)])
    }

    /// Keep the candidates that `keep` accepts; none left is a violation.
    fn observe(
        &mut self,
        name: &str,
        what: &str,
        keep: impl Fn(&Option<Vec<u8>>) -> bool,
    ) -> Result<(), String> {
        let c = self.get(name);
        c.retain(|(v, _)| keep(v));
        if c.is_empty() {
            return Err(format!("{what}: no serial order explains '{name}'"));
        }
        Ok(())
    }

    fn version(&mut self, name: &str) -> u32 {
        self.get(name).iter().map(|(_, v)| *v).max().unwrap_or(0)
    }

    fn set(&mut self, name: &str, content: Option<Vec<u8>>) {
        let v = self.version(name) + 1;
        *self.get(name) = vec![(content, v)];
    }

    fn maybe(&mut self, name: &str, content: Option<Vec<u8>>) {
        let v = self.version(name) + 1;
        self.get(name).push((content, v));
    }

    /// What `IF_UNCHANGED` must answer between two states, if certain
    /// (spec 0049, S4): it compares the blob as it is, so a blob that
    /// changed and came back (created, then removed) may pass either way.
    fn conflict(a: &mut Model, b: &mut Model, name: &str) -> Option<bool> {
        let (va, vb) = (a.get(name).clone(), b.get(name).clone());
        if va.len() != 1 || vb.len() != 1 {
            return None;
        }
        let ((ca, na), (cb, nb)) = (&va[0], &vb[0]);
        if ca != cb {
            Some(true)
        } else if na == nb {
            Some(false)
        } else {
            None
        }
    }
}

fn short(op: &Op) -> String {
    match op {
        Op::Store(n, d) => format!("store {n} ({} bytes)", d.len()),
        Op::SnapStore(n, d, f) => {
            format!("snapshot store {n} ({} bytes, if unchanged: {f})", d.len())
        }
        other => format!("{other:?}"),
    }
}

/// What a run exercised.
#[derive(Default, Debug)]
pub struct Stats {
    pub stored: usize,
    pub full: usize,
    pub changed: usize,
    pub interrupted: usize,
    pub reads: usize,
}

impl Stats {
    /// Add another run's figures.
    pub fn add(&mut self, other: &Stats) {
        self.stored += other.stored;
        self.full += other.full;
        self.changed += other.changed;
        self.interrupted += other.interrupted;
        self.reads += other.reads;
    }
}

/// Replay `log` in lock order on the model; check every answer and the
/// final store `end` (name → content).  `names` are the blob names the
/// clients use (a listing is checked for each).  `YB_FUZZ_TRACE` prints
/// the replay.
pub fn check(
    log: &[Record],
    end: &BTreeMap<String, Vec<u8>>,
    names: &[&str],
) -> Result<Stats, String> {
    let mut stats = Stats::default();
    let mut ops: Vec<&Record> = log
        .iter()
        .filter(|r| r.pos != 0 || r.snap_pos != 0)
        .collect();
    // A snapshot question is answered at its snapshot's position.
    ops.sort_by_key(|r| match r.op {
        Op::SnapFetch(_) => r.snap_pos,
        _ => r.pos,
    });
    let mut model = Model::default();
    let mut history: BTreeMap<u64, Model> = BTreeMap::new();
    history.insert(0, model.clone());
    let trace = std::env::var_os("YB_FUZZ_TRACE").is_some();
    for r in ops {
        if trace {
            eprintln!(
                "lock {:3} snap {:3} client {} {} -> {:?}",
                r.pos,
                r.snap_pos,
                r.client,
                short(&r.op),
                match &r.outcome {
                    Outcome::Content(Some(c)) => format!("{} bytes", c.len()),
                    o => format!("{o:?}"),
                }
            );
        }
        let at = |what: &str| {
            format!(
                "{what} (client {}, {}, lock {})",
                r.client,
                short(&r.op),
                r.pos
            )
        };
        if let Outcome::Failed(e) = &r.outcome {
            return Err(at(&format!("unexpected error: {e}")));
        }
        match (&r.op, &r.outcome) {
            (_, Outcome::Interrupted) => {
                stats.interrupted += 1;
                match &r.op {
                    Op::Store(n, d) | Op::SnapStore(n, d, _) => model.maybe(n, Some(d.clone())),
                    Op::Remove(n) => model.maybe(n, None),
                    _ => {}
                }
            }
            (Op::Store(n, d) | Op::SnapStore(n, d, _), Outcome::Stored) => {
                if let Op::SnapStore(_, _, true) = &r.op {
                    let mut then = history.range(..=r.snap_pos).last().unwrap().1.clone();
                    if Model::conflict(&mut then, &mut model, n) == Some(true) {
                        return Err(at("stored despite IF_UNCHANGED, though the blob changed"));
                    }
                }
                stats.stored += 1;
                model.set(n, Some(d.clone()));
            }
            (Op::Store(..) | Op::SnapStore(..), Outcome::Full) => stats.full += 1,
            (Op::SnapStore(n, _, true), Outcome::Changed) => {
                let mut then = history.range(..=r.snap_pos).last().unwrap().1.clone();
                if Model::conflict(&mut then, &mut model, n) == Some(false) {
                    return Err(at("CHANGED, though the blob did not change"));
                }
                stats.changed += 1;
            }
            (Op::Remove(n), Outcome::Removed(k)) => {
                model.observe(n, &at("remove"), |v| v.is_some() == (*k == 1))?;
                // Removing an absent blob writes nothing.
                if *k == 1 {
                    model.set(n, None);
                }
            }
            (Op::Fetch(n), Outcome::Content(got)) => {
                model.observe(n, &at("fetch"), |v| v == got)?;
                stats.reads += 1;
            }
            (Op::SnapFetch(n), Outcome::Content(got)) => {
                let mut then = history.range(..=r.snap_pos).last().unwrap().1.clone();
                then.observe(n, &at("snapshot fetch"), |v| v == got)?;
                stats.reads += 1;
            }
            (Op::List, Outcome::Names(listed)) => {
                for n in names {
                    let present = listed.iter().any(|x| x == n);
                    model.observe(n, &at("list"), |v| v.is_some() == present)?;
                }
                stats.reads += 1;
            }
            (Op::Refresh, Outcome::Refreshed) => {}
            (op, out) => return Err(format!("unexpected outcome {out:?} for {op:?}")),
        }
        let key = match r.op {
            Op::SnapFetch(_) => continue,
            _ => r.pos,
        };
        history.insert(key, model.clone());
    }
    for n in names {
        let got = end.get(*n).cloned();
        model.observe(n, "the final store", |v| *v == got)?;
    }
    Ok(stats)
}
