// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! `yb self-test --jobs N` (spec 0066 S3.13.3): N streams of operations at
//! once on one store, each a sequence of `yb` commands or a client program
//! that keeps a libyubiblob session.
//!
//! - Each stream owns its names and has its own model: its answers are
//!   exact, whatever the others do.  A store refused as full is allowed
//!   (the streams compete for room), and must have written nothing.
//! - A shared note is written without precaution: every read gives a value
//!   that some stream wrote.
//! - A shared counter is incremented with `if_unchanged` by the clients (the
//!   `yb` command has no such option): at the end, its value is the number
//!   of successes, so no update was lost.
//! - An admin command is tried again and again, and must be refused.
//! - Every process traces its events, and the trace is checked at the end.

use anyhow::{anyhow, bail, Result};
use std::collections::HashSet;
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::Mutex;
use std::time::Duration;
use yb_core::test_utils::{check_trace, OpType, Operation, OperationGenerator, ToyFilesystem};
use yb_core::Context;

use super::self_test::{Executor, SelfTestArgs, Stats, CHILD_TIMEOUT, PIN};

const NOTE: &str = "shared-note";
const COUNTER: &str = "shared-counter";
/// A stream uses the shared blobs after this many operations of its own.
const SHARED_EVERY: usize = 4;
/// Objects left to the shared blobs, and to the new copies that
/// replacements need.
const SPARE_OBJECTS: usize = 6;
/// How often an increment is tried again after another stream's.
const INCREMENT_TRIES: usize = 200;

pub(crate) struct Outcome {
    pub(crate) stats: Stats,
    /// What the report says of the shared blobs and the trace.
    pub(crate) summary: Vec<String>,
}

/// Refuse arguments that can't be honored, before anything is reset.
pub(crate) fn check_args(args: &SelfTestArgs) -> Result<()> {
    if args.jobs == 1 {
        if !args.clients.is_empty() {
            bail!("--client needs --jobs 2 or more");
        }
        return Ok(());
    }
    if cfg!(not(unix)) {
        bail!("--jobs isn't supported on this platform");
    }
    if args.clients.len() > args.jobs as usize {
        bail!("more --client than --jobs");
    }
    if let Some(missing) = args.clients.iter().find(|c| !c.is_file()) {
        bail!("no program {}", missing.display());
    }
    if !yb_core::runtime::real_locks() {
        bail!(
            "--jobs on a simulated key needs {}=1 and a private XDG_RUNTIME_DIR",
            yb_core::runtime::FIXTURE_LOCKS_ENV
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// What a stream drives
// ---------------------------------------------------------------------------

/// One way of using the store.
trait Target: Send {
    /// `false`: refused as full.
    fn store(&mut self, name: &str, payload: &[u8], encrypted: bool) -> Result<bool>;
    /// `None`: not found.
    fn fetch(&mut self, name: &str) -> Result<Option<Vec<u8>>>;
    /// `false`: not found.
    fn remove(&mut self, name: &str) -> Result<bool>;
    fn list(&mut self) -> Result<Vec<String>>;
    /// Add one to the counter: whether it was done (`false`: refused as
    /// full), `None` if this target can't.
    fn increment(&mut self, name: &str) -> Result<Option<bool>>;
}

/// `yb` commands, one process each.
struct Commands<'a>(&'a Executor<'a>);

impl Target for Commands<'_> {
    fn store(&mut self, name: &str, payload: &[u8], encrypted: bool) -> Result<bool> {
        self.0.store(name, payload, encrypted)
    }
    fn fetch(&mut self, name: &str) -> Result<Option<Vec<u8>>> {
        self.0.fetch(name)
    }
    fn remove(&mut self, name: &str) -> Result<bool> {
        self.0.remove(name)
    }
    fn list(&mut self) -> Result<Vec<String>> {
        self.0.list()
    }
    fn increment(&mut self, _name: &str) -> Result<Option<bool>> {
        Ok(None)
    }
}

/// A client program: one process, one session, which keeps the management
/// key.  One request a line on its input, one answer a line on its output:
///
/// | Request | Answer |
/// |---|---|
/// | `refresh` | `ok` |
/// | `store <name> <flags> <hex>` (flags: `e` encrypt, `u` if unchanged, `-` none) | `ok`, `full`, `changed` |
/// | `fetch <name>` | `ok <hex>`, `missing` |
/// | `remove <name>` | `ok`, `missing` |
/// | `list` | `ok` and the names, separated by spaces |
///
/// Any failure is `error` and its message.  The key's serial number is the
/// program's argument, its PIN is in `YB_PIN`; the end of its input ends it.
struct Client {
    child: Child,
    requests: Option<ChildStdin>,
    answers: Receiver<std::io::Result<String>>,
    program: PathBuf,
}

enum Answer {
    Ok(String),
    Missing,
    Full,
    Changed,
}

impl Client {
    fn start(program: &Path, serial: &str, trace: &Path) -> Result<Self> {
        let mut child = Command::new(program)
            .arg(serial)
            .env("YB_PIN", PIN)
            .env(yb_core::trace::TRACE_FILE_ENV, trace)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| anyhow!("{}: {e}", program.display()))?;
        let output = child.stdout.take().expect("piped stdout");
        let (send, answers) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(output).lines() {
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            requests: child.stdin.take(),
            child,
            answers,
            program: program.to_owned(),
        })
    }

    fn ask(&mut self, request: &str) -> Result<Answer> {
        let name = self.program.display();
        let pipe = self.requests.as_mut().expect("open until the end");
        writeln!(pipe, "{request}").map_err(|e| anyhow!("{name}: {e}"))?;
        let answer = match self.answers.recv_timeout(CHILD_TIMEOUT) {
            Ok(line) => line.map_err(|e| anyhow!("{name}: {e}"))?,
            Err(RecvTimeoutError::Timeout) => {
                bail!("{name} didn't answer within {} s", CHILD_TIMEOUT.as_secs())
            }
            Err(RecvTimeoutError::Disconnected) => bail!("{name} ended"),
        };
        let (word, rest) = answer.split_once(' ').unwrap_or((&answer, ""));
        match word {
            "ok" => Ok(Answer::Ok(rest.to_owned())),
            "missing" => Ok(Answer::Missing),
            "full" => Ok(Answer::Full),
            "changed" => Ok(Answer::Changed),
            _ => bail!("{name}: {answer}"),
        }
    }

    fn refresh(&mut self) -> Result<()> {
        match self.ask("refresh")? {
            Answer::Ok(_) => Ok(()),
            _ => bail!("{}: refresh refused", self.program.display()),
        }
    }

    fn put(&mut self, name: &str, payload: &[u8], flags: &str) -> Result<Answer> {
        self.ask(&format!("store {name} {flags} {}", hex::encode(payload)))
    }

    /// End the program, which must do so by itself: its trace is then whole.
    fn finish(mut self) -> Result<()> {
        drop(self.requests.take());
        // Its output closes when it ends.
        match self.answers.recv_timeout(CHILD_TIMEOUT) {
            Err(RecvTimeoutError::Disconnected) => {}
            Err(RecvTimeoutError::Timeout) => bail!("{} didn't end", self.program.display()),
            Ok(_) => bail!("{}: an answer to nothing", self.program.display()),
        }
        let status = self.child.wait()?;
        if !status.success() {
            bail!("{}: {status}", self.program.display());
        }
        Ok(())
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // Ended already, unless something failed.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Target for Client {
    fn store(&mut self, name: &str, payload: &[u8], encrypted: bool) -> Result<bool> {
        match self.put(name, payload, if encrypted { "e" } else { "-" })? {
            Answer::Ok(_) => Ok(true),
            Answer::Full => Ok(false),
            _ => bail!("store {name}: an unexpected answer"),
        }
    }
    fn fetch(&mut self, name: &str) -> Result<Option<Vec<u8>>> {
        // The session answers from its copy of the store: read it again,
        // for the blobs that others write.
        self.refresh()?;
        match self.ask(&format!("fetch {name}"))? {
            Answer::Ok(content) => Ok(Some(hex::decode(content)?)),
            Answer::Missing => Ok(None),
            _ => bail!("fetch {name}: an unexpected answer"),
        }
    }
    fn remove(&mut self, name: &str) -> Result<bool> {
        match self.ask(&format!("remove {name}"))? {
            Answer::Ok(_) => Ok(true),
            Answer::Missing => Ok(false),
            _ => bail!("remove {name}: an unexpected answer"),
        }
    }
    fn list(&mut self) -> Result<Vec<String>> {
        match self.ask("list")? {
            Answer::Ok(names) => Ok(names.split_whitespace().map(str::to_owned).collect()),
            _ => bail!("list: an unexpected answer"),
        }
    }
    fn increment(&mut self, name: &str) -> Result<Option<bool>> {
        for _ in 0..INCREMENT_TRIES {
            let value = self
                .fetch(name)?
                .ok_or_else(|| anyhow!("{name} is missing"))?;
            let next = number(&value)? + 1;
            match self.put(name, next.to_string().as_bytes(), "u")? {
                Answer::Ok(_) => return Ok(Some(true)),
                Answer::Full => return Ok(Some(false)),
                Answer::Changed => {}
                Answer::Missing => bail!("{name}: an unexpected answer"),
            }
        }
        bail!("{name} changed {INCREMENT_TRIES} times in a row under an increment")
    }
}

fn number(content: &[u8]) -> Result<u64> {
    std::str::from_utf8(content)
        .ok()
        .and_then(|t| t.parse().ok())
        .ok_or_else(|| anyhow!("{COUNTER} isn't a number: {} bytes", content.len()))
}

// ---------------------------------------------------------------------------
// The streams
// ---------------------------------------------------------------------------

/// What the streams share.
struct Shared {
    /// Every value written to the note, each added before it is written.
    notes: Mutex<HashSet<Vec<u8>>>,
    notes_read: AtomicU64,
    increments: AtomicU64,
    /// Stores refused as full.
    full: AtomicU64,
    /// A stream failed: the others stop.
    stop: AtomicBool,
}

/// One stream: its operations, compared with its own model, and the shared
/// blobs now and then.
fn stream(number: usize, target: &mut dyn Target, ops: &[Operation], shared: &Shared) -> Stats {
    let mut stats = Stats::default();
    let mut toy = ToyFilesystem::new();
    for (i, op) in ops.iter().enumerate() {
        if shared.stop.load(Ordering::Relaxed) {
            break;
        }
        let result = own_op(number, target, &mut toy, op, shared).and_then(|()| {
            if i % SHARED_EVERY == SHARED_EVERY - 1 {
                shared_op(number, i, target, shared)?;
            }
            Ok(())
        });
        let message = match &result {
            Ok(()) => String::new(),
            Err(e) => format!("Stream {number}, op #{} {:?}: {e:#}", i + 1, op.op_type),
        };
        stats.record(&op.op_type, result.is_ok(), &message);
        if result.is_err() {
            shared.stop.store(true, Ordering::Relaxed);
            break;
        }
    }
    stats
}

fn own_op(
    number: usize,
    target: &mut dyn Target,
    toy: &mut ToyFilesystem,
    op: &Operation,
    shared: &Shared,
) -> Result<()> {
    let prefix = format!("s{number}-");
    let name = format!("{prefix}{}", op.name);
    match op.op_type {
        OpType::Store => {
            if target.store(&name, &op.payload, op.encrypted)? {
                toy.store(&name, op.payload.clone(), 0);
                return Ok(());
            }
            shared.full.fetch_add(1, Ordering::Relaxed);
            expect_content(&name, target.fetch(&name)?, toy, "after a refused store")
        }
        OpType::Fetch => expect_content(&name, target.fetch(&name)?, toy, "fetched"),
        OpType::Remove => {
            let removed = target.remove(&name)?;
            let expected = toy.remove(&name);
            if removed != expected {
                bail!("{name}: expected removed={expected}, got removed={removed}");
            }
            Ok(())
        }
        OpType::List => {
            let mut names = target.list()?;
            names.retain(|n| n.starts_with(&prefix));
            names.sort();
            let expected = toy.list();
            if names != expected {
                bail!("expected {expected:?}, got {names:?}");
            }
            Ok(())
        }
    }
}

fn expect_content(name: &str, got: Option<Vec<u8>>, toy: &ToyFilesystem, when: &str) -> Result<()> {
    let expected = toy.fetch(name).map(|(p, _)| p.as_slice());
    if got.as_deref() == expected {
        return Ok(());
    }
    let size =
        |p: Option<&[u8]>| p.map_or("not found".to_owned(), |p| format!("{} bytes", p.len()));
    bail!(
        "{name}, {when}: expected {}, got {}",
        size(expected),
        size(got.as_deref())
    )
}

/// Write the note, read it, and increment the counter where the target can.
fn shared_op(number: usize, i: usize, target: &mut dyn Target, shared: &Shared) -> Result<()> {
    let note = format!("stream {number}, operation {i}. ")
        .repeat(1 + i % 7)
        .into_bytes();
    shared.notes.lock().unwrap().insert(note.clone());
    if !target.store(NOTE, &note, i % 2 == 0)? {
        shared.full.fetch_add(1, Ordering::Relaxed);
    }
    let read = target
        .fetch(NOTE)?
        .ok_or_else(|| anyhow!("{NOTE} is missing"))?;
    if !shared.notes.lock().unwrap().contains(&read) {
        bail!("{NOTE} holds what no stream wrote ({} bytes)", read.len());
    }
    shared.notes_read.fetch_add(1, Ordering::Relaxed);
    match target.increment(COUNTER)? {
        Some(true) => {
            shared.increments.fetch_add(1, Ordering::Relaxed);
        }
        Some(false) => {
            shared.full.fetch_add(1, Ordering::Relaxed);
        }
        None => {}
    }
    Ok(())
}

/// Try an admin command until the streams are done: how many times it was
/// refused, as it must be.
fn admin_stream(executor: &Executor, done: &AtomicBool) -> Result<usize> {
    let mut refused = 0;
    loop {
        let out = executor.run(&["--quiet", "rotate-management-key"], None)?;
        if out.code == 0 {
            bail!("rotate-management-key ran while the key was in use");
        }
        if !out.stderr.contains("in use by another program") {
            bail!("rotate-management-key: {}", out.describe());
        }
        refused += 1;
        if done.load(Ordering::Relaxed) {
            return Ok(refused);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Run the streams on the store, which is empty, and check everything.
/// The caller holds no lock; this process sends nothing to the key while
/// the streams run.
pub(crate) fn run(
    ctx: &Context,
    parent: &Executor,
    args: &SelfTestArgs,
    capacity: usize,
) -> Result<Outcome> {
    let jobs = args.jobs as usize;
    #[cfg(unix)]
    let trace =
        yb_core::runtime::runtime_dir()?.join(format!("self-test-{}.trace", std::process::id()));
    #[cfg(not(unix))]
    let trace = PathBuf::new();
    let _ = std::fs::remove_file(&trace);
    if let Some(path) = &parent.fixture {
        parent.piv.save_fixture(path)?;
    }
    let executor = Executor {
        yb_bin: parent.yb_bin.clone(),
        serial: parent.serial.clone(),
        piv: parent.piv,
        fixture: None,
        trace: Some(trace.clone()),
    };

    let first = b"the first note".to_vec();
    if !executor.store(NOTE, &first, false)? || !executor.store(COUNTER, b"0", false)? {
        bail!("the empty store has no room for the shared blobs");
    }
    let shared = Shared {
        notes: Mutex::new(HashSet::from([first])),
        notes_read: AtomicU64::new(0),
        increments: AtomicU64::new(0),
        full: AtomicU64::new(0),
        stop: AtomicBool::new(false),
    };
    // Each stream's names, so that together they nearly fill the store.
    let names = (capacity.saturating_sub(SPARE_OBJECTS) / jobs).max(1);
    let streams: Vec<Vec<Operation>> = (0..jobs)
        .map(|i| {
            let count = args.count / jobs + usize::from(i < args.count % jobs);
            // Apart from the seeds of neighboring runs.
            let seed = args.seed.wrapping_add((i as u64) << 32);
            OperationGenerator::new(seed, names).generate(count, 0.5)
        })
        .collect();

    // This run uses the key, from its first operation to its last: admin is
    // refused also between two `yb` commands.
    #[cfg(unix)]
    let in_use = yb_core::runtime::Use::shared(&yb_core::runtime::device_name(
        ctx.family(),
        &ctx.device.serial,
    ))?;
    let _ = ctx;
    let done = AtomicBool::new(false);
    let (mut stats, refused) = std::thread::scope(|scope| {
        let admin = scope.spawn(|| admin_stream(&executor, &done));
        let (executor, shared, trace) = (&executor, &shared, &trace);
        let running: Vec<_> = streams
            .iter()
            .enumerate()
            .map(|(i, ops)| {
                let client = args.clients.get(i);
                scope.spawn(move || {
                    let Some(program) = client else {
                        return (stream(i, &mut Commands(executor), ops, shared), Ok(()));
                    };
                    match Client::start(program, &executor.serial, trace) {
                        Ok(mut client) => {
                            let stats = stream(i, &mut client, ops, shared);
                            let end = if stats.failures.is_empty() {
                                client.finish()
                            } else {
                                Ok(())
                            };
                            (stats, end)
                        }
                        Err(e) => {
                            shared.stop.store(true, Ordering::Relaxed);
                            (Stats::default(), Err(e))
                        }
                    }
                })
            })
            .collect();
        let mut stats = Stats::default();
        for thread in running {
            let (of_stream, end) = thread.join().expect("a stream's thread");
            stats.add(of_stream);
            if let Err(e) = end {
                stats.failures.push(format!("{e:#}"));
            }
        }
        done.store(true, Ordering::Relaxed);
        (stats, admin.join().expect("the admin stream's thread"))
    });
    #[cfg(unix)]
    drop(in_use);

    let mut summary = Vec::new();
    match refused {
        Ok(n) => summary.push(format!("Admin command refused {n} times, as it must be")),
        Err(e) => stats.failures.push(format!("{e:#}")),
    }
    match check_shared(&executor, &shared) {
        Ok(line) => summary.push(line),
        Err(e) => stats.failures.push(format!("{e:#}")),
    }
    summary.push(format!(
        "{} stores refused as full, nothing written",
        shared.full.load(Ordering::Relaxed)
    ));
    // This process sees what the others wrote.
    if let Some(path) = &parent.fixture {
        parent.piv.load_fixture(path)?;
    }
    check_events(&trace, &mut stats, &mut summary);
    Ok(Outcome { stats, summary })
}

/// The shared blobs once the streams are done.
fn check_shared(executor: &Executor, shared: &Shared) -> Result<String> {
    let note = executor
        .fetch(NOTE)?
        .ok_or_else(|| anyhow!("{NOTE} is missing"))?;
    if !shared.notes.lock().unwrap().contains(&note) {
        bail!("{NOTE} holds what no stream wrote");
    }
    let counter = executor
        .fetch(COUNTER)?
        .ok_or_else(|| anyhow!("{COUNTER} is missing"))?;
    let (value, increments) = (number(&counter)?, shared.increments.load(Ordering::Relaxed));
    if value != increments {
        bail!("{COUNTER} is {value} after {increments} increments: updates were lost");
    }
    Ok(format!(
        "Shared note read {} times; counter at {value}, no update lost",
        shared.notes_read.load(Ordering::Relaxed)
    ))
}

/// The trace of every process but this one.  Kept if it shows a violation.
fn check_events(trace: &Path, stats: &mut Stats, summary: &mut Vec<String>) {
    let checked = std::fs::read_to_string(trace)
        .map_err(|e| vec![format!("the trace can't be read: {e}")])
        .and_then(|text| check_trace(&text));
    match checked {
        Ok(t) => {
            summary.push(format!(
                "Trace: {} processes, {} turns, {} commands, {} touches: no violation",
                t.processes, t.turns, t.exchanges, t.touches
            ));
            let _ = std::fs::remove_file(trace);
        }
        Err(violations) => {
            stats.failures.push(format!(
                "the trace ({}) shows {} violation(s)",
                trace.display(),
                violations.len()
            ));
            stats.failures.extend(violations);
        }
    }
}
