// SPDX-FileCopyrightText: 2025-2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

use anyhow::{anyhow, bail, Result};
use clap::Args;
use std::io::{BufRead as _, Read as _, Write as _};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use yb_core::piv::ResetCredentials;
use yb_core::Zeroizing;
use yb_core::{
    auxiliaries::read_printed_keys,
    piv::{PinRef, PivBackend},
    store::{constants::DEFAULT_SUBJECT, Store},
    test_utils::{OpType, Operation, OperationGenerator, ToyFilesystem},
    Context,
};

use crate::cli::store::objects_for;
use crate::cli::util::ExitStatus;

#[derive(Args, Debug)]
pub struct SelfTestArgs {
    /// Number of store/fetch/remove/list operations to run.
    #[arg(long = "count", default_value_t = 200)]
    pub count: usize,

    /// RNG seed for reproducible operation sequences.
    #[arg(long = "seed", default_value_t = 42)]
    pub seed: u64,

    /// Run this many streams of operations at once, sharing the store, with
    /// an admin command that must be refused meanwhile; then check, from a
    /// trace of every process, that they took turns (Linux and macOS).
    #[arg(long = "jobs", default_value_t = 1, value_name = "N",
          value_parser = clap::value_parser!(u8).range(1..=16))]
    pub jobs: u8,

    /// A program of yb's source tree that runs one of the streams through
    /// libyubiblob, in place of `yb` (repeatable; at most one per stream).
    #[arg(long = "client", value_name = "PATH", requires = "jobs")]
    pub clients: Vec<PathBuf>,

    /// Run on the store that the security key has (`yb format`), without
    /// resetting anything: blobs named self-test-... are added, then
    /// removed.  Needs --jobs; most operations take a touch.
    #[arg(long = "on-store", requires = "jobs")]
    pub on_store: bool,

    /// One of the streams uses files of a `yb mount` (Linux; needs
    /// --on-store).
    #[arg(long = "mount", requires = "on_store")]
    pub mount: bool,

    /// Keep blobs after a successful test (skip cleanup).
    #[arg(long = "no-cleanup")]
    pub no_cleanup: bool,

    /// Suppress LED flashing during confirmation prompt.
    #[arg(long = "no-flash")]
    pub no_flash: bool,
}

// ---------------------------------------------------------------------------
// Per-operation statistics
// ---------------------------------------------------------------------------

#[derive(Default)]
pub(crate) struct Stats {
    store: (usize, usize), // (total, passed)
    fetch: (usize, usize),
    remove: (usize, usize),
    list: (usize, usize),
    pub(crate) failures: Vec<String>,
}

impl Stats {
    pub(crate) fn record(&mut self, op: &OpType, ok: bool, msg: &str) {
        let slot = match op {
            OpType::Store => &mut self.store,
            OpType::Fetch => &mut self.fetch,
            OpType::Remove => &mut self.remove,
            OpType::List => &mut self.list,
        };
        slot.0 += 1;
        if ok {
            slot.1 += 1;
        } else {
            self.failures.push(msg.to_owned());
        }
    }

    /// Add another stream's.
    pub(crate) fn add(&mut self, other: Stats) {
        for (mine, theirs) in [
            (&mut self.store, other.store),
            (&mut self.fetch, other.fetch),
            (&mut self.remove, other.remove),
            (&mut self.list, other.list),
        ] {
            mine.0 += theirs.0;
            mine.1 += theirs.1;
        }
        self.failures.extend(other.failures);
    }

    pub(crate) fn total(&self) -> usize {
        self.store.0 + self.fetch.0 + self.remove.0 + self.list.0
    }

    fn passed(&self) -> usize {
        self.store.1 + self.fetch.1 + self.remove.1 + self.list.1
    }

    fn all_passed(&self) -> bool {
        self.failures.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Subprocess executor
// ---------------------------------------------------------------------------

/// What a `yb` child process returned.
pub(crate) struct Output {
    pub(crate) code: i32,
    stdout: Vec<u8>,
    pub(crate) stderr: String,
}

impl Output {
    pub(crate) fn describe(&self) -> String {
        format!("exit status {}: {}", self.code, self.stderr.trim())
    }
}

/// Runs `yb` as a user would, on the selected YubiKey, with the self-test's
/// PIN.  On a simulated YubiKey (`YB_FIXTURE`), which parent and children
/// share through its file, the parent's view is saved before each child
/// and reloaded after it (not while several run: each loads the file).
pub(crate) struct Executor<'a> {
    pub(crate) yb_bin: PathBuf,
    pub(crate) serial: String,
    pub(crate) piv: &'a dyn PivBackend,
    pub(crate) fixture: Option<PathBuf>,
    /// The file the children trace their events to.
    pub(crate) trace: Option<PathBuf>,
    pub(crate) pin: Zeroizing<String>,
}

impl Executor<'_> {
    pub(crate) fn run(&self, args: &[&str], stdin: Option<&[u8]>) -> Result<Output> {
        if let Some(path) = &self.fixture {
            self.piv.save_fixture(path)?;
        }
        let output = self.spawn(args, stdin);
        if let Some(path) = &self.fixture {
            self.piv.load_fixture(path)?;
        }
        output
    }

    fn spawn(&self, args: &[&str], stdin: Option<&[u8]>) -> Result<Output> {
        let mut command = Command::new(&self.yb_bin);
        if let Some(trace) = &self.trace {
            command.env(yb_core::trace::TRACE_FILE_ENV, trace);
        }
        let mut child = command
            .args(["--serial", &self.serial.to_string()])
            .args(args)
            .env("YB_PIN", self.pin.as_str())
            .env_remove("YB_MANAGEMENT_KEY")
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        // Feed stdin and drain the pipes from threads, so that no pipe
        // fills up while the parent waits.
        let writer = child.stdin.take().map(|mut pipe| {
            let data = stdin.unwrap_or_default().to_vec();
            std::thread::spawn(move || pipe.write_all(&data))
        });
        let mut out_pipe = child.stdout.take().expect("piped stdout");
        let mut err_pipe = child.stderr.take().expect("piped stderr");
        let out_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            out_pipe.read_to_end(&mut buf).map(|_| buf)
        });
        let err_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            err_pipe.read_to_end(&mut buf).map(|_| buf)
        });

        let deadline = Instant::now() + CHILD_TIMEOUT;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                bail!(
                    "`yb {}` did not finish within {} s",
                    args.join(" "),
                    CHILD_TIMEOUT.as_secs()
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        if let Some(writer) = writer {
            // A child that exits without reading its input is not an error
            // here; its exit status says what happened.
            let _ = writer.join();
        }
        let stdout = out_reader.join().expect("stdout reader")?;
        let stderr = err_reader.join().expect("stderr reader")?;
        Ok(Output {
            code: status.code().unwrap_or(-1),
            stdout,
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }

    /// A set-up step that must succeed.
    fn run_checked(&self, args: &[&str]) -> Result<()> {
        let out = self.run(args, None)?;
        if out.code != 0 {
            bail!("`yb {}` failed, {}", args.join(" "), out.describe());
        }
        Ok(())
    }

    /// `Ok(false)`: `yb` reported the store full (exit status 3).
    pub(crate) fn store(&self, name: &str, payload: &[u8], encrypted: bool) -> Result<bool> {
        let enc_flag = if encrypted {
            "--encrypted"
        } else {
            "--unencrypted"
        };
        let out = self.run(&["store", enc_flag, "--name", name], Some(payload))?;
        match out.code {
            0 => Ok(true),
            c if c == ExitStatus::StoreFull as i32 => Ok(false),
            _ => bail!("{}", out.describe()),
        }
    }

    /// `Ok(None)`: `yb` reported the blob not found (exit status 2).
    pub(crate) fn fetch(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let out = self.run(&["fetch", "--stdout", name], None)?;
        match out.code {
            0 => Ok(Some(out.stdout)),
            c if c == ExitStatus::NotFound as i32 => Ok(None),
            _ => bail!("{}", out.describe()),
        }
    }

    /// `Ok(false)`: `yb` reported the blob not found (exit status 2).
    pub(crate) fn remove(&self, name: &str) -> Result<bool> {
        let out = self.run(&["rm", name], None)?;
        match out.code {
            0 => Ok(true),
            c if c == ExitStatus::NotFound as i32 => Ok(false),
            _ => bail!("{}", out.describe()),
        }
    }

    pub(crate) fn list(&self) -> Result<Vec<String>> {
        let out = self.run(&["ls"], None)?;
        if out.code != 0 {
            bail!("{}", out.describe());
        }
        let names = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|l| l.trim().to_owned())
            .filter(|l| !l.is_empty())
            .collect();
        Ok(names)
    }
}

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

/// The credentials the self-test sets after the reset (spec 0032 G6).
pub(crate) const PIN: &str = "654321";
const PUK: &str = "87654321";
const FACTORY_PIN: &str = "123456";
const FACTORY_PUK: &str = "12345678";

const OBJECT_COUNT: u8 = 20;
/// Above a library's 90 s bound on the turn (spec 0066 S3.11): a child may
/// wait for another program's device call before its own.
pub(crate) const CHILD_TIMEOUT: Duration = Duration::from_secs(120);

pub fn run(ctx: &mut Context, args: &SelfTestArgs) -> Result<()> {
    let serial = ctx.serial().to_owned();
    let version = ctx.firmware().to_owned();
    let family = ctx.family();
    let quiet = ctx.quiet;
    super::self_test_jobs::check_args(args)?;
    if args.on_store {
        return super::self_test_jobs::run_on_store(ctx, args);
    }
    let say = |line: &str| {
        if !quiet {
            eprintln!("{line}");
        }
    };

    // Confirmation prompt — flash the LED at 5 Hz while waiting for 'yes'.
    print_warning(family, &serial, &version, args.count);

    let _flash: Option<Box<dyn yb_core::piv::FlashHandle>> = if !args.no_flash {
        eprintln!("{family} LED is flashing to help you identify the correct device.");
        eprintln!();
        // Reuse the flash handle from the picker if available so the LED
        // continues without a gap; otherwise start a fresh flash.
        let existing = ctx.take_flash();
        if existing.is_some() {
            existing
        } else {
            Some(ctx.piv.start_flash(&ctx.reader, 100, 100))
        }
    } else {
        drop(ctx.take_flash()); // stop picker flash if --no-flash
        None
    };

    // An eToken is reset with its PUK, which yb can't check without
    // spending a try (spec 0054 S7): from YB_PUK, or the user confirms the
    // factory PUK; else stop before touching it.
    let etoken_puk = if ctx.family() == yb_core::piv::DeviceFamily::ETokenFusion {
        Some(etoken_puk()?)
    } else {
        None
    };

    eprint!("Type 'yes' to proceed: ");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    drop(_flash); // stop flashing once user responds
    if line.trim() != "yes" {
        eprintln!("Self-test cancelled.");
        std::process::exit(1);
    }
    eprintln!();

    // Every card operation below acts on the selected YubiKey only (G1).
    let (reader, piv) = (ctx.reader.as_str(), ctx.piv.as_ref());
    let executor = Executor {
        yb_bin: std::env::current_exe()?,
        serial: serial.clone(),
        piv,
        fixture: yb_core::fixture_path(),
        trace: None,
        pin: Zeroizing::new(PIN.to_owned()),
    };
    // NVM measurements need a real YubiKey's memory.
    let measure_nvm = executor.fixture.is_none();

    // Start from a reset, relying on no existing credential (G6), then set
    // up the configuration users run: own PIN and PUK, management key kept
    // on the YubiKey, unlocked by the PIN.
    say("Resetting the PIV application...");
    let credentials = match etoken_puk {
        Some(puk) => ResetCredentials {
            management_key: Some(ctx.management_key_for_write()?),
            puk: Some(puk),
        },
        None => ResetCredentials::default(),
    };
    let admin = admin_lock(ctx)?;
    piv.reset_piv(reader, &credentials)?;
    piv.change_reference(reader, PinRef::Pin, FACTORY_PIN, PIN)?;
    piv.change_reference(reader, PinRef::Puk, FACTORY_PUK, PUK)?;
    drop(admin);
    say(&format!("PIN set to {PIN}, PUK to {PUK}."));
    executor.run_checked(&["--quiet", "rotate-management-key"])?;
    say(&format!(
        "Management key kept on the {family}, unlocked by the PIN."
    ));

    let admin = admin_lock(ctx)?;
    let mgmt_key = read_printed_keys(reader, piv, PIN)?
        .current
        .ok_or_else(|| anyhow!("the management key is not kept on the {family}"))?;

    // A legacy store, made with yb-core: `yb format` makes stores of the
    // current mechanism only, which need a touch per write (spec 0058 S7).
    say(&format!("Formatting {family} (serial={serial})..."));
    let format_start = Instant::now();
    format_legacy_store(ctx, &mgmt_key)?;
    say(&format!(
        "Format complete ({:.1}s).",
        format_start.elapsed().as_secs_f64()
    ));
    say("");

    let measure = |when: &str| -> Result<Option<usize>> {
        // A token that reports its free memory (an eToken) is asked.
        if let Some(memory) = piv.memory(reader)? {
            say(&format!("Free memory {when}: {} bytes.", memory.free));
            say("");
            return Ok(Some(memory.free));
        }
        if !measure_nvm {
            return Ok(None);
        }
        say(&format!("Measuring free NVM {when}..."));
        let free = yb_core::nvm::measure_free_nvm(reader, &mgmt_key, !quiet)?;
        say(&format!("Free NVM {when}: {free} bytes."));
        say("");
        Ok(Some(free))
    };
    let free_after_format = measure("after format (baseline)")?;
    // The child processes below take their own locks.
    drop(admin);

    // Run operations.  The generator's capacity is the store's object count:
    // beyond it, stores are refused as full, and checked (G4).
    let capacity = Store::from_device(reader, piv)?.object_count as usize;
    let run_start = Instant::now();
    let mut stats = Stats::default();
    let mut completed = 0usize;
    let mut summary = Vec::new();
    if args.jobs > 1 {
        say(&format!(
            "Running {} operations in {} streams at once (seed={})...",
            args.count, args.jobs, args.seed
        ));
        let outcome = super::self_test_jobs::run(ctx, &executor, args, capacity)?;
        completed = outcome.stats.total();
        stats = outcome.stats;
        summary = outcome.summary;
    }
    let mut toy = ToyFilesystem::new();
    let mut gen = OperationGenerator::new(args.seed, capacity);
    let one_stream = if args.jobs > 1 { 0 } else { args.count };
    let ops = gen.generate(one_stream, 0.5);
    if one_stream > 0 {
        say(&format!(
            "Running {} operations (seed={})...",
            args.count, args.seed
        ));
    }
    say("");

    for (i, op) in ops.iter().enumerate() {
        let remaining = args.count - (i + 1);
        let desc = match op.op_type {
            OpType::Store => format!("STORE({})", op.name),
            OpType::Fetch => format!("FETCH({})", op.name),
            OpType::Remove => format!("REMOVE({})", op.name),
            OpType::List => "LIST".to_owned(),
        };
        if !quiet {
            eprint!(
                "[{:3}/{}, {:3} remaining]  {:30}... ",
                i + 1,
                args.count,
                remaining,
                desc
            );
            std::io::stderr().flush()?;
        }

        let result = run_op(&executor, &mut toy, op, reader, piv);
        let (ok, msg) = match result {
            Ok(Verdict::Pass) => (true, String::new()),
            Ok(Verdict::Full { needed, free }) => {
                if !quiet {
                    eprint!("FULL (needs {needed} object(s), {free} free) ");
                }
                (true, String::new())
            }
            Ok(Verdict::Mismatch(m)) => (false, format!("Op #{} {desc}: {m}", i + 1)),
            Err(e) => (false, format!("Op #{} {desc}: {e:#}", i + 1)),
        };

        stats.record(&op.op_type, ok, &msg);
        completed += 1;

        if ok {
            if !quiet {
                eprintln!("OK");
            }
        } else {
            if !quiet {
                eprintln!("FAIL");
            }
            eprintln!("  Error: {msg}");
            eprintln!();
            eprintln!(
                "Stopping at operation {}/{}.  State preserved.",
                i + 1,
                args.count
            );
            break;
        }
    }

    let duration = run_start.elapsed().as_secs_f64();

    // Clean up on success: remove every blob, measure the memory given
    // back, then reset the PIV application again.
    if stats.all_passed() && !args.no_cleanup {
        let admin = admin_lock(ctx)?;
        measure("after ops")?;
        drop(admin);
        say("Cleaning up...");
        for name in executor.list()? {
            executor.remove(&name)?;
        }
        say("Store emptied.");
        say("");
        let _admin = match admin_lock(ctx) {
            Ok(admin) => admin,
            Err(e) => {
                eprintln!("NOTE: {family} state preserved (PIN {PIN}, PUK {PUK}).");
                return Err(e);
            }
        };
        if let (Some(after), Some(baseline)) = (measure("after cleanup")?, free_after_format) {
            say(&format!(
                "NVM delta (cleanup − format): {:+} bytes.",
                after as isize - baseline as isize
            ));
            say("");
        }
        say("Resetting the PIV application...");
        let credentials = if piv.family(reader) == yb_core::piv::DeviceFamily::ETokenFusion {
            ResetCredentials {
                management_key: Some(mgmt_key.clone()),
                puk: Some(Zeroizing::new(PUK.to_owned())),
            }
        } else {
            ResetCredentials::default()
        };
        piv.reset_piv(reader, &credentials)?;
        if let Some(path) = &executor.fixture {
            piv.save_fixture(path)?;
        }
        say("PIV application reset to its factory state.");
    } else {
        eprintln!();
        eprintln!("NOTE: {family} state preserved (PIN {PIN}, PUK {PUK}).");
        eprintln!("      Run 'yb --serial {serial} fsck' or 'yb --serial {serial} ls' to inspect.");
    }

    // Report.
    eprintln!();
    print_report(
        &stats, &serial, &version, args, completed, duration, &summary,
    );

    if !stats.all_passed() {
        std::process::exit(1);
    }
    Ok(())
}

/// The outcome of one operation, compared with the model.
enum Verdict {
    Pass,
    /// `yb` reported the store full, and it was (G4).
    Full {
        needed: usize,
        free: usize,
    },
    /// `yb` and the model disagree.
    Mismatch(String),
}

/// Run one operation and compare its outcome with the model.  An error is
/// any outcome other than the expected ones (G3).
fn run_op(
    executor: &Executor,
    toy: &mut ToyFilesystem,
    op: &Operation,
    reader: &str,
    piv: &dyn PivBackend,
) -> Result<Verdict> {
    match op.op_type {
        OpType::Store => {
            if executor.store(&op.name, &op.payload, op.encrypted)? {
                toy.store(&op.name, op.payload.clone(), 0);
                return Ok(Verdict::Pass);
            }
            // "Store full" only if it was: checked against the store as
            // read here, with the same count as `yb store` (G4).
            let mut store = Store::from_device(reader, piv)?;
            store.sanitize();
            let needed = objects_for(&store, &op.name, op.payload.len(), op.encrypted);
            let free = store.free_count();
            if needed > free {
                Ok(Verdict::Full { needed, free })
            } else {
                Ok(Verdict::Mismatch(format!(
                    "yb reported the store full, but the blob needs {needed} object(s) \
                     and {free} are free"
                )))
            }
        }
        OpType::Fetch => {
            let got = executor.fetch(&op.name)?;
            let expected = toy.fetch(&op.name).map(|(p, _)| p.as_slice());
            if got.as_deref() == expected {
                return Ok(Verdict::Pass);
            }
            let size = |p: Option<&[u8]>| {
                p.map_or("not found".to_owned(), |p| format!("{} bytes", p.len()))
            };
            Ok(Verdict::Mismatch(format!(
                "expected {}, got {}",
                size(expected),
                size(got.as_deref())
            )))
        }
        OpType::Remove => {
            let removed = executor.remove(&op.name)?;
            let expected = toy.remove(&op.name);
            if removed == expected {
                return Ok(Verdict::Pass);
            }
            Ok(Verdict::Mismatch(format!(
                "expected removed={expected}, got removed={removed}"
            )))
        }
        OpType::List => {
            let mut actual = executor.list()?;
            let expected = toy.list();
            actual.sort();
            if actual == expected {
                return Ok(Verdict::Pass);
            }
            Ok(Verdict::Mismatch(format!(
                "expected {expected:?}, got {actual:?}"
            )))
        }
    }
}

fn print_warning(family: yb_core::piv::DeviceFamily, serial: &str, version: &str, count: usize) {
    let bar = "═".repeat(70);
    eprintln!("{bar}");
    eprintln!("WARNING: DESTRUCTIVE OPERATION");
    eprintln!("{bar}");
    eprintln!();
    eprintln!("{family} to test:");
    eprintln!("  Serial:  {serial}");
    eprintln!("  Version: {version}");
    eprintln!();
    eprintln!("This self-test will:");
    eprintln!("  1. RESET the {family}'s PIV application");
    eprintln!("  2. Set PIN {PIN}, PUK {PUK}, a management key kept on the");
    eprintln!("     {family}, and format a store");
    eprintln!("  3. Run {count} store/fetch/remove/list operations, stopping on");
    eprintln!("     the first error (the {family} is then left as it is)");
    eprintln!("  4. On success, reset the PIV application again");
    eprintln!();
    eprintln!("ALL PIV DATA WILL BE PERMANENTLY LOST: every key and certificate");
    eprintln!("(e.g. SSH or signing keys in slots 9a, 9c), not only yb's store.");
    eprintln!("OTP, FIDO2 and OATH are not affected.");
    eprintln!();
}

/// The use lock alone, around the self-test's own device work (spec 0066
/// S3.9.2): refused while a session, a mount or a data command uses the
/// key; never held while the child processes run.  None on a simulated
/// device unless a test asks, and on Windows.
fn admin_lock(ctx: &Context) -> Result<Option<yb_core::runtime::Use>> {
    #[cfg(unix)]
    if yb_core::runtime::real_locks() {
        let device = yb_core::runtime::device_name(ctx.family(), &ctx.device.serial);
        return Ok(Some(yb_core::runtime::Use::alone(&device)?));
    }
    let _ = ctx;
    Ok(None)
}

/// A legacy store of [`OBJECT_COUNT`] objects, with a new key in the
/// family's default slot (and its certificate on a YubiKey), as the legacy
/// `yb format --generate` makes it.
fn format_legacy_store(ctx: &Context, mgmt_key: &str) -> Result<()> {
    let (reader, piv) = (ctx.reader.as_str(), ctx.piv.as_ref());
    let profile = ctx.family().profile();
    let slot = profile.default_key_slot;
    if profile.writes_certificate {
        piv.generate_certificate(reader, slot, DEFAULT_SUBJECT, mgmt_key, Some(PIN))?;
    } else {
        piv.generate_key(reader, slot, Some(mgmt_key))?;
    }
    Store::format(reader, piv, OBJECT_COUNT, slot, mgmt_key)?;
    Ok(())
}

/// The PUK of an eToken, for its reset: `YB_PUK`, or the factory PUK once
/// the user confirms it, knowing that a wrong confirmation costs one of the
/// PUK's 5 tries (spec 0054 S7).
fn etoken_puk() -> Result<Zeroizing<String>> {
    if let Ok(puk) = std::env::var("YB_PUK") {
        return Ok(Zeroizing::new(puk));
    }
    eprintln!("Resetting an eToken needs its PUK.  yb can't tell whether it is still the");
    eprintln!("factory PUK ({FACTORY_PUK}) without trying it, and a wrong one costs one of");
    eprintln!("the PUK's 5 tries (set YB_PUK to give it instead).");
    eprint!("Is the PUK still {FACTORY_PUK}? Type 'yes' to confirm: ");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    if line.trim() != "yes" {
        anyhow::bail!("no PUK for the eToken's reset (set YB_PUK); nothing was changed");
    }
    Ok(Zeroizing::new(FACTORY_PUK.to_owned()))
}

pub(crate) fn print_report(
    stats: &Stats,
    serial: &str,
    version: &str,
    args: &SelfTestArgs,
    completed: usize,
    duration: f64,
    summary: &[String],
) {
    let bar = "═".repeat(70);
    eprintln!("{bar}");
    eprintln!("YB SELF-TEST REPORT");
    eprintln!("{bar}");
    eprintln!();
    eprintln!("Device:   serial={serial}  version={version}");
    eprintln!("Seed:     {}", args.seed);
    eprintln!("Count:    {} requested, {completed} completed", args.count);
    if args.jobs > 1 {
        eprintln!("Streams:  {}", args.jobs);
    }
    eprintln!("Duration: {duration:.1}s");
    eprintln!();
    eprintln!("Results:");
    let rows = [
        ("STORE", stats.store),
        ("FETCH", stats.fetch),
        ("REMOVE", stats.remove),
        ("LIST", stats.list),
    ];
    for (name, (total, passed)) in &rows {
        if *total > 0 {
            eprintln!(
                "  {name:<8} {total:3} ops   {passed:3} passed   {:3} failed",
                total - passed
            );
        }
    }
    let div = "─".repeat(42);
    eprintln!("  {div}");
    eprintln!(
        "  TOTAL    {:3} ops   {:3} passed   {:3} failed",
        stats.total(),
        stats.passed(),
        stats.total() - stats.passed()
    );
    for line in summary {
        eprintln!("  {line}");
    }
    eprintln!();
    if stats.all_passed() {
        eprintln!("Result: ALL TESTS PASSED");
    } else {
        eprintln!("Result: TESTS FAILED");
        if !stats.failures.is_empty() {
            eprintln!();
            eprintln!("Failed operations:");
            for (i, f) in stats.failures.iter().take(10).enumerate() {
                eprintln!("  {}. {f}", i + 1);
            }
            if stats.failures.len() > 10 {
                eprintln!("  ... and {} more", stats.failures.len() - 10);
            }
        }
    }
    eprintln!("{bar}");
}
