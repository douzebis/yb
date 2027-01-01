// SPDX-FileCopyrightText: 2025-2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

use anyhow::Result;
use clap::{CommandFactory, Parser};
use clap_complete::CompleteEnv;
use std::sync::{Arc, OnceLock};
use yb::cli;
use yb::{Cli, Commands};
use yb_core::{
    context::OutputOptions,
    errors::{render, RenderEnv},
    Context, ContextOptions, DeviceInfo, DevicePicker, PivBackend, Zeroizing,
};

/// Firmware of the selected security key, once known.  Only the report for
/// unexpected errors shows it (spec 0025 §2).
static FIRMWARE: OnceLock<String> = OnceLock::new();

/// The selected security key's family, once known: the eToken's wording
/// for a missed touch (spec 0063 S1).
static FAMILY: OnceLock<yb_core::piv::DeviceFamily> = OnceLock::new();

/// Signals during a touch request (spec 0063 S2): the first cancels it,
/// cleanly; a second one exits at once.  Elsewhere, the default action.
#[cfg(target_os = "linux")]
mod signals {
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Whether the selected security key is an eToken (the second signal's
    /// message), set once the device is opened.
    pub static ETOKEN: AtomicBool = AtomicBool::new(false);
    const MSG: &[u8] = b"\nyb: interrupted during a touch request\n";
    const MSG_ETOKEN: &[u8] =
        b"\nyb: interrupted during a touch request; the eToken may need a replug\n";

    /// Opt in, and register SIGINT, SIGTERM and SIGHUP, except a signal
    /// inherited as ignored (`nohup yb ...`).
    pub fn install() {
        yb_core::fido2::cancel_touch_on_signals();
        for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            if ignored(sig) {
                continue;
            }
            // SAFETY: the action only uses async-signal-safe calls (atomics,
            // write(2), _exit(2), and signal-hook's default emulation).
            let _ = unsafe { signal_hook::low_level::register(sig, move || handle(sig)) };
        }
    }

    fn ignored(sig: i32) -> bool {
        // SAFETY: queries the current disposition only.
        unsafe {
            let mut old: libc::sigaction = std::mem::zeroed();
            libc::sigaction(sig, std::ptr::null(), &mut old) == 0
                && old.sa_sigaction == libc::SIG_IGN
        }
    }

    fn handle(sig: i32) {
        if yb_core::fido2::cancel_touch_by_signal(sig) {
            return;
        }
        if yb_core::fido2::touch_pending() {
            // Already interrupted: the second signal.
            let msg = if ETOKEN.load(Ordering::Relaxed) {
                MSG_ETOKEN
            } else {
                MSG
            };
            // SAFETY: async-signal-safe calls on a static buffer.
            unsafe {
                libc::write(2, msg.as_ptr().cast(), msg.len());
                libc::_exit(128 + sig);
            }
        }
        let _ = signal_hook::low_level::emulate_default_handler(sig);
    }
}

fn main() {
    // Bash from the raw command line, no `COMP_WORDS` splitting (spec 0036).
    CompleteEnv::with_factory(Cli::command)
        .var("YB_COMPLETE")
        .shells(clap_complete_rawline::shells())
        .complete();

    let cli = Cli::parse();
    // yb mount has its own signal handling (spec 0062 S8).
    #[cfg(target_os = "linux")]
    if !matches!(cli.command, Commands::Mount(_)) {
        signals::install();
    }
    // A yb command waits for its turn without bound, with its notice
    // (spec 0066 S3.8); a script bounds it with `timeout`.
    yb_core::runtime::set_default_wait(yb_core::runtime::Wait::Unbounded);
    // Another program holding the YubiKey makes yb wait (spec 0048).
    if !cli.quiet {
        yb_core::piv::set_wait_notice(|| {
            eprintln!("yb: waiting for another program using the security key…");
        });
        yb_core::store::set_write_progress(write_progress_bar());
        // A locked-up eToken being recovered at discovery (spec 0064).
        yb_core::piv::set_recovery_notice(|text| eprintln!("yb: {text}"));
    }

    let result = run(cli);
    if let Err(e) = result {
        // The guided flow already said that nothing was changed.
        if e.downcast_ref::<cli::guided::Cancelled>().is_some() {
            std::process::exit(1);
        }
        // An interrupted touch request (spec 0063 S2); no FIDO2 on Windows.
        #[cfg(not(windows))]
        if e.chain().any(|c| {
            c.downcast_ref::<yb_core::fido2::TouchInterrupted>()
                .is_some()
        }) {
            eprintln!("interrupted: nothing was changed");
            std::process::exit(cli::util::exit_status(&e));
        }
        // A missed touch on an eToken (spec 0063 S1).
        if let Some(&family) = FAMILY.get() {
            let text = cli::text::error_text(family, &e);
            if text == cli::text::ETOKEN_NO_TOUCH {
                eprintln!("Error: {text}.");
                std::process::exit(cli::util::exit_status(&e));
            }
        }
        let env = RenderEnv {
            firmware: FIRMWARE.get().cloned(),
            yb_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
        };
        eprintln!("{}", render(&e, &env));
        std::process::exit(cli::util::exit_status(&e));
    }
}

fn run(cli: Cli) -> Result<()> {
    // Commands that bypass Context construction.
    if let Commands::ListReaders(args) = cli.command {
        return cli::list_readers::run(&args);
    }
    if let Commands::Select(args) = cli.command {
        return cli::select::run(&args);
    }

    // Removed in 0.7, as 0.5 and 0.6 announced: a secret on the command line
    // is visible to other users.  Refused, naming the replacement.
    if cli.pin_removed.is_some() {
        anyhow::bail!(
            "--pin was removed in yb 0.7 (a PIN on the command line is visible to other users): \
             use YB_PIN, --pin-stdin, or the prompt"
        );
    }
    if cli.key_removed.is_some() {
        anyhow::bail!(
            "--key was removed in yb 0.7 (a key on the command line is visible to other users): \
             use YB_MANAGEMENT_KEY, or keep the key on the security key (yb rotate-management-key)"
        );
    }

    let (pin, pin_fn) = make_pin_resolver(cli.pin_stdin)?;
    let management_key = resolve_management_key();
    let device_picker = make_device_picker();

    let ctx = Context::new(
        ContextOptions {
            serial: cli.serial,
            reader: cli.reader,
            management_key,
            pin,
            allow_defaults: cli.allow_defaults,
        },
        pin_fn,
        device_picker,
        OutputOptions {
            debug: cli.debug,
            quiet: cli.quiet,
        },
    )?;

    let _ = FIRMWARE.set(ctx.firmware().to_owned());
    let _ = FAMILY.set(ctx.family());
    #[cfg(target_os = "linux")]
    signals::ETOKEN.store(
        ctx.family() == yb_core::piv::DeviceFamily::ETokenFusion,
        std::sync::atomic::Ordering::Relaxed,
    );

    // Before any card command: the guard is process-wide (spec 0054 S4).
    yb_core::piv::family::etoken::set_allow_low_management_key_attempts(
        cli.allow_low_management_key_attempts,
    );
    let mut ctx = ctx;
    // Post-quantum stores (spec 0028): the FIDO2 PIN's own prompt, the
    // touch message, the attempts flag.
    // One PIN for PIV and FIDO2 (spec 0059): the prompt says "PIN:"; with
    // --separate-pins, it is the FIDO2 PIN.
    ctx.fido2_pin_fn = Box::new(|| {
        if atty::is(atty::Stream::Stderr) {
            // A cancel (Ctrl-C) stops the command with its own message.
            let p = yb::cli::secret::read_secret("PIN: ")?;
            if !p.is_empty() {
                return Ok(Some(p.to_string()));
            }
        }
        Ok(None)
    });
    if !cli.quiet {
        let family = ctx.family();
        // One wording per family, in every command (spec 0059 S3).
        ctx.on_touch = Box::new(move || {
            if let Some(hint) = cli::text::touch_hint_once(family) {
                eprintln!("{hint}");
            }
            eprintln!("{}", cli::text::touch_prompt(family, None))
        });
    }
    ctx.allow_low_pin_attempts = cli.allow_low_pin_attempts;
    #[cfg(unix)]
    let _use = mount_guard(&ctx, &cli.command)?;
    let result = match cli.command {
        // Bare `yb format` from a terminal is guided (spec 0023 §3).
        Commands::Format(args)
            if args.has_no_format_flags()
                && atty::is(atty::Stream::Stdin)
                && atty::is(atty::Stream::Stderr) =>
        {
            cli::guided::run_with(
                &mut ctx,
                &mut cli::guided::TtyPrompter,
                &args.guided_options(),
            )
        }
        Commands::Format(args) => cli::format::run(&ctx, &args),
        Commands::Store(args) => cli::store::run(&ctx, &args),
        Commands::Fetch(args) => cli::fetch::run(&ctx, &args),
        Commands::List(args) => cli::list::run(&ctx, &args),
        Commands::Remove(args) => cli::remove::run(&ctx, &args),
        Commands::Fsck(args) => cli::fsck::run(&ctx, &args),
        Commands::RotateManagementKey(args) => rotate_management_key(&mut ctx, &args),
        Commands::ManagementKey(args) => cli::management_key::run(&ctx, &args),
        #[cfg(target_os = "linux")]
        Commands::Mount(args) => cli::mount::run(&ctx, &args),
        Commands::ListReaders(_) | Commands::Select(_) => unreachable!("handled above"),
        #[cfg(feature = "self-test")]
        Commands::SelfTest(args) => cli::self_test::run(&mut ctx, &args),
    };

    // On Unix the simulated device saves its file at each release of its
    // card lock, which several processes share (spec 0066 S3.11).
    #[cfg(not(unix))]
    if let Some(path) = yb_core::fixture_path() {
        ctx.piv.save_fixture(&path)?;
    }

    result
}

/// Spec 0062 S4b, S8a: count this command's writes in the device's change
/// counter (not on a simulated device), and refuse the commands that would
/// destroy the store or change the management key under a running
/// `yb mount`, before anything is sent to the key.  Then the use lock
/// (spec 0066 S3.9.2), held for the command's life: alone for the admin
/// commands, which refuse while a session, a mount or a data command uses
/// the key; shared for the data commands and `yb fsck`, which refuse while
/// admin runs.  The mount takes its own, and so does `yb ls` (its session); `yb self-test` holds it only
/// around its own device work.
#[cfg(unix)]
fn mount_guard(ctx: &Context, command: &Commands) -> Result<Option<yb_core::runtime::Use>> {
    use yb_core::runtime;
    let serial = &ctx.device.serial;
    if yb_core::fixture_path().is_none() {
        runtime::register_device(&ctx.reader, ctx.family(), serial);
    }
    let refused = match command {
        Commands::Format(_) | Commands::RotateManagementKey(_) | Commands::ManagementKey(_) => true,
        #[cfg(feature = "self-test")]
        Commands::SelfTest(_) => true,
        _ => false,
    };
    if refused {
        // No serial in the message (invariant 0011).
        if let Some(m) = runtime::mounted(&runtime::device_name(ctx.family(), serial)) {
            anyhow::bail!(
                "this {} is mounted at {} (yb mount, process {}): unmount it first",
                cli::text::short_name(ctx.family()),
                m.mount_point,
                m.pid
            );
        }
    }
    if !runtime::real_locks() {
        return Ok(None);
    }
    let device = runtime::device_name(ctx.family(), serial);
    Ok(match command {
        Commands::Format(_) | Commands::RotateManagementKey(_) | Commands::ManagementKey(_) => {
            Some(runtime::Use::alone(&device)?)
        }
        Commands::Fetch(_) | Commands::Store(_) | Commands::Remove(_) | Commands::Fsck(_) => {
            Some(runtime::Use::shared(&device)?)
        }
        _ => None,
    })
}

/// The progress bar of store writes (yb-core only reports the progress).
fn write_progress_bar() -> impl Fn(yb_core::store::WriteProgress) + Send + Sync {
    use indicatif::{ProgressBar, ProgressStyle};
    use yb_core::store::WriteProgress;
    let bar = std::sync::Mutex::new(None::<ProgressBar>);
    move |progress| {
        let Ok(mut bar) = bar.lock() else {
            return;
        };
        match progress {
            WriteProgress::Start(objects) => {
                let new = ProgressBar::new(objects as u64);
                if let Ok(style) =
                    ProgressStyle::with_template("Writing objects: [{bar:30}] {pos}/{len}")
                {
                    new.set_style(style.progress_chars("=>-"));
                }
                *bar = Some(new);
            }
            WriteProgress::Wrote(written) => {
                if let Some(bar) = bar.as_ref() {
                    bar.set_position(written as u64);
                }
            }
            WriteProgress::End => {
                if let Some(bar) = bar.take() {
                    bar.finish_and_clear();
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Device picker
// ---------------------------------------------------------------------------

fn make_device_picker() -> DevicePicker {
    if atty::is(atty::Stream::Stderr) {
        Box::new(|piv: &Arc<dyn PivBackend>, devices: &[DeviceInfo]| {
            cli::picker::run_picker(piv, devices)
        })
    } else {
        Box::new(|_piv: &Arc<dyn PivBackend>, devices: &[DeviceInfo]| {
            eprintln!("Multiple security keys found. Use --serial to select one:");
            for d in devices {
                eprintln!(
                    "  {} serial={} version={} reader={}",
                    d.family, d.serial, d.version, d.reader
                );
            }
            anyhow::bail!("ambiguous device selection — use --serial or --reader")
        })
    }
}

// ---------------------------------------------------------------------------
// PIN / key resolution
// ---------------------------------------------------------------------------

type PinFn = Box<dyn Fn() -> Result<Option<String>> + Send>;

fn make_pin_resolver(pin_stdin: bool) -> Result<(Option<String>, PinFn)> {
    if pin_stdin {
        // Spec 0037: the PIN is the first line of standard input, read
        // here, before any command runs; a payload read from standard
        // input (`yb store`) is everything after it, byte for byte.  Both
        // reads go through the process's one shared stdin buffer.
        use std::io::BufRead as _;
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        let pin = line
            .trim_end_matches('\n')
            .trim_end_matches('\r')
            .to_owned();
        return Ok((Some(pin), Box::new(|| Ok(None))));
    }

    if let Ok(v) = std::env::var("YB_PIN") {
        if !v.is_empty() {
            return Ok((Some(v), Box::new(|| Ok(None))));
        }
    }

    Ok((
        None,
        Box::new(|| {
            if atty::is(atty::Stream::Stderr) {
                match yb::cli::secret::read_secret("PIV PIN: ") {
                    Ok(p) if !p.is_empty() => return Ok(Some(p.to_string())),
                    Ok(_) => {}
                    Err(_) => {}
                }
            }
            Ok(None)
        }),
    ))
}

/// The management key from `YB_MANAGEMENT_KEY`, held in zeroizing memory
/// from here on (spec 0034 G1).
fn resolve_management_key() -> Option<Zeroizing<String>> {
    let v = Zeroizing::new(std::env::var("YB_MANAGEMENT_KEY").ok()?);
    (!v.is_empty()).then_some(v)
}

/// `yb rotate-management-key`: in a terminal, a key yb can't find is
/// asked for, Enter for the factory key (spec 0055 S10), instead of
/// stopping at "set YB_MANAGEMENT_KEY".
fn rotate_management_key(
    ctx: &mut Context,
    args: &cli::rotate_management_key::RotateManagementKeyArgs,
) -> anyhow::Result<()> {
    if atty::is(atty::Stream::Stdin) && atty::is(atty::Stream::Stderr) {
        if let Err(e) = ctx.management_key_for_write() {
            if !cli::wizard::is_key_not_found(&e) {
                return Err(e);
            }
            ctx.enforce_default_policy(yb_core::policy::SecretOp::RotateManagementKey)?;
            cli::wizard::management_key(ctx, &mut cli::guided::TtyPrompter)?;
        }
    }
    cli::rotate_management_key::run(ctx, args)
}
