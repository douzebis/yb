// SPDX-FileCopyrightText: 2026, 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Guided `yb format` (spec 0023 §4–§6, spec 0059): name the security key
//! and its store, ask the few questions that matter, when they matter,
//! show the plan in one sentence, confirm, run it, and close with one
//! message.
//!
//! It makes a store (not a legacy one, [`crate::cli::format_pq`]);
//! on Windows, a legacy store (spec 0058), with the flow defined here,
//! [`run_legacy`], which every system compiles and tests.
//!
//! Nothing is written before the final confirmation.  Prompts go through
//! a [`Prompter`], so that tests can drive the flow without a terminal.

use anyhow::{Context as _, Result};
use std::fmt;
use std::io::{BufRead as _, Write as _};
use yb_core::auxiliaries::{ProtectionMode, DEFAULT_PUK};
// For the store's guided format, which isn't built on Windows (format_pq).
#[cfg(not(windows))]
use yb_core::auxiliaries::{
    enable_pin_protected_management_key, keep_management_key_on_device, KeySwitch,
};
use yb_core::piv::DeviceFamily;
#[cfg(not(windows))]
use yb_core::Zeroizing;
use yb_core::{
    errors::{render, CardError, RenderEnv, YbError},
    list_blobs,
    report::{CardReport, SlotCertificate, StorePresence},
    store::constants::DEFAULT_SUBJECT,
    Context, MgmtAlgo, PinRef, SlotKeyCheck,
};

use crate::cli::format::{
    apply, EraseStep, FormatPlan, KeyChoice, ManagementStep, Prepared, Settings, SlotStep,
};
use crate::cli::new_key::KeyRules;
#[cfg(not(windows))]
use crate::cli::text::sac_detected;
use crate::cli::text::{short_name, terminal_width, wrap, MAX_WIDTH};
use crate::cli::util::quote_name;
use crate::cli::wizard::{self, KeyAnswer, NewKey, PinKind, Status};

/// The context of an error that stopped the flow before any change.
pub(crate) fn nothing_changed(family: DeviceFamily) -> String {
    format!("nothing was changed on the {family}")
}

/// Terminal I/O for the guided flow.
pub trait Prompter {
    /// Show text to the user (on stderr for a terminal).
    fn say(&mut self, text: &str);
    /// Ask a question; the answer is echoed.  Fails when input is closed.
    fn ask(&mut self, prompt: &str) -> Result<String>;
    /// Ask for a secret; the answer is not echoed.
    fn ask_secret(&mut self, prompt: &str) -> Result<String>;
    /// The width prose is wrapped to, at most 80 columns (spec 0059 S2).
    fn width(&self) -> usize {
        terminal_width()
    }
    /// Show lines from a callback while the flow waits on the device (the
    /// touch prompts), in order with [`Prompter::say`].
    fn line_writer(&mut self) -> Box<dyn Fn(&str) + Send> {
        Box::new(|line| eprintln!("{line}"))
    }
}

/// The real terminal: prompts on stderr, answers from stdin.
pub struct TtyPrompter;

impl Prompter for TtyPrompter {
    fn say(&mut self, text: &str) {
        eprintln!("{text}");
    }

    fn ask(&mut self, prompt: &str) -> Result<String> {
        eprint!("{prompt}");
        std::io::stderr().flush()?;
        let mut line = String::new();
        if std::io::stdin().lock().read_line(&mut line)? == 0 {
            anyhow::bail!("no answer (input closed)");
        }
        Ok(line.trim_end_matches(['\n', '\r']).to_owned())
    }

    fn ask_secret(&mut self, prompt: &str) -> Result<String> {
        Ok(crate::cli::secret::read_secret(prompt)?.to_string())
    }
}

/// A section of the flow: a blank line before its first text, none when
/// it says nothing (a key yb keeps is used silently).
pub(crate) struct Section<'a> {
    p: &'a mut dyn Prompter,
    started: bool,
}

impl<'a> Section<'a> {
    pub fn new(p: &'a mut dyn Prompter) -> Self {
        Self { p, started: false }
    }

    fn start(&mut self) {
        if !self.started {
            self.started = true;
            self.p.say("");
        }
    }
}

impl Prompter for Section<'_> {
    fn say(&mut self, text: &str) {
        self.start();
        self.p.say(text);
    }
    fn ask(&mut self, prompt: &str) -> Result<String> {
        self.start();
        self.p.ask(prompt)
    }
    fn ask_secret(&mut self, prompt: &str) -> Result<String> {
        self.start();
        self.p.ask_secret(prompt)
    }
    fn width(&self) -> usize {
        self.p.width()
    }
    fn line_writer(&mut self) -> Box<dyn Fn(&str) + Send> {
        self.p.line_writer()
    }
}

/// Prose, wrapped to the prompter's width (spec 0059 S2).  Prompts are
/// never wrapped.
pub(crate) fn tell(p: &mut dyn Prompter, text: &str) {
    let width = p.width().min(MAX_WIDTH);
    p.say(&wrap(text, width));
}

/// What the user chose on the command line for the guided format.
#[derive(Debug, Clone, Default)]
pub struct GuidedOptions {
    /// `--allow-factory-credentials` (or the global `--allow-defaults`):
    /// keep a factory PIN or PUK instead of requiring a change.
    pub allow_factory: bool,
    /// `--separate-pins`: keep different PIV and FIDO2 PINs.
    pub separate_pins: bool,
    /// `--management-key-algorithm` (spec 0060 S3).
    pub algorithm: Option<MgmtAlgo>,
}

/// The user declined, or answered in a way that stops the flow.  The flow
/// has already said that nothing was changed; `main` exits 1 without
/// another message.
#[derive(Debug)]
pub struct Cancelled;

impl fmt::Display for Cancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("cancelled; nothing was changed on the security key")
    }
}

impl std::error::Error for Cancelled {}

fn cancel(p: &mut dyn Prompter, family: DeviceFamily) -> anyhow::Error {
    p.say(&format!("Nothing was changed on the {family}."));
    Cancelled.into()
}

/// Run the guided format with the default options.
pub fn run(ctx: &mut Context, p: &mut dyn Prompter) -> Result<()> {
    run_with(ctx, p, &GuidedOptions::default())
}

/// Run the guided format: a store (not a legacy one); on Windows, a
/// legacy store, after a warning (spec 0058).
pub fn run_with(ctx: &mut Context, p: &mut dyn Prompter, opts: &GuidedOptions) -> Result<()> {
    let opts = effective(ctx, opts);
    #[cfg(not(windows))]
    {
        crate::cli::format_pq::run_guided(ctx, p, &opts)
    }
    #[cfg(windows)]
    {
        p.say(crate::cli::format::LEGACY_FORMAT_WARNING);
        run_legacy_with(ctx, p, &opts)
    }
}

/// The options, with the global `--allow-defaults` counted as
/// `--allow-factory-credentials`.
fn effective(ctx: &Context, opts: &GuidedOptions) -> GuidedOptions {
    GuidedOptions {
        allow_factory: opts.allow_factory || ctx.allow_defaults,
        ..opts.clone()
    }
}

// ---------------------------------------------------------------------------
// What every guided format shares (spec 0059 S1, S2)
// ---------------------------------------------------------------------------

/// The status block under the first line (spec 0059 S2): what the device
/// tells without a try.  A YubiKey reports whether its PIN, PUK and
/// management key are the factory ones; an eToken doesn't, so only its
/// management key's algorithm is shown.  `fido2_pin`: whether a FIDO2 PIN
/// is set (`None` for a legacy store, which doesn't use FIDO2).
pub(crate) fn status_block(ctx: &Context, report: &CardReport, fido2_pin: Option<bool>) -> String {
    const WARN: &str = "\u{26A0}";
    const OK: &str = "\u{2714}";
    let line = |label: &str, text: String| format!("  {label:<17}{text}");
    let factory = |factory: bool| {
        if factory {
            format!("{WARN} factory default")
        } else {
            format!("{OK} set")
        }
    };
    let mut lines = Vec::new();
    for (label, which) in [("PIV PIN", PinRef::Pin), ("PUK", PinRef::Puk)] {
        if let Some(f) = Status::of(report, which).factory {
            lines.push(line(label, factory(f)));
        }
    }
    let algo = ctx
        .piv
        .management_key_algorithm(&ctx.reader)
        .map(|a| a.name().to_owned())
        .unwrap_or_else(|_| "unknown algorithm".to_owned());
    let key = if ctx.protection == ProtectionMode::Standard {
        format!("{OK} kept by yb ({algo})")
    } else {
        match ctx.piv.credential_status(&ctx.reader).mgmt.is_default {
            Some(f) => format!("{} ({algo})", factory(f)),
            None => algo,
        }
    };
    lines.push(line("Management key", key));
    if let Some(set) = fido2_pin {
        lines.push(line(
            "FIDO2 PIN",
            if set {
                format!("{OK} set")
            } else {
                format!("{WARN} not set")
            },
        ));
    }
    lines.join("\n")
}

/// The first line (spec 0059 S2): the device and its store.
pub(crate) fn header(ctx: &Context, store: &StorePresence) -> String {
    let what = match store {
        StorePresence::None => "no yb store yet".to_owned(),
        StorePresence::Unreadable(_) => "a store yb can't read".to_owned(),
        StorePresence::Present(store) => {
            let legacy = if store.kind.is_post_quantum() {
                ""
            } else {
                "legacy "
            };
            let names: Vec<String> = list_blobs(store)
                .into_iter()
                .map(|b| quote_name(&b.name))
                .collect();
            match names.len() {
                0 => format!("an empty {legacy}yb store"),
                1 => format!("a {legacy}yb store with 1 blob ({})", names[0]),
                n => format!("a {legacy}yb store with {n} blobs ({})", names.join(", ")),
            }
        }
    };
    format!(
        "{} {} (firmware {}): {what}.",
        ctx.family(),
        ctx.serial(),
        ctx.firmware()
    )
}

/// The PIV credentials the flow collected and checked, before anything
/// changes.
pub(crate) struct Credentials {
    /// The PIV PIN the device has now, verified.
    pub pin: String,
    /// The PIN to set (PIV, and FIDO2 with one PIN).
    pub new_pin: Option<String>,
    /// The PUK to set; the current one is the factory PUK (a YubiKey that
    /// reports it).
    pub new_puk: Option<String>,
    /// Factory values kept (`--allow-factory-credentials`): "PIN", "PUK".
    pub kept_factory: Vec<&'static str>,
}

impl Credentials {
    /// Change the PIN, then the PUK, as planned; returns the steps done,
    /// for failure messages.  The new PIN becomes the context's.
    pub fn apply(&mut self, ctx: &mut Context, p: &mut dyn Prompter) -> Result<Vec<String>> {
        let family = ctx.family();
        let mut done = Vec::new();
        if let Some(new) = self.new_pin.clone() {
            let new = change_credential(ctx, PinRef::Pin, &self.pin, new, p)
                .with_context(|| nothing_changed(family))?;
            ctx.set_pin(&new);
            // The value set, which a complexity rejection may have changed.
            self.new_pin = Some(new);
            done.push("changing the PIV PIN".to_owned());
        }
        if let Some(new) = self.new_puk.clone() {
            change_credential(ctx, PinRef::Puk, DEFAULT_PUK, new, p).with_context(|| {
                if done.is_empty() {
                    nothing_changed(family)
                } else {
                    "yb format stopped while changing the PUK; the PIV PIN has already been \
                     changed"
                        .to_owned()
                }
            })?;
            done.push("changing the PUK".to_owned());
        }
        ctx.refresh_defaults();
        Ok(done)
    }

    /// The PIV PIN once the plan has run.
    pub fn final_pin(&self) -> &str {
        self.new_pin.as_deref().unwrap_or(&self.pin)
    }
}

/// The PIV PIN (spec 0059 S1), and whether it must change: a factory PIN
/// is refused unless kept on purpose.  The new PIN is asked by the caller,
/// after the management key and the FIDO2 PIN (S2).
pub(crate) fn ask_piv_pin(
    ctx: &Context,
    report: &CardReport,
    p: &mut dyn Prompter,
    opts: &GuidedOptions,
) -> Result<(Credentials, bool)> {
    let pin = wizard::piv_pin(ctx, report, p)?;
    let mut kept_factory = Vec::new();
    // A factory PIN leads to the new-PIN step (spec 0059 S1); the status
    // block already said so where the device reports it.
    let must_change = if !pin.factory {
        false
    } else if opts.allow_factory {
        kept_factory.push("PIN");
        false
    } else {
        true
    };
    Ok((
        Credentials {
            pin: pin.pin,
            new_pin: None,
            new_puk: None,
            kept_factory,
        },
        must_change,
    ))
}

/// What the eToken's PUK gets instead of a question (spec 0059 S1).
pub(crate) const ETOKEN_PUK_WARNING: &str = "\u{26A0} Make sure the PUK isn't the factory one \
     (12345678): anyone who knows it can reset your PIN.";

/// The PUK (spec 0059 S1): on a YubiKey that reports the factory PUK, a
/// new one; nothing otherwise.  On an eToken, never asked: a warning.
pub(crate) fn ask_puk(
    ctx: &Context,
    report: &CardReport,
    p: &mut dyn Prompter,
    opts: &GuidedOptions,
    credentials: &mut Credentials,
) -> Result<()> {
    if ctx.family() == DeviceFamily::ETokenFusion {
        tell(p, ETOKEN_PUK_WARNING);
        return Ok(());
    }
    let status = Status::of(report, PinRef::Puk);
    if status.factory != Some(true) || status.tries.is_some_and(|(left, _)| left == 0) {
        return Ok(());
    }
    if opts.allow_factory {
        credentials.kept_factory.push("PUK");
        return Ok(());
    }
    credentials.new_puk = Some(wizard::new_puk(p)?);
    Ok(())
}

/// What happens to the management key: it always ends up kept on the
/// device, PIN-protected (spec 0059 S1).
pub(crate) struct KeyPlan {
    pub current: KeyAnswer,
    /// The new key, when it changes.
    pub change: Option<NewKey>,
}

impl KeyPlan {
    /// The key and algorithm the store uses once the plan has run.
    #[cfg(not(windows))]
    pub fn final_key(&self, ctx: &Context) -> Result<(Zeroizing<String>, MgmtAlgo)> {
        Ok(match &self.change {
            Some(new) => (new.key.clone(), new.algo),
            None => (
                self.current.key.clone(),
                ctx.piv.management_key_algorithm(&ctx.reader)?,
            ),
        })
    }

    /// The plan's words for it (spec 0059 S2).
    #[cfg(not(windows))]
    pub fn plan_item(&self) -> String {
        match &self.change {
            Some(new) => format!(
                // A no-break space keeps the parenthesis on one line.
                "change the management key ({},\u{a0}{})",
                new.algo.name(),
                if new.random { "automatic" } else { "yours" }
            ),
            None => "keep the management key".to_owned(),
        }
    }
}

/// The management key's choice (spec 0059 S1), once the current key is
/// known: keep it (not offered for the factory key), set the user's own,
/// or automatic (Enter: random, the strongest algorithm the device
/// supports, spec 0060).  Then one line: the key is kept on the device.
pub(crate) fn choose_management_key(
    ctx: &Context,
    p: &mut dyn Prompter,
    rules: &KeyRules,
    current: KeyAnswer,
) -> Result<KeyPlan> {
    let change = wizard::new_management_key(p, rules, !current.factory)?;
    tell(
        p,
        &format!(
            "It is kept on the {}, unlocked by your PIN: you won't type it.",
            short_name(ctx.family())
        ),
    );
    Ok(KeyPlan { current, change })
}

/// Carry out the management key's part of the plan: a new key, or the
/// current one, kept on the device PIN-protected.  The SAC note comes
/// first, only where SAC runs (spec 0059 S2).
#[cfg(not(windows))]
pub(crate) fn apply_management_key(
    ctx: &Context,
    p: &mut dyn Prompter,
    plan: &KeyPlan,
) -> Result<()> {
    let (reader, piv) = (ctx.reader.as_str(), ctx.piv.as_ref());
    let clearing_legacy_flag = ctx.protection == ProtectionMode::LegacyOrPukBlocked;
    match &plan.change {
        Some(new) => {
            say_sac_note(ctx, p);
            let old_key_in_printed = plan.current.kept || ctx.management_key_in_printed()?;
            enable_pin_protected_management_key(
                reader,
                piv,
                &KeySwitch {
                    old_key: &plan.current.key,
                    old_key_in_printed,
                    new_key: &new.key,
                    algo: new.algo,
                    clearing_legacy_flag,
                },
            )
        }
        None if plan.current.kept => {
            ctx.complete_pending_repairs();
            Ok(())
        }
        None => keep_management_key_on_device(reader, piv, &plan.current.key, clearing_legacy_flag),
    }
}

/// Before an eToken's management key changes, where SafeNet Authentication
/// Client runs (spec 0054 S2b, spec 0059 S2): one of its tools still
/// logged in with the old key would spend a try.
#[cfg(not(windows))]
fn say_sac_note(ctx: &Context, p: &mut dyn Prompter) {
    if ctx.family() == DeviceFamily::ETokenFusion && !ctx.quiet && sac_detected() {
        tell(
            p,
            "Note: close SafeNet Authentication Client's tools first: one still logged in with \
             the old management key would spend one of the token's 16 tries.",
        );
    }
}

/// "Ready to: a, b, and c." (spec 0059 S2: the plan is one sentence).
#[cfg(not(windows))]
pub(crate) fn plan_sentence(items: &[String]) -> String {
    let list = match items {
        [] => String::new(),
        [one] => one.clone(),
        [a, b] => format!("{a} and {b}"),
        [rest @ .., last] => format!("{}, and {last}", rest.join(", ")),
    };
    format!("Ready to: {list}.")
}

/// "set the PIN and the PUK".
#[cfg(not(windows))]
pub(crate) fn credentials_item(credentials: &Credentials) -> Option<String> {
    match (credentials.new_pin.is_some(), credentials.new_puk.is_some()) {
        (true, true) => Some("set the PIN and the PUK".to_owned()),
        (true, false) => Some("set the PIN".to_owned()),
        (false, true) => Some("set the PUK".to_owned()),
        (false, false) => None,
    }
}

/// "keep the factory PIN and PUK (--allow-factory-credentials)".
#[cfg(not(windows))]
pub(crate) fn kept_factory_item(credentials: &Credentials) -> Option<String> {
    (!credentials.kept_factory.is_empty()).then(|| {
        format!(
            "keep the factory {} (--allow-factory-credentials)",
            credentials.kept_factory.join(" and ")
        )
    })
}

/// "PIN, PUK and management key changed." after the changes, or `None`.
#[cfg(not(windows))]
pub(crate) fn changed_line(changed: &[&str]) -> Option<String> {
    let list = match changed {
        [] => return None,
        [one] => (*one).to_owned(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    };
    let mut text = format!("{list} changed.");
    if let Some(first) = text.get_mut(0..1) {
        first.make_ascii_uppercase();
    }
    Some(text)
}

/// The one closing message (spec 0059 S2): what protects the store, that
/// losing that PIN or resetting the device loses it for good, and on an
/// a reminder of any factory value kept.
pub(crate) fn closing(
    ctx: &Context,
    p: &mut dyn Prompter,
    separate_pins: bool,
    kept_factory: &[&str],
) {
    let short = short_name(ctx.family());
    p.say(&format!(
        "Done: a yb store on {} {}.",
        ctx.family(),
        ctx.serial()
    ));
    let pin = if separate_pins { "FIDO2 PIN" } else { "PIN" };
    tell(
        p,
        &format!(
            "Your {pin} protects it.  If the {pin} is lost or blocked, or the {short} is reset, \
             the store is lost for good: there is no recovery.  Back up your secrets."
        ),
    );
    if !kept_factory.is_empty() {
        tell(
            p,
            &format!(
                "You kept the factory {}: factory values are the same on every device and \
                 published.  Change them soon.",
                kept_factory.join(" and ")
            ),
        );
    }
}

// ---------------------------------------------------------------------------
// The guided legacy format (Windows, spec 0058 S3)
// ---------------------------------------------------------------------------

/// The guided legacy format with the default options.
pub fn run_legacy(ctx: &mut Context, p: &mut dyn Prompter) -> Result<()> {
    run_legacy_with(ctx, p, &GuidedOptions::default())
}

/// The guided legacy format: what `yb format` runs on Windows (spec 0058
/// S3), without its warning.  Its own questions (the store's key) and plan
/// (a list); the credentials and the management key as every guided
/// format (spec 0059 S1).
pub fn run_legacy_with(
    ctx: &mut Context,
    p: &mut dyn Prompter,
    opts: &GuidedOptions,
) -> Result<()> {
    let opts = &effective(ctx, opts);
    let family = ctx.family();
    let slot = ctx.family().profile().default_key_slot;
    let store = StorePresence::probe(&ctx.reader, ctx.piv.as_ref());
    let report = CardReport::build(ctx, slot);
    p.say(&header(ctx, &store));
    p.say(&status_block(ctx, &report, None));
    stop_if_blocked(ctx, &report).with_context(|| nothing_changed(family))?;
    let rules =
        KeyRules::for_device(ctx, opts.algorithm).with_context(|| nothing_changed(family))?;

    // The credentials (spec 0059 S1): the current values, then new ones.
    let (mut credentials, slot_key, key_plan) = {
        let mut section = Section::new(p);
        let (mut credentials, must_change) = ask_piv_pin(ctx, &report, &mut section, opts)?;
        let current_key = wizard::management_key(ctx, &mut section)?;
        if must_change {
            tell(&mut section, "yb requires you to change the PIV PIN.");
            credentials.new_pin = Some(wizard::new_pin(&mut section, family, PinKind::Piv)?);
        }
        ask_puk(ctx, &report, &mut section, opts, &mut credentials)?;

        // The store's key.
        let mut section = Section::new(p);
        let slot_key = ask_slot_key(ctx, &report, &store, &mut section)?;

        // The management key.
        let key_plan = choose_management_key(ctx, &mut section, &rules, current_key)?;
        (credentials, slot_key, key_plan)
    };
    let current_algo = ctx
        .piv
        .management_key_algorithm(&ctx.reader)
        .with_context(|| nothing_changed(family))?;
    let mut prepared = Prepared {
        management_key: key_plan.current.key.clone(),
        management_key_in_printed: key_plan.current.kept,
        already_protected: key_plan.current.kept && key_plan.change.is_none(),
        pin: credentials.pin.clone(),
    };
    let key_choice = match &key_plan.change {
        Some(new) => KeyChoice::Given {
            key: new.key.clone(),
            algo: new.algo,
            random: new.random,
        },
        None => KeyChoice::StoreCurrent,
    };
    let management = match (&key_plan.change, key_plan.current.kept) {
        (Some(new), _) if new.random => ManagementStep::Protect(new.algo),
        (Some(new), _) => ManagementStep::ProtectGiven(new.algo),
        (None, true) => ManagementStep::KeepProtected(current_algo),
        (None, false) => ManagementStep::StoreCurrent(current_algo),
    };

    // The store's size: the device's maximum (spec 0055 S7).
    let object_count = ctx.family().profile().store.legacy_max;
    let settings = Settings {
        object_count,
        slot,
        generate: slot_key != SlotStep::Keep,
        subject: DEFAULT_SUBJECT.to_owned(),
        protect: true,
        key: key_choice,
    };
    let plan = FormatPlan {
        family: ctx.family(),
        serial: ctx.serial().to_owned(),
        change_pin: credentials.new_pin.is_some(),
        change_puk: credentials.new_puk.is_some(),
        management,
        erase: EraseStep::from_store(&store),
        slot_key,
        slot,
        object_count,
    };

    // Plan and confirmation (spec 0023 §5, spec 0055 S8).
    p.say("");
    p.say(&plan.render());
    confirm(ctx.serial(), &plan, p)?;

    // Execution (spec 0023 §6).
    let done = credentials.apply(ctx, p)?;
    prepared.pin = credentials.final_pin().to_owned();
    apply(ctx, &settings, prepared, done)?;

    if !ctx.quiet {
        p.say("");
        closing(ctx, p, false, &credentials.kept_factory);
    }
    Ok(())
}

/// Stop, before any question, on a card the flow cannot set up (spec 0023
/// §4 step 1).
pub(crate) fn stop_if_blocked(ctx: &Context, report: &CardReport) -> Result<()> {
    ctx.ensure_supported_protection()?;
    if report.pin_blocked() {
        let err = YbError::new("the PIN is blocked").why("too many wrong attempts");
        let etoken = ctx.family() == yb_core::piv::DeviceFamily::ETokenFusion;
        return Err(match (report.puk_blocked(), etoken) {
            (true, false) => err.fix(
                "the PUK is blocked too: only a PIV reset (`ykman piv reset`) helps, and \
                 it erases every key and object of the PIV application",
            ),
            (false, false) => err
                .fix("unblock it with `ykman piv access unblock-pin`, then run `yb format` again"),
            // An eToken's PUK only Thales (or its administrator's CMS) can
            // unblock, and its reset needs the PUK (spec 0054 S4, S7).
            (true, true) => err.fix(
                "the PUK is blocked too: only Thales's unlock procedure (SafeNet \
                 Authentication Client, with your administrator) can recover the token",
            ),
            (false, true) => err.fix(
                "unblock it with the PUK (SafeNet Authentication Client: \"Unlock Token\"), \
                 then run `yb format` again",
            ),
        }
        .into());
    }
    if report.management_key_deactivated {
        return Err(yb_core::piv::family::etoken::deactivated_error());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Questions (spec 0023 §4)
// ---------------------------------------------------------------------------

fn ask_slot_key(
    ctx: &Context,
    report: &CardReport,
    store: &StorePresence,
    p: &mut dyn Prompter,
) -> Result<SlotStep> {
    let slot = report.slot.slot;
    let problem = match &report.slot.certificate {
        SlotCertificate::NotP256 { subject } => Some(format!(
            "the certificate in slot 0x{slot:02x} ({subject}) does not hold an EC P-256 key"
        )),
        SlotCertificate::Unparseable => Some(format!(
            "the certificate in slot 0x{slot:02x} cannot be parsed"
        )),
        SlotCertificate::None | SlotCertificate::P256 { .. } => {
            match ctx
                .check_slot_key(slot)
                .with_context(|| nothing_changed(ctx.family()))?
            {
                SlotKeyCheck::NoCertificate | SlotKeyCheck::NoKey => {
                    p.say(&format!(
                        "A new key will be generated in slot 0x{slot:02x}."
                    ));
                    // A key without a certificate is still replaced.
                    return Ok(if report.slot.key.is_some() {
                        SlotStep::Replace
                    } else {
                        SlotStep::Generate
                    });
                }
                SlotKeyCheck::Mismatch => Some(format!(
                    "the key in slot 0x{slot:02x} does not match its certificate"
                )),
                SlotKeyCheck::Match => None,
            }
        }
    };

    if let Some(problem) = problem {
        p.say(&format!("Warning: {problem}."));
        let answer = p.ask(&format!(
            "Replace the key in slot 0x{slot:02x}?  It may be used by another \
             application.  [y/N] "
        ))?;
        return if is_yes(&answer) {
            Ok(SlotStep::Replace)
        } else {
            Err(cancel(p, ctx.family()))
        };
    }

    loop {
        let answer =
            p.ask("Keep the existing key (recommended), or generate a new one?  [K/g] ")?;
        match answer.trim().to_ascii_lowercase().as_str() {
            "" | "k" | "keep" => return Ok(SlotStep::Keep),
            "g" | "generate" => {
                if matches!(EraseStep::from_store(store), EraseStep::Blobs(_)) {
                    p.say(
                        "Note: anything encrypted to the current key, including copies of \
                         the blobs, can no longer be decrypted.",
                    );
                }
                return Ok(SlotStep::Replace);
            }
            _ => p.say("Please answer k (keep) or g (generate)."),
        }
    }
}

pub(crate) fn is_yes(answer: &str) -> bool {
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

// ---------------------------------------------------------------------------
// Confirmation (spec 0023 §5)
// ---------------------------------------------------------------------------

fn confirm(serial: &str, plan: &FormatPlan, p: &mut dyn Prompter) -> Result<()> {
    match plan.destroys() {
        Some(what) => {
            let family = plan.family;
            p.say(&format!("This will destroy {what} on {family} {serial}."));
            let answer = p.ask(&format!(
                "Type the serial number of this {family} to confirm: "
            ))?;
            if answer.trim() != serial {
                return Err(cancel(p, family));
            }
        }
        None => {
            let answer = p.ask("Proceed? [Y/n] ")?;
            if matches!(answer.trim().to_ascii_lowercase().as_str(), "n" | "no") {
                return Err(cancel(p, plan.family));
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Execution (spec 0023 §6)
// ---------------------------------------------------------------------------

/// Change the PIN or PUK from `old` to `new`.  When the card's complexity
/// policy rejects the new value (`SW 6985`, nothing changed), say why and
/// ask for another one.  Returns the value set.
fn change_credential(
    ctx: &Context,
    which: PinRef,
    old: &str,
    mut new: String,
    p: &mut dyn Prompter,
) -> Result<String> {
    loop {
        match ctx.piv.change_reference(&ctx.reader, which, old, &new) {
            Ok(()) => return Ok(new),
            Err(e) if is_complexity_rejection(&e) => {
                p.say(&render(&e, &RenderEnv::default()));
                new = match which {
                    PinRef::Pin => wizard::new_pin(p, ctx.family(), PinKind::Piv)?,
                    PinRef::Puk => wizard::new_puk(p)?,
                };
            }
            Err(e) => return Err(e),
        }
    }
}

fn is_complexity_rejection(e: &anyhow::Error) -> bool {
    matches!(
        e.downcast_ref::<CardError>(),
        Some(CardError::Status { sw: 0x6985, .. })
    )
}
