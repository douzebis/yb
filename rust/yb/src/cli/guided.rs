// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Guided `yb format` (spec 0023 §4–§6): inspect the security key, ask the few
//! questions that matter, show the plan, confirm, run it, and summarize.
//!
//! It makes a store of the current mechanism ([`crate::cli::format_pq`]);
//! on Windows, a legacy store (spec 0058), with the flow defined here,
//! [`run_legacy`], which every system compiles and tests.
//!
//! Nothing is written before the final confirmation.  Prompts go through
//! a [`Prompter`], so that tests can drive the flow without a terminal.

use anyhow::{Context as _, Result};
use std::fmt;
use std::io::{BufRead as _, Write as _};
use yb_core::piv::DeviceFamily;
use yb_core::{
    errors::{render, CardError, RenderEnv, YbError},
    list_blobs,
    report::{CardReport, SlotCertificate, StorePresence},
    store::constants::DEFAULT_SUBJECT,
    Context, PinRef, SlotKeyCheck,
};

use crate::cli::format::{
    apply, EraseStep, FormatPlan, ManagementStep, Prepared, Settings, SlotStep,
};
use crate::cli::util::{quote_name, read_back_hint};
use crate::cli::wizard;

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
        Ok(rpassword::prompt_password(prompt)?)
    }
}

/// The user declined, or answered in a way that stops the flow.  The flow
/// has already said `Nothing was changed on the <family>.`; `main` exits 1
/// without another message.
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

/// The PIV credentials the flow collected and checked (spec 0055 S2–S4),
/// before anything changes.
pub(crate) struct Credentials {
    /// The PIV PIN the device has now, verified.
    pub pin: String,
    /// The PIV PIN to set (the current one is the factory value).
    pub new_pin: Option<String>,
    /// The PUK the device has now, when known and checked.
    pub puk: Option<String>,
    /// The PUK to set (the current one is the factory value).
    pub new_puk: Option<String>,
    /// A factory PIN or PUK kept (`--allow-defaults`).
    pub kept_factory: bool,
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
            say_progress(ctx, p, "PIV PIN changed.");
        }
        if let (Some(new), Some(current)) = (self.new_puk.clone(), self.puk.as_deref()) {
            change_credential(ctx, PinRef::Puk, current, new, p).with_context(|| {
                if done.is_empty() {
                    nothing_changed(family)
                } else {
                    "yb format stopped while changing the PUK; the PIV PIN has already been \
                     changed"
                        .to_owned()
                }
            })?;
            done.push("changing the PUK".to_owned());
            say_progress(ctx, p, "PUK changed.");
        }
        ctx.refresh_defaults();
        Ok(done)
    }

    /// The PIV PIN once the plan has run.
    pub fn final_pin(&self) -> &str {
        self.new_pin.as_deref().unwrap_or(&self.pin)
    }
}

/// Ask for the PIV PIN and PUK as spec 0055 S2–S3 says, and for new values
/// where the current ones are the factory values (S4).
fn ask_credentials(
    ctx: &Context,
    report: &CardReport,
    p: &mut dyn Prompter,
    pin_purpose: &str,
) -> Result<Credentials> {
    let family = ctx.family();
    let (pin, pin_factory) = wizard::current_pin(ctx, report, p)?;
    let mut kept_factory = false;
    let new_pin = if !pin_factory {
        None
    } else if ctx.allow_defaults {
        p.say("Keeping the factory PIV PIN (--allow-defaults).");
        kept_factory = true;
        None
    } else {
        p.say("The PIV PIN is the factory value: choose your own.");
        Some(wizard::new_value(p, family, PinRef::Pin, pin_purpose)?)
    };
    let (puk, new_puk) = match wizard::current_puk(ctx, report, p)? {
        wizard::PukAnswer::Known {
            current,
            factory: true,
        } => {
            if ctx.allow_defaults {
                p.say("Keeping the factory PUK (--allow-defaults).");
                kept_factory = true;
                (Some(current), None)
            } else {
                p.say("The PUK is the factory value: choose your own.");
                let new = wizard::new_value(p, family, PinRef::Puk, "unblocks the PIV PIN")?;
                (Some(current), Some(new))
            }
        }
        wizard::PukAnswer::Known { current, .. } => (Some(current), None),
        wizard::PukAnswer::Unknown => (None, None),
    };
    Ok(Credentials {
        pin,
        new_pin,
        puk,
        new_puk,
        kept_factory,
    })
}

/// What the guided format says it makes, outside Windows (spec 0058 S2).
#[cfg(not(windows))]
fn store_intro(family: DeviceFamily) -> String {
    format!(
        "yb will create a store that is safe against future quantum computers, because it \
         uses only symmetric cryptography.  The {family}'s FIDO2 application protects it: \
         the FIDO2 PIN and a touch for each blob."
    )
}

/// Run the guided format: a store of the current mechanism; on Windows, a
/// legacy store, after a warning (spec 0058).
pub fn run(ctx: &mut Context, p: &mut dyn Prompter) -> Result<()> {
    #[cfg(not(windows))]
    {
        let family = ctx.family();
        let (store, _, credentials) = begin(
            ctx,
            p,
            Some(&store_intro(family)),
            "unlocks the management key kept on the device",
        )?;
        crate::cli::format_pq::run_guided(ctx, p, &store, credentials)
    }
    #[cfg(windows)]
    {
        p.say(crate::cli::format::LEGACY_FORMAT_WARNING);
        run_legacy(ctx, p)
    }
}

/// The start of every guided format: the device report, the store's
/// summary, `intro`, blocking errors, then the PIV credentials (spec 0055
/// S2–S4).  Returns the store found, the report and the credentials.
fn begin(
    ctx: &Context,
    p: &mut dyn Prompter,
    intro: Option<&str>,
    pin_purpose: &str,
) -> Result<(StorePresence, CardReport, Credentials)> {
    let family = ctx.family();
    let slot = ctx.family().profile().default_key_slot;
    let store = StorePresence::probe(&ctx.reader, ctx.piv.as_ref());
    let report = CardReport::build(ctx, slot);

    // The device, and blocking errors.
    p.say(&report.render(None, false));
    p.say(&store_summary(&store));
    if let Some(intro) = intro {
        p.say("");
        p.say(intro);
    }
    stop_if_blocked(ctx, &report).with_context(|| nothing_changed(family))?;

    // The PIV credentials (spec 0055 S2–S4).
    p.say("");
    let credentials = ask_credentials(ctx, &report, p, pin_purpose)?;
    Ok((store, report, credentials))
}

/// The guided legacy format: what `yb format` runs on Windows (spec 0058
/// S3), without its warning.
pub fn run_legacy(ctx: &mut Context, p: &mut dyn Prompter) -> Result<()> {
    let family = ctx.family();
    let slot = ctx.family().profile().default_key_slot;
    let (store, report, mut credentials) = begin(ctx, p, None, "unlocks the store's key")?;

    // The store's key.
    let slot_key = ask_slot_key(ctx, &report, &store, p)?;

    // The management key (spec 0055 S5): a factory key is replaced by a
    // random one kept on the device; a key yb keeps stays; the user's own
    // key stays, unless they want yb to replace it.
    let key = wizard::management_key(ctx, p)?;
    let protect = if key.factory {
        p.say(&format!(
            "That's the factory management key: yb will replace it with a random one, kept \
             on the {family} and unlocked by your PIV PIN; you'll never need to type it."
        ));
        true
    } else if key.kept {
        true
    } else {
        is_yes(&p.ask(&format!(
            "Replace your management key with a random one kept on the {family}, unlocked \
             by your PIV PIN?  [y/N] "
        ))?)
    };
    let mut prepared = Prepared::resolve(ctx, protect, credentials.pin.clone())
        .with_context(|| nothing_changed(family))?;

    // The store's size: the device's maximum (spec 0055 S7).
    let object_count = ctx.family().profile().store.legacy_max;

    let settings = Settings {
        object_count,
        slot,
        generate: slot_key != SlotStep::Keep,
        subject: DEFAULT_SUBJECT.to_owned(),
        protect,
    };
    let plan = FormatPlan {
        family: ctx.family(),
        serial: ctx.serial().to_owned(),
        change_pin: credentials.new_pin.is_some(),
        change_puk: credentials.new_puk.is_some(),
        management: ManagementStep::new(ctx, &settings, &prepared)?,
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
    let management = plan.management;
    apply(ctx, &settings, prepared, done)?;

    if !ctx.quiet {
        p.say(&summary(
            ctx,
            &settings,
            slot_key,
            &management,
            &credentials,
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------

fn store_summary(store: &StorePresence) -> String {
    match store {
        StorePresence::None => "Store: none.".to_owned(),
        StorePresence::Unreadable(reason) => format!("Store: unreadable ({reason})."),
        StorePresence::Present(store) => {
            let names: Vec<String> = list_blobs(store)
                .into_iter()
                .map(|b| quote_name(&b.name))
                .collect();
            let blobs = match names.len() {
                0 => "empty".to_owned(),
                1 => format!("1 blob: {}", names[0]),
                n => format!("{n} blobs: {}", names.join(", ")),
            };
            format!(
                "Store: {} objects, slot 0x{:02x}, {blobs}.",
                store.object_count, store.store_key_slot
            )
        }
    }
}

/// Stop, before any question, on a card the flow cannot set up (spec 0023
/// §4 step 1).
fn stop_if_blocked(ctx: &Context, report: &CardReport) -> Result<()> {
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

fn is_yes(answer: &str) -> bool {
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
            let answer = p.ask("Proceed?  [Y/n] ")?;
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
                new = wizard::new_value(p, ctx.family(), which, "choose another one")?;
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

fn say_progress(ctx: &Context, p: &mut dyn Prompter, text: &str) {
    if !ctx.quiet {
        p.say(text);
    }
}

fn summary(
    ctx: &Context,
    settings: &Settings,
    slot_key: SlotStep,
    management: &ManagementStep,
    credentials: &Credentials,
) -> String {
    let key = match slot_key {
        SlotStep::Keep => "kept",
        SlotStep::Generate | SlotStep::Replace => "new",
    };
    let mut lines = vec![
        format!("Done.  {} {} is ready.", ctx.family(), ctx.serial()),
        format!(
            "  Store: {} objects, empty.  Key: slot 0x{:02x} ({key}).",
            settings.object_count, settings.slot
        ),
    ];
    match management {
        ManagementStep::Protect(algo) => {
            lines.push(format!(
                "  Management key: new ({algo}), kept on the {}, unlocked by your PIN.",
                ctx.family()
            ));
            lines.push(format!("  {}", read_back_hint(ctx.family())));
        }
        ManagementStep::KeepProtected(algo) => lines.push(format!(
            "  Management key ({algo}): kept on the {}, unlocked by your PIN.",
            ctx.family()
        )),
        ManagementStep::Keep => {}
    }
    if credentials.kept_factory {
        lines.push(
            "  The factory PIN/PUK were kept: `yb store` refuses until they are changed, \
             unless it too gets --allow-defaults."
                .to_owned(),
        );
    }
    lines.push("  Keep your PIV PIN and PUK.".to_owned());
    lines.push(String::new());
    lines.push("Next:  echo \"s3cr3t\" | yb store -n my-secret".to_owned());
    lines.push("       yb ls -l".to_owned());
    lines.push("       yb fsck          (health check)".to_owned());
    lines.join("\n")
}
