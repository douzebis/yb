// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Guided `yb format` (spec 0023 §4–§6): inspect the security key, ask the few
//! questions that matter, show the plan, confirm, run it, and summarize.
//!
//! Nothing is written before the final confirmation.  Prompts go through
//! a [`Prompter`], so that tests can drive the flow without a terminal.

use anyhow::{Context as _, Result};
use std::fmt;
use std::io::{BufRead as _, Write as _};
use yb_core::piv::{DeviceFamily, FamilyProfile};
use yb_core::Zeroizing;
use yb_core::{
    auxiliaries::{DEFAULT_PIN, DEFAULT_PUK},
    context::MANAGEMENT_KEY_NOT_FOUND,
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

/// Run the guided format.
pub fn run(ctx: &mut Context, p: &mut dyn Prompter) -> Result<()> {
    let family = ctx.family();
    let slot = ctx.family().profile().default_key_slot;
    let store = StorePresence::probe(&ctx.reader, ctx.piv.as_ref());
    let report = CardReport::build(ctx, slot);

    // 1. Report, and blocking errors.
    p.say(&report.render(None, false));
    p.say(&store_summary(&store));
    p.say("");

    // The kind of store (spec 0028, D1): post-quantum first, recommended.
    #[cfg(not(windows))]
    if ask_post_quantum(p, family)? {
        return crate::cli::format_pq::run_guided(ctx, p, &store);
    }
    stop_if_blocked(ctx, &report).with_context(|| nothing_changed(family))?;

    // 2–3. PIN and PUK.
    let pin = ask_pin(ctx, &report, p)?;
    let new_puk = ask_puk(ctx, &report, p)?;

    // 4. Store slot key.
    let slot_key = ask_slot_key(ctx, &report, &store, p)?;

    // 5. Management key: always PIN-protected (spec 0023 §3a).
    let mut prepared = resolve_management_key(ctx, &pin.current, p)?;

    // 6. Object count.
    let object_count = ask_object_count(p, ctx.family().profile())?;

    let settings = Settings {
        object_count,
        slot,
        generate: slot_key != SlotStep::Keep,
        subject: DEFAULT_SUBJECT.to_owned(),
        protect: true,
    };
    let plan = FormatPlan {
        family: ctx.family(),
        serial: ctx.serial().to_owned(),
        change_pin: pin.new.is_some(),
        change_puk: new_puk.is_some(),
        management: ManagementStep::new(ctx, &settings, &prepared)?,
        erase: EraseStep::from_store(&store),
        slot_key,
        slot,
        object_count,
    };

    // Plan and confirmation (spec 0023 §5).
    p.say("");
    p.say(&plan.render());
    confirm(ctx.serial(), &plan, p)?;

    // Execution (spec 0023 §6).
    let mut done = Vec::new();
    let mut current_pin = pin.current.clone();
    if let Some(new) = pin.new.clone() {
        let new = change_credential(ctx, PinRef::Pin, &current_pin, new, p)
            .with_context(|| nothing_changed(family))?;
        ctx.set_pin(&new);
        current_pin = new;
        done.push("changing the PIN".to_owned());
        say_progress(ctx, p, "PIN changed.");
    }
    if let Some(new) = new_puk {
        change_credential(ctx, PinRef::Puk, DEFAULT_PUK, new, p).with_context(|| {
            if done.is_empty() {
                nothing_changed(family)
            } else {
                "yb format stopped while changing the PUK; the PIN has already been \
                 changed"
                    .to_owned()
            }
        })?;
        done.push("changing the PUK".to_owned());
        say_progress(ctx, p, "PUK changed.");
    }
    ctx.refresh_defaults();
    prepared.pin = current_pin;
    let management = plan.management;
    apply(ctx, &settings, prepared, done)?;

    if !ctx.quiet {
        p.say(&summary(ctx, &settings, slot_key, &management, &pin));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------

/// Ask for the kind of store; `true` for post-quantum (spec 0028).
#[cfg(not(windows))]
fn ask_post_quantum(p: &mut dyn Prompter, family: DeviceFamily) -> Result<bool> {
    p.say(&format!(
        "What kind of store?\n  1) post-quantum (recommended): protected by the {family}'s FIDO2\n     \
         application; asks for the FIDO2 PIN and a touch for each blob\n  2) legacy: \
         protected by the PIV application; asks for the PIV PIN",
    ));
    loop {
        match p.ask("Kind of store (1–2) [1]: ")?.trim() {
            "" | "1" => return Ok(true),
            "2" => return Ok(false),
            _ => p.say("Please answer 1 or 2."),
        }
    }
}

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

struct PinAnswer {
    /// The PIN the card has now, verified.
    current: String,
    /// The PIN to set, if it must change.
    new: Option<String>,
    /// The factory PIN is kept (`--allow-defaults`).
    kept_factory: bool,
}

fn ask_pin(ctx: &Context, report: &CardReport, p: &mut dyn Prompter) -> Result<PinAnswer> {
    let reported_default = report.pin.is_some_and(|m| m.is_default);
    let current = if reported_default {
        DEFAULT_PIN.to_owned()
    } else {
        match ctx.known_pin() {
            Some(pin) => pin,
            None => p.ask_secret("Current PIN: ")?,
        }
    };
    // A wrong PIN stops at once, as ykman does.
    ctx.piv
        .verify_pin(&ctx.reader, &current)
        .with_context(|| nothing_changed(ctx.family()))?;
    ctx.set_pin(&current);

    // Firmware < 5.3 cannot report a factory PIN: recognize it.
    let factory = reported_default || (!report.has_metadata() && current == DEFAULT_PIN);
    if !factory {
        return Ok(PinAnswer {
            current,
            new: None,
            kept_factory: false,
        });
    }
    if ctx.allow_defaults {
        p.say("Keeping the factory PIN (--allow-defaults).");
        return Ok(PinAnswer {
            current,
            new: None,
            kept_factory: true,
        });
    }
    p.say("Your PIN is the factory default and must be changed.");
    let new = ask_new_value(p, PinRef::Pin)?;
    Ok(PinAnswer {
        current,
        new: Some(new),
        kept_factory: false,
    })
}

fn ask_puk(ctx: &Context, report: &CardReport, p: &mut dyn Prompter) -> Result<Option<String>> {
    // A device that can't tell (an eToken, spec 0054 S8): the user says,
    // knowing what a wrong answer costs.
    if report.puk.is_none() {
        if let Some((left, _)) = report.credentials.puk.tries.filter(|(left, _)| *left > 0) {
            let answer = p.ask(&format!(
                "Is the PUK still the factory default ({DEFAULT_PUK})?  The token can't \
                 tell, and if not, changing it costs one of its {left} tries. [y/N] "
            ))?;
            if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                return Ok(None);
            }
            if ctx.allow_defaults {
                p.say("Keeping the factory PUK (--allow-defaults).");
                return Ok(None);
            }
            p.say(
                "The factory PUK must be changed (with it, anyone holding the token can \
                 set a new PIN).",
            );
            return ask_new_value(p, PinRef::Puk).map(Some);
        }
        return Ok(None);
    }
    // A blocked PUK cannot be changed, and cannot reset the PIN either.
    if !report
        .puk
        .is_some_and(|m| m.is_default && m.retries_left > 0)
    {
        return Ok(None);
    }
    if ctx.allow_defaults {
        p.say("Keeping the factory PUK (--allow-defaults).");
        return Ok(None);
    }
    p.say(&format!(
        "Your PUK is the factory default and must be changed (with it, anyone holding \
         the {} can set a new PIN).",
        ctx.family()
    ));
    ask_new_value(p, PinRef::Puk).map(Some)
}

/// Ask for a new PIN or PUK, twice, until it is 6–8 bytes, not the
/// factory value, and both entries agree.  The card may still reject it
/// (complexity policy, spec 0023 §6).
fn ask_new_value(p: &mut dyn Prompter, which: PinRef) -> Result<String> {
    let factory = match which {
        PinRef::Pin => DEFAULT_PIN,
        PinRef::Puk => DEFAULT_PUK,
    };
    loop {
        let value = p.ask_secret(&format!("New {which} (6–8 characters): "))?;
        if !(6..=8).contains(&value.len()) {
            p.say(&format!("The {which} must be 6 to 8 characters long."));
            continue;
        }
        if value == factory {
            p.say(&format!("That is the factory {which}; choose another one."));
            continue;
        }
        if p.ask_secret(&format!("Repeat the new {which}: "))? != value {
            p.say("The two entries differ.");
            continue;
        }
        return Ok(value);
    }
}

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

/// Resolve the current management key with the spec 0022 resolver, and ask
/// for it only when the resolver cannot find it (spec 0023 §4 step 5).
fn resolve_management_key(ctx: &mut Context, pin: &str, p: &mut dyn Prompter) -> Result<Prepared> {
    match Prepared::resolve(ctx, true, pin.to_owned()) {
        Ok(prepared) => return Ok(prepared),
        Err(e) if !is_key_not_found(&e) => return Err(e.context(nothing_changed(ctx.family()))),
        Err(_) => {}
    }
    p.say(&format!(
        "The management key is not stored on the {} and is not the factory default.",
        ctx.family()
    ));
    let key = Zeroizing::new(p.ask_secret("Current management key (hex): ")?);
    ctx.management_key = Some(Zeroizing::new(key.trim().to_owned()));
    let family = ctx.family();
    Prepared::resolve(ctx, true, pin.to_owned()).with_context(|| nothing_changed(family))
}

fn is_key_not_found(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<YbError>()
            .is_some_and(|y| y.what == MANAGEMENT_KEY_NOT_FOUND)
    })
}

/// Ask for the number of objects, 1 to the device's limit (spec 0054
/// S5), the limit by default.
fn ask_object_count(p: &mut dyn Prompter, profile: &FamilyProfile) -> Result<u8> {
    let max = profile.store.legacy_max;
    let kb = profile.store.max_object_size.div_ceil(1024);
    p.say(&format!(
        "The store holds at most this many objects of ~{kb} KB each.  Empty \
         objects use almost no space on the {}, so the maximum is the usual choice.",
        profile.display_name
    ));
    loop {
        let answer = p.ask(&format!("Number of objects (1–{max}) [{max}]: "))?;
        let answer = answer.trim();
        if answer.is_empty() {
            return Ok(max);
        }
        match answer.parse::<u8>() {
            Ok(n) if (1..=max).contains(&n) => return Ok(n),
            _ => p.say(&format!("Please enter a number from 1 to {max}.")),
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
            if !is_yes(&p.ask("Proceed?  [y/N] ")?) {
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
                new = ask_new_value(p, which)?;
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
    pin: &PinAnswer,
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
    let kept_factory_puk = ctx.defaults.puk;
    if pin.kept_factory || kept_factory_puk {
        lines.push(
            "  The factory PIN/PUK were kept: `yb store` refuses until they are changed, \
             unless it too gets --allow-defaults."
                .to_owned(),
        );
    }
    lines.push(String::new());
    lines.push("Next:  echo \"s3cr3t\" | yb store -n my-secret".to_owned());
    lines.push("       yb ls -l".to_owned());
    lines.push("       yb fsck          (health check)".to_owned());
    lines.join("\n")
}
