// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! The guided format's questions about credentials (spec 0055): what the
//! device can report is not asked; what it can't is asked with the factory
//! value one Enter away; every value is checked with a command that changes
//! nothing when the value is right; a wrong answer says what it cost.
//!
//! Shared by the legacy flow (`guided`) and the post-quantum one
//! (`format_pq`), and by `yb rotate-management-key` for the management key.

use anyhow::{Context as _, Result};
use yb_core::auxiliaries::{DEFAULT_PIN, DEFAULT_PUK};
use yb_core::context::KeySource;
use yb_core::errors::{CardError, YbError};
use yb_core::piv::DeviceFamily;
use yb_core::report::CardReport;
use yb_core::{Context, PinRef, Zeroizing};

use crate::cli::guided::{nothing_changed, Prompter};

/// What the device says about a credential: factory (`Some(true)`), not
/// (`Some(false)`), or can't tell (`None`); and its tries (left, max).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Status {
    pub factory: Option<bool>,
    pub tries: Option<(u8, u8)>,
}

impl Status {
    pub fn of(report: &CardReport, which: PinRef) -> Self {
        let (metadata, credential) = match which {
            PinRef::Pin => (report.pin, report.credentials.pin),
            PinRef::Puk => (report.puk, report.credentials.puk),
        };
        match metadata {
            // A YubiKey with GET METADATA (firmware 5.3+).
            Some(m) => Self {
                factory: Some(m.is_default),
                tries: Some((m.retries_left, m.retries_total)),
            },
            // An eToken, or an older YubiKey: tries at most.
            None => Self {
                factory: credential.is_default,
                tries: credential.tries,
            },
        }
    }

    fn tries_text(&self) -> String {
        match self.tries {
            Some((left, max)) => format!(" ({left}/{max} tries left)"),
            None => String::new(),
        }
    }
}

/// The current PIV PIN, checked (VERIFY), and whether it is the factory
/// value.  Not asked when the device reports the factory PIN, or when it
/// was given non-interactively (`YB_PIN`).
pub(crate) fn current_pin(
    ctx: &Context,
    report: &CardReport,
    p: &mut dyn Prompter,
) -> Result<(String, bool)> {
    let family = ctx.family();
    let mut status = Status::of(report, PinRef::Pin);
    let is_factory = |pin: &str, status: &Status| match status.factory {
        Some(factory) => factory,
        None => pin == DEFAULT_PIN,
    };
    if let Some(pin) = ctx.known_pin() {
        ctx.piv
            .verify_pin(&ctx.reader, &pin)
            .with_context(|| nothing_changed(family))?;
        ctx.set_pin(&pin);
        let factory = is_factory(&pin, &status);
        return Ok((pin, factory));
    }
    // The device reports the factory PIN: nothing to ask (spec 0055 S2).
    if status.factory == Some(true) {
        ctx.piv
            .verify_pin(&ctx.reader, DEFAULT_PIN)
            .with_context(|| nothing_changed(family))?;
        ctx.set_pin(DEFAULT_PIN);
        return Ok((DEFAULT_PIN.to_owned(), true));
    }
    let mut wrong = 0;
    loop {
        let last_try = status.tries.is_some_and(|(left, _)| left == 1);
        // On the last try, Enter stops: only a typed PIN may spend it.
        let offer_factory = status.factory.is_none() && !last_try;
        if last_try {
            p.say("Last try: a wrong PIN blocks it (the PUK can unblock it).  Type it, or press Enter to stop.");
        }
        let prompt = format!(
            "Current PIV PIN{}{}: ",
            status.tries_text(),
            if offer_factory {
                format!(" [Enter = factory {DEFAULT_PIN}]")
            } else {
                String::new()
            }
        );
        let answer = p.ask_secret(&prompt)?;
        let pin = match answer.as_str() {
            "" if offer_factory => DEFAULT_PIN.to_owned(),
            "" if last_try => return Err(stop(p, family, "PIV PIN", &status)),
            "" => continue,
            _ => answer,
        };
        match ctx.piv.verify_pin(&ctx.reader, &pin) {
            Ok(()) => {
                ctx.set_pin(&pin);
                return Ok((pin.clone(), is_factory(&pin, &status)));
            }
            Err(e) => match tries_left(&e) {
                Some(left) => {
                    let max = status.tries.map_or(left, |(_, max)| max);
                    p.say(&format!(
                        "Not the PIV PIN ({left}/{max} tries left; the right PIN restores them)."
                    ));
                    status.tries = Some((left, max));
                    wrong += 1;
                    if wrong == MAX_WRONG {
                        return Err(stop(p, family, "PIV PIN", &status));
                    }
                }
                None => return Err(e.context(nothing_changed(family))),
            },
        }
    }
}

/// What the flow knows about the PUK.
pub(crate) enum PukAnswer {
    /// The current PUK, checked, and whether it is the factory value.
    Known { current: String, factory: bool },
    /// Not needed (the device reports it changed), blocked, or skipped.
    Unknown,
}

/// The current PUK, when the format needs it: only to replace a factory
/// PUK.  The device's report decides; else the user, with Enter for the
/// factory PUK and `-` to skip.  The check (CHANGE REFERENCE DATA with old
/// = new) changes nothing when the value is right.
pub(crate) fn current_puk(
    ctx: &Context,
    report: &CardReport,
    p: &mut dyn Prompter,
) -> Result<PukAnswer> {
    let family = ctx.family();
    let mut status = Status::of(report, PinRef::Puk);
    if status.tries.is_some_and(|(left, _)| left == 0) {
        p.say("The PUK is blocked: it stays as it is.");
        return Ok(PukAnswer::Unknown);
    }
    match status.factory {
        Some(true) => {
            return Ok(PukAnswer::Known {
                current: DEFAULT_PUK.to_owned(),
                factory: true,
            })
        }
        Some(false) => return Ok(PukAnswer::Unknown),
        None => {}
    }
    let mut wrong = 0;
    loop {
        let last_try = status.tries.is_some_and(|(left, _)| left == 1);
        if last_try {
            p.say(match family {
                DeviceFamily::ETokenFusion => {
                    "Last try: a wrong PUK blocks it for good (only Thales can unblock it).  \
                     Type it, or press Enter to stop."
                }
                DeviceFamily::YubiKey => {
                    "Last try: a wrong PUK blocks it (then only a PIV reset helps).  Type it, \
                     or press Enter to stop."
                }
            });
        }
        let answer = p.ask_secret(&format!(
            "Current PUK{} [{}- = skip]: ",
            status.tries_text(),
            if last_try {
                String::new()
            } else {
                format!("Enter = factory {DEFAULT_PUK}, ")
            }
        ))?;
        let puk = match answer.as_str() {
            "" if last_try => return Err(stop(p, family, "PUK", &status)),
            "" => DEFAULT_PUK.to_owned(),
            "-" => {
                if family == DeviceFamily::ETokenFusion {
                    p.say("The PUK stays as it is.  Resetting this token later needs it.");
                } else {
                    p.say("The PUK stays as it is.");
                }
                return Ok(PukAnswer::Unknown);
            }
            _ => answer,
        };
        // Old = new: a right PUK changes nothing.
        match ctx
            .piv
            .change_reference(&ctx.reader, PinRef::Puk, &puk, &puk)
        {
            Ok(()) => {
                let factory = puk == DEFAULT_PUK;
                return Ok(PukAnswer::Known {
                    current: puk,
                    factory,
                });
            }
            Err(e) => match tries_left(&e) {
                Some(left) => {
                    let max = status.tries.map_or(left, |(_, max)| max);
                    p.say(&format!(
                        "Not the PUK ({left}/{max} tries left; the right PUK restores them)."
                    ));
                    status.tries = Some((left, max));
                    wrong += 1;
                    if wrong == MAX_WRONG {
                        return Err(stop(p, family, "PUK", &status));
                    }
                }
                None => return Err(e.context(nothing_changed(family))),
            },
        }
    }
}

/// Wrong answers to one prompt in one run before the flow stops (spec
/// 0055 S3): a run never spends more than this many tries of a credential.
const MAX_WRONG: u8 = 2;

/// Stop the flow before spending more tries of `what`: nothing was changed.
fn stop(p: &mut dyn Prompter, family: DeviceFamily, what: &str, status: &Status) -> anyhow::Error {
    let left = status
        .tries
        .map(|(left, max)| format!(" ({left}/{max} tries left)"))
        .unwrap_or_default();
    p.say(&format!(
        "Stopping before another {what} try{left}.  Nothing was changed on the {family}; \
         check the {what}, then run `yb format` again."
    ));
    crate::cli::guided::Cancelled.into()
}

/// The tries left a wrong PIN or PUK reports (`63Cx`), if that is what the
/// error is.
fn tries_left(e: &anyhow::Error) -> Option<u8> {
    e.chain().find_map(|c| match c.downcast_ref::<CardError>() {
        Some(CardError::Status { sw, .. }) if sw & 0xFFF0 == 0x63C0 && sw & 0x0F > 0 => {
            Some((sw & 0x0F) as u8)
        }
        _ => None,
    })
}

/// A new PIV PIN or PUK, asked twice, checked against the device's policy
/// before anything is sent (spec 0055 S4).  `purpose` says what it is for.
pub(crate) fn new_value(
    p: &mut dyn Prompter,
    family: DeviceFamily,
    which: PinRef,
    purpose: &str,
) -> Result<String> {
    let (rule, factory): (&str, &str) = match (family, which) {
        (DeviceFamily::ETokenFusion, PinRef::Pin) => ("6–8 digits", DEFAULT_PIN),
        (DeviceFamily::ETokenFusion, PinRef::Puk) => ("exactly 8 characters", DEFAULT_PUK),
        (DeviceFamily::YubiKey, PinRef::Pin) => ("6–8 characters", DEFAULT_PIN),
        (DeviceFamily::YubiKey, PinRef::Puk) => ("6–8 characters", DEFAULT_PUK),
    };
    let name = match which {
        PinRef::Pin => "PIV PIN",
        PinRef::Puk => "PUK",
    };
    loop {
        let value = p.ask_secret(&format!("New {name} ({rule}; {purpose}): "))?;
        let fits = match (family, which) {
            (DeviceFamily::ETokenFusion, PinRef::Pin) => {
                (6..=8).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit())
            }
            (DeviceFamily::ETokenFusion, PinRef::Puk) => value.len() == 8,
            (DeviceFamily::YubiKey, _) => (6..=8).contains(&value.len()),
        };
        if !fits {
            p.say(&format!("The {name} must be {rule}."));
            continue;
        }
        if value == factory {
            p.say(&format!("That is the factory {name}; choose another one."));
            continue;
        }
        if p.ask_secret(&format!("New {name} again: "))? != value {
            p.say("The two entries differ.");
            continue;
        }
        return Ok(value);
    }
}

/// What the flow knows about the management key, once resolved.
pub struct KeyAnswer {
    pub key: Zeroizing<String>,
    /// The factory key.
    pub factory: bool,
    /// yb keeps it on the device (PRINTED).
    pub kept: bool,
}

/// The management key, accepted by the device (spec 0055 S5): from
/// `YB_MANAGEMENT_KEY`, PRINTED (with the PIN already given), or the
/// factory key when yb may try it alone; else asked, Enter for the factory
/// key, with the tries a wrong one costs.  The PIN must be set on `ctx`.
pub fn management_key(ctx: &mut Context, p: &mut dyn Prompter) -> Result<KeyAnswer> {
    let family = ctx.family();
    let factory_key = family.profile().default_management_key;
    let answer = |ctx: &Context, key: Zeroizing<String>| -> KeyAnswer {
        let kept = matches!(
            ctx.management_key_source(),
            Some(KeySource::Printed | KeySource::PrintedPrevious)
        );
        KeyAnswer {
            factory: key.eq_ignore_ascii_case(factory_key),
            kept,
            key,
        }
    };
    match ctx.management_key_for_write() {
        Ok(key) => return Ok(answer(ctx, key)),
        Err(e) if !is_key_not_found(&e) => return Err(e.context(nothing_changed(family))),
        Err(_) => {}
    }
    let status = ctx.piv.credential_status(&ctx.reader).mgmt;
    // Enter for the factory key only where the device can't rule it out.
    let offer_factory = status.is_default != Some(false);
    let algo = ctx
        .piv
        .management_key_algorithm(&ctx.reader)
        .with_context(|| nothing_changed(family))?;
    p.say(&if offer_factory {
        format!(
            "The management key is not kept on the {family}, and yb won't try the factory \
             key by itself."
        )
    } else {
        format!("The management key is not kept on the {family}, and isn't the factory key.")
    });
    loop {
        let tries = ctx.piv.credential_status(&ctx.reader).mgmt.tries;
        let tries_text = tries
            .map(|(left, max)| format!(" ({left}/{max} tries left)"))
            .unwrap_or_default();
        let typed = p.ask_secret(&format!(
            "Current management key{tries_text}{}: ",
            if offer_factory {
                " [Enter = factory key]"
            } else {
                ""
            }
        ))?;
        let key = match typed.trim() {
            "" if offer_factory => factory_key.to_owned(),
            "" => continue,
            other => other.to_owned(),
        };
        // A malformed key is refused before anything is sent.
        let well_formed =
            key.len() == 2 * algo.key_len() && key.bytes().all(|b| b.is_ascii_hexdigit());
        match well_formed {
            true => {}
            false => {
                p.say(&format!(
                    "That isn't a {} key: {} hex digits.",
                    algo.name(),
                    2 * algo.key_len()
                ));
                continue;
            }
        }
        ctx.management_key = Some(Zeroizing::new(key));
        match ctx.management_key_for_write() {
            Ok(key) => return Ok(answer(ctx, key)),
            Err(e) if is_wrong_management_key(&e) => {
                let after = ctx.piv.credential_status(&ctx.reader).mgmt.tries;
                let left = after
                    .map(|(left, max)| {
                        format!(" ({left}/{max} tries left; the right key restores them)")
                    })
                    .unwrap_or_default();
                p.say(&format!("Not the management key{left}."));
                ctx.management_key = None;
            }
            Err(e) => return Err(e.context(nothing_changed(family))),
        }
    }
}

/// The resolver found no key it may use (spec 0022 §1 step 4).
pub fn is_key_not_found(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<YbError>()
            .is_some_and(|y| y.what == yb_core::context::MANAGEMENT_KEY_NOT_FOUND)
    })
}

/// The device refused the key: a wrong key, not another failure.
fn is_wrong_management_key(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        matches!(
            c.downcast_ref::<CardError>(),
            Some(CardError::Status {
                op: yb_core::errors::CardOp::MgmtAuth,
                ..
            }) | Some(CardError::Protocol {
                op: yb_core::errors::CardOp::MgmtAuth,
                ..
            })
        ) || c
            .downcast_ref::<YbError>()
            .is_some_and(|y| y.what.contains("not the right key"))
    })
}

/// A numbered menu's answer that looks like a PIN: say what is asked.
pub(crate) fn looks_like_a_pin(answer: &str) -> bool {
    answer.len() >= 4 && answer.bytes().all(|b| b.is_ascii_digit())
}

/// Touch prompts that name the device and count (spec 0055 S9), set on
/// `ctx` for an operation expected to need `total` touches.
pub(crate) fn count_touches(ctx: &mut Context, total: u32) {
    if ctx.quiet {
        return;
    }
    let what = match ctx.family() {
        DeviceFamily::ETokenFusion => "the tip of the eToken".to_owned(),
        DeviceFamily::YubiKey => "your YubiKey".to_owned(),
    };
    let count = std::cell::Cell::new(0u32);
    ctx.on_touch = Box::new(move || {
        count.set(count.get() + 1);
        eprintln!("Touch {what} now ({} of {total})…", count.get().min(total));
    });
}
