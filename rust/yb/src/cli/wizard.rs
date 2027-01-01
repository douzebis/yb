// SPDX-FileCopyrightText: 2026, 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! The guided format's questions about credentials (specs 0055, 0059): a
//! credential is asked when yb needs it and checked when given; what the
//! device reports is not asked; factory values are mentioned only when yb
//! meets one; and a try is spent only on a value the user typed or chose
//! (spec 0059's invariant): yb never tries a factory value by itself.
//!
//! Shared by the guided format of the current mechanism (`format_pq`), the
//! legacy one (`guided`), and `yb rotate-management-key` for the
//! management key.

use anyhow::{Context as _, Result};
use yb_core::auxiliaries::{DEFAULT_PIN, DEFAULT_PUK};
use yb_core::context::KeySource;
use yb_core::errors::{CardError, YbError};
use yb_core::piv::DeviceFamily;
use yb_core::report::CardReport;
use yb_core::{Context, MgmtAlgo, PinRef, Zeroizing};

use crate::cli::guided::{nothing_changed, Prompter};
use crate::cli::new_key::{parse_current, KeyRules};
#[cfg(not(windows))]
use crate::cli::text::touch_prompt;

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
}

/// Wrong answers to one prompt in one run before the flow stops (spec
/// 0055 S3): a run never spends more than this many tries of a credential.
pub(crate) const MAX_WRONG: u8 = 2;

/// " (N tries left)", or nothing when unknown.
fn left_text(left: Option<u32>) -> String {
    match left {
        Some(1) => " (1 try left)".to_owned(),
        Some(n) => format!(" ({n} tries left)"),
        None => String::new(),
    }
}

/// Stop the flow before spending more tries of `what`: nothing was changed.
fn stop(
    p: &mut dyn Prompter,
    family: DeviceFamily,
    what: &str,
    left: Option<u32>,
) -> anyhow::Error {
    p.say(&format!(
        "Stopping before another {what} try{}.  Nothing was changed on the {family}; check \
         the {what}, then run `yb format` again.",
        left_text(left)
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

// ---------------------------------------------------------------------------
// The PIV PIN (spec 0059 S1)
// ---------------------------------------------------------------------------

/// The PIV PIN, verified.
pub(crate) struct PivPin {
    pub pin: String,
    /// It is the factory PIN.
    pub factory: bool,
}

/// The current PIV PIN, verified at once (VERIFY).  Not asked when the
/// device reports the factory PIN, or when it was given non-interactively
/// (`YB_PIN`).  Asked otherwise, with no mention of factory values: Enter
/// gives the hint and costs no try; a wrong PIN is announced with the
/// tries left, at most [`MAX_WRONG`] times.
pub(crate) fn piv_pin(ctx: &Context, report: &CardReport, p: &mut dyn Prompter) -> Result<PivPin> {
    let family = ctx.family();
    let mut status = Status::of(report, PinRef::Pin);
    let is_factory = |pin: &str, status: &Status| status.factory.unwrap_or(pin == DEFAULT_PIN);
    if let Some(pin) = ctx.known_pin() {
        ctx.piv
            .verify_pin(&ctx.reader, &pin)
            .with_context(|| nothing_changed(family))?;
        ctx.set_pin(&pin);
        let factory = is_factory(&pin, &status);
        return Ok(PivPin { pin, factory });
    }
    // The device reports the factory PIN: nothing to ask (spec 0059 S1).
    if status.factory == Some(true) {
        ctx.piv
            .verify_pin(&ctx.reader, DEFAULT_PIN)
            .with_context(|| nothing_changed(family))?;
        ctx.set_pin(DEFAULT_PIN);
        return Ok(PivPin {
            pin: DEFAULT_PIN.to_owned(),
            factory: true,
        });
    }
    let mut wrong = 0;
    loop {
        let last_try = status.tries.is_some_and(|(left, _)| left == 1);
        if last_try {
            p.say(
                "Last try: a wrong PIN blocks it (the PUK can unblock it).  Type it, or press \
                 Enter to stop.",
            );
        }
        let pin = p.ask_secret("PIV PIN: ")?;
        if pin.is_empty() {
            if last_try {
                return Err(stop(p, family, "PIV PIN", Some(1)));
            }
            // A hint, not a try (spec 0059 S1).
            if status.factory.is_none() {
                p.say(&match family {
                    DeviceFamily::ETokenFusion => {
                        format!("A new eToken's PIV PIN is {DEFAULT_PIN} (see its leaflet).")
                    }
                    DeviceFamily::YubiKey => format!("A new YubiKey's PIV PIN is {DEFAULT_PIN}."),
                });
            }
            continue;
        }
        match ctx.piv.verify_pin(&ctx.reader, &pin) {
            Ok(()) => {
                ctx.set_pin(&pin);
                let factory = is_factory(&pin, &status);
                return Ok(PivPin { pin, factory });
            }
            Err(e) => match tries_left(&e) {
                Some(left) => {
                    p.say(&format!(
                        "Wrong PIV PIN{}.",
                        left_text(Some(u32::from(left)))
                    ));
                    let max = status.tries.map_or(left, |(_, max)| max);
                    status.tries = Some((left, max));
                    wrong += 1;
                    if wrong == MAX_WRONG {
                        return Err(stop(p, family, "PIV PIN", Some(u32::from(left))));
                    }
                }
                None => return Err(e.context(nothing_changed(family))),
            },
        }
    }
}

// ---------------------------------------------------------------------------
// The FIDO2 PIN (spec 0059 S1)
// ---------------------------------------------------------------------------

/// The FIDO2 PIN of a device that has one, verified at once (an
/// assertion's getPinToken, which changes nothing).  Refused with few
/// attempts left (invariant 0017); a wrong PIN is announced with the
/// attempts left, at most [`MAX_WRONG`] times.  Enter costs nothing.
#[cfg(not(windows))]
pub(crate) fn fido2_pin(
    ctx: &Context,
    open: &dyn Fn() -> Result<yb_core::fido2::Device>,
    p: &mut dyn Prompter,
) -> Result<Zeroizing<String>> {
    use yb_core::fido2::Fido2Error;
    let family = ctx.family();
    // The device is opened for each check and closed before each question
    // (spec 0066 S3.9.2 rule 2).
    open()
        .and_then(|device| ctx.check_fido2_pin_attempts(&device))
        .with_context(|| nothing_changed(family))?;
    let mut wrong = 0;
    loop {
        let pin = Zeroizing::new(p.ask_secret("FIDO2 PIN: ")?);
        if pin.is_empty() {
            continue;
        }
        let checked = open().map(|device| {
            let r = device.verify_pin(&pin);
            let left = device.pin_retries().ok();
            (r, left)
        });
        let (verified, left) = checked.map_err(|e| e.context(nothing_changed(family)))?;
        match verified {
            Ok(()) => return Ok(pin),
            Err(e) if e.downcast_ref::<Fido2Error>() == Some(&Fido2Error::PinInvalid) => {
                p.say(&format!("Wrong FIDO2 PIN{}.", left_text(left)));
                wrong += 1;
                if wrong == MAX_WRONG {
                    return Err(stop(p, family, "FIDO2 PIN", left));
                }
            }
            Err(e) => return Err(e.context(nothing_changed(family))),
        }
    }
}

// ---------------------------------------------------------------------------
// New values (spec 0059 S1)
// ---------------------------------------------------------------------------

/// Which PIN a new value is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PinKind {
    /// One PIN for the PIV and FIDO2 applications (the default).
    #[cfg(not(windows))]
    Common,
    /// The PIV PIN alone (`--separate-pins`, legacy stores).
    Piv,
}

/// A new PIN, asked twice, checked before anything is sent: 6 to 8
/// characters (the PIV limit; FIDO2 accepts it), digits only on an eToken
/// (its policy), never a factory value.
pub(crate) fn new_pin(p: &mut dyn Prompter, family: DeviceFamily, kind: PinKind) -> Result<String> {
    let prompt = match kind {
        #[cfg(not(windows))]
        PinKind::Common => "New PIN (6 to 8 characters): ",
        PinKind::Piv => "New PIV PIN (6 to 8 characters): ",
    };
    loop {
        let pin = p.ask_secret(prompt)?;
        if !(6..=8).contains(&pin.len()) || !pin.is_ascii() {
            p.say("A PIN has 6 to 8 characters.");
            continue;
        }
        if family == DeviceFamily::ETokenFusion && !pin.bytes().all(|b| b.is_ascii_digit()) {
            p.say("An eToken's PIN has digits only.");
            continue;
        }
        if pin == DEFAULT_PIN || pin == DEFAULT_PUK {
            p.say(&format!(
                "{DEFAULT_PIN} and {DEFAULT_PUK} are factory values: choose another PIN."
            ));
            continue;
        }
        if p.ask_secret("Again: ")? != pin {
            p.say("The two entries differ.");
            continue;
        }
        return Ok(pin);
    }
}

/// A new PUK for a YubiKey whose PUK is the factory one, asked twice:
/// 8 characters, not the factory value.
pub(crate) fn new_puk(p: &mut dyn Prompter) -> Result<String> {
    loop {
        let puk = p.ask_secret("Set the PUK (8 characters): ")?;
        if puk.len() != 8 || !puk.is_ascii() {
            p.say("A PUK has 8 characters.");
            continue;
        }
        if puk == DEFAULT_PUK {
            p.say("That is the factory PUK: choose another.");
            continue;
        }
        if p.ask_secret("Again: ")? != puk {
            p.say("The two entries differ.");
            continue;
        }
        return Ok(puk);
    }
}

// ---------------------------------------------------------------------------
// The management key (spec 0059 S1, spec 0060)
// ---------------------------------------------------------------------------

/// What the flow knows about the current management key, once resolved.
pub struct KeyAnswer {
    pub key: Zeroizing<String>,
    /// The factory key.
    pub factory: bool,
    /// yb keeps it on the device (PRINTED).
    pub kept: bool,
}

/// The current management key, accepted by the device (spec 0059 S1):
/// `YB_MANAGEMENT_KEY`, or the key yb keeps in PRINTED (with the PIN
/// already given), used silently; the factory key when the device reports
/// it (a YubiKey); else asked, "Enter: the factory key", verified at once,
/// a wrong one announced with the tries left, at most [`MAX_WRONG`] times.
/// yb never tries the factory key unless the user chooses it.  A
/// deactivated key (spec 0060 S6) stops the flow before anything.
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
    if ctx.piv.management_key_deactivated(&ctx.reader) {
        return Err(
            yb_core::piv::family::etoken::deactivated_error().context(nothing_changed(family))
        );
    }
    match ctx.management_key_kept_or_given() {
        Ok(key) => return Ok(answer(ctx, key)),
        Err(e) if !is_key_not_found(&e) => return Err(e.context(nothing_changed(family))),
        Err(_) => {}
    }
    let status = ctx.piv.credential_status(&ctx.reader).mgmt;
    // The device reports the factory key: not asked.
    if status.is_default == Some(true) {
        ctx.management_key = Some(Zeroizing::new(factory_key.to_owned()));
        let key = ctx
            .management_key_for_write()
            .with_context(|| nothing_changed(family))?;
        return Ok(answer(ctx, key));
    }
    // Enter for the factory key, unless the device rules it out.
    let offer_factory = status.is_default != Some(false);
    let algo = ctx
        .piv
        .management_key_algorithm(&ctx.reader)
        .with_context(|| nothing_changed(family))?;
    let prompt = if offer_factory {
        "Management key (Enter: factory default): "
    } else {
        "Management key: "
    };
    let mut wrong = 0;
    loop {
        // Shown as typed (spec 0059 S2): 32 to 64 hex digits can't be
        // entered without error blind, and a typo costs a try.
        let typed = Zeroizing::new(p.ask(prompt)?);
        let key = match typed.trim() {
            "" if offer_factory => Zeroizing::new(factory_key.to_owned()),
            "" => continue,
            // A malformed key is refused before anything is sent.
            _ => match parse_current(&typed, algo) {
                Ok(key) => key,
                Err(why) => {
                    p.say(&why);
                    continue;
                }
            },
        };
        ctx.management_key = Some(key);
        match ctx.management_key_for_write() {
            Ok(key) => return Ok(answer(ctx, key)),
            Err(e) if is_wrong_management_key(&e) => {
                ctx.management_key = None;
                let left = ctx
                    .piv
                    .credential_status(&ctx.reader)
                    .mgmt
                    .tries
                    .map(|(left, _)| u32::from(left));
                p.say(&format!("Wrong management key{}.", left_text(left)));
                wrong += 1;
                if wrong == MAX_WRONG {
                    return Err(stop(p, family, "management key", left));
                }
            }
            Err(e) => {
                ctx.management_key = None;
                return Err(e.context(nothing_changed(family)));
            }
        }
    }
}

/// A new management key: its value (hex), algorithm, and whether it is
/// random.
pub(crate) struct NewKey {
    pub key: Zeroizing<String>,
    pub algo: MgmtAlgo,
    pub random: bool,
}

impl NewKey {
    /// A random key for `rules` (spec 0060 S2).
    pub fn random(rules: &KeyRules) -> Self {
        let algo = rules.random_algo();
        Self {
            key: yb_core::auxiliaries::generate_random_management_key(algo),
            algo,
            random: true,
        }
    }
}

/// The management key's choice (spec 0059 S1, spec 0060): keep it
/// (`None`; offered only when `offer_keep`, i.e. not the factory key),
/// set the user's own, whose length sets the algorithm, or automatic
/// (Enter: random, the strongest algorithm).  Malformed input, an
/// algorithm the device doesn't support, and the factory key in every form
/// are refused before anything is sent.
pub(crate) fn new_management_key(
    p: &mut dyn Prompter,
    rules: &KeyRules,
    offer_keep: bool,
) -> Result<Option<NewKey>> {
    let prompt = if offer_keep {
        "Management key: keep, set, automatic? [k/s/A] "
    } else {
        "Management key: set, automatic? [s/A] "
    };
    loop {
        let answer = p.ask(prompt)?;
        match answer.trim().to_ascii_lowercase().as_str() {
            "" | "a" | "automatic" => return Ok(Some(NewKey::random(rules))),
            "s" | "set" => break,
            "k" | "keep" if offer_keep => return Ok(None),
            _ if offer_keep => p.say("Please answer k (keep), s (set) or a (automatic)."),
            _ => p.say("Please answer s (set) or a (automatic)."),
        }
    }
    let prompt = format!("Your management key ({}): ", rules.forms());
    loop {
        // Shown as typed, like the current key (spec 0059 S2).
        let typed = Zeroizing::new(p.ask(&prompt)?);
        if typed.is_empty() {
            return Ok(Some(NewKey::random(rules)));
        }
        match rules.parse(&typed) {
            Ok((bytes, algo)) => {
                return Ok(Some(NewKey {
                    key: Zeroizing::new(hex::encode(&*bytes)),
                    algo,
                    random: false,
                }))
            }
            Err(why) => p.say(&why),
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

/// Touch prompts that name the device and count (spec 0059 S3), set on
/// `ctx` for an operation expected to need `total` touches, written with
/// `line` (the prompter's, so that they come in order with its text).
#[cfg(not(windows))]
pub(crate) fn count_touches(ctx: &mut Context, total: u32, line: Box<dyn Fn(&str) + Send>) {
    if ctx.quiet {
        return;
    }
    let family = ctx.family();
    let count = std::cell::Cell::new(0u32);
    ctx.on_touch = Box::new(move || {
        count.set(count.get() + 1);
        if let Some(hint) = crate::cli::text::touch_hint_once(family) {
            line(hint);
        }
        line(&touch_prompt(family, Some((count.get().min(total), total))));
    });
}
