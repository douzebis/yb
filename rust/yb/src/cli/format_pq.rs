// SPDX-FileCopyrightText: 2026, 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Formatting a store of the current mechanism (spec 0028, "Commands";
//! the only one `yb format` makes outside Windows, spec 0058): with flags
//! or guided.
//!
//! The store uses the security key's own management key, never the factory one
//! (D7): yb wraps it with FIDO2 and does not change it.  Then: the FIDO2
//! credential (one touch), the management key wrapped (one touch), the
//! empty chunks, the descriptor last (D13).

use anyhow::{bail, Context as _, Result};
use yb_core::auxiliaries::is_factory_management_key;
use yb_core::errors::YbError;
use yb_core::fido2::{pairing, Device};
use yb_core::orchestrator::post_quantum::{
    create_post_quantum_store, prepare_post_quantum_descriptor,
};
use yb_core::report::{CardReport, StorePresence};
use yb_core::{Context, MgmtAlgo, Zeroizing};

use crate::cli::format::{EraseStep, FormatArgs};
use crate::cli::guided::{
    apply_management_key, ask_piv_pin, ask_puk, changed_line, choose_management_key, closing,
    credentials_item, header, kept_factory_item, nothing_changed, plan_sentence, status_block,
    stop_if_blocked, tell, GuidedOptions, Prompter, Section,
};
use crate::cli::new_key::KeyRules;
use crate::cli::text::short_name;
use crate::cli::util::quote_name;
use crate::cli::wizard::{self, PinKind};

/// yb's minimum for a new FIDO2 PIN (the YubiKey accepts 4).
const MIN_NEW_PIN: usize = 6;

/// The management key, checked: accepted by the card, not the factory key
/// (D7).  Returns its algorithm.
fn check_management_key(ctx: &Context, key: &str) -> Result<MgmtAlgo> {
    if is_factory_management_key(key) {
        return Err(YbError::new("the management key is the factory default")
            .why(format!(
                "the store uses the {}'s own management key",
                ctx.family()
            ))
            .fix(
                "run `yb format` in a terminal (guided: it replaces the factory key with a \
                 random one kept on the device), or replace it first with \
                 `yb rotate-management-key`",
            )
            .into());
    }
    ctx.piv
        .authenticate_management_key(&ctx.reader, key)
        .with_context(|| format!("the {} rejected the management key", ctx.family()))?;
    ctx.piv.management_key_algorithm(&ctx.reader)
}

/// Say what the format destroys (shown even with --quiet).
fn erase_notice(store: &StorePresence) {
    match EraseStep::from_store(store) {
        EraseStep::Blobs(names) => {
            for name in names {
                eprintln!("will be destroyed: {}", quote_name(&name));
            }
        }
        EraseStep::Unreadable => {
            eprintln!("Warning: the existing store cannot be parsed; it will be erased")
        }
        EraseStep::NoStore | EraseStep::Empty => {}
    }
}

/// Create the store.
fn apply(
    ctx: &Context,
    device: &Device,
    pin: &str,
    management_key: &str,
    algo: MgmtAlgo,
    object_count: u8,
) -> Result<()> {
    create_post_quantum_store(
        ctx.piv.as_ref(),
        &ctx.reader,
        device,
        pin,
        management_key,
        algo,
        object_count,
        &*ctx.on_touch,
    )
    .context("formatting the store")?;
    Ok(())
}

/// The flag-driven `yb format`: the management key from
/// YB_MANAGEMENT_KEY (the PIV PIN is never used), the FIDO2 PIN given
/// non-interactively or prompted; a FIDO2 PIN must already be set.  The
/// legacy format's flags are refused before anything is read (spec 0058
/// S2).
pub fn run_flags(ctx: &Context, args: &FormatArgs) -> Result<()> {
    if args.has_legacy_flags() {
        return Err(YbError::new(
            "--key-slot, --generate, --subject and --protect applied to legacy stores, which \
             yb no longer creates",
        )
        .fix("drop them: `yb format` makes a store without them")
        .into());
    }
    // The store uses the device's own management key (D7): no new key, so
    // the algorithm option only gets its check (spec 0060 S3).
    if let Some(algorithm) = args.management_key_algorithm {
        KeyRules::for_device(ctx, Some(algorithm.algo()))
            .with_context(|| nothing_changed(ctx.family()))?;
        if !ctx.quiet {
            eprintln!(
                "Note: --management-key-algorithm has no effect here: the non-guided format \
                 keeps the device's management key."
            );
        }
    }
    let max = ctx.family().profile().store.pq_max_chunks;
    let object_count = args.object_count.unwrap_or(max);
    if !(1..=max).contains(&object_count) {
        bail!("object-count must be 1–{max}");
    }
    let Some(key) = ctx.management_key.clone() else {
        return Err(YbError::new("the management key is needed")
            .fix("set YB_MANAGEMENT_KEY, or run `yb format` in a terminal (guided)")
            .into());
    };
    let algo = check_management_key(ctx, &key).with_context(|| nothing_changed(ctx.family()))?;
    let store = StorePresence::probe(&ctx.reader, ctx.piv.as_ref());
    if args.plan {
        println!(
            "Plan: a store of {object_count} objects on {} {}: create a FIDO2 \
             credential (touch), wrap the management key ({}) with it (touch), erase and \
             write the objects, the descriptor last.",
            ctx.family(),
            ctx.serial(),
            algo.name()
        );
        return Ok(());
    }
    let session = ctx
        .post_quantum_session()
        .map_err(|e| match e.downcast_ref::<yb_core::fido2::Fido2Error>() {
            Some(yb_core::fido2::Fido2Error::PinNotSet) => anyhow::Error::from(
                YbError::new(format!("no FIDO2 PIN is set on this {}", ctx.family()))
                    .fix("set one first (`ykman fido access change-pin`), or run `yb format` in a terminal (guided)"),
            ),
            _ => e,
        })
        .with_context(|| nothing_changed(ctx.family()))?;
    erase_notice(&store);
    apply(
        ctx,
        &session.device,
        session.pin(),
        &key,
        algo,
        object_count,
    )?;
    if !ctx.quiet {
        eprintln!(
            "Formatted a store of {object_count} objects on {} {}.  Keep \
             backups: a FIDO2 or PIV reset destroys it.",
            ctx.family(),
            ctx.serial()
        );
    }
    Ok(())
}

/// The guided format (spec 0059): the device and its store, what yb
/// makes, the credentials when they are needed (the PIV PIN, the FIDO2
/// PIN, one new PIN where needed, a YubiKey's factory PUK), the management
/// key, the plan in one sentence, one confirmation, then the changes and
/// one closing message.
pub(crate) fn run_guided(
    ctx: &mut Context,
    p: &mut dyn Prompter,
    opts: &GuidedOptions,
) -> Result<()> {
    let family = ctx.family();
    let short = short_name(family);
    let slot = family.profile().default_key_slot;
    let store = StorePresence::probe(&ctx.reader, ctx.piv.as_ref());
    let report = CardReport::build(ctx, slot);

    // 1. The device, its store, its status, what yb makes (spec 0059 S2).
    // Paired now, then closed: no device is open while the user types
    // (spec 0066 S3.9.2 rule 2); it is opened again for each use.
    let (device, paired) =
        pairing::open_paired_remembered(&ctx.device, ctx.piv_same_family(), &*ctx.on_touch)
            .with_context(|| nothing_changed(family))?;
    let has_pin = device.has_pin();
    drop(device);
    let open = || pairing::open_again(&paired);
    p.say(&header(ctx, &store));
    p.say(&status_block(ctx, &report, Some(has_pin)));
    p.say("");
    let pin_words = if opts.separate_pins {
        "your FIDO2 PIN"
    } else {
        "your PIN"
    };
    tell(
        p,
        &format!(
            "yb will create a store protected by the {short}'s FIDO2 application: each secret \
             needs {pin_words} and a touch."
        ),
    );
    stop_if_blocked(ctx, &report).with_context(|| nothing_changed(family))?;
    let rules =
        KeyRules::for_device(ctx, opts.algorithm).with_context(|| nothing_changed(family))?;

    // 2. The current values, when the device doesn't report them as the
    // factory ones (PIV PIN, management key, FIDO2 PIN), then the new
    // ones (spec 0059 S1).
    let (mut credentials, fido2_current, new_fido2, current_key) = {
        let p = &mut Section::new(p);
        let (mut credentials, must_change) = ask_piv_pin(ctx, &report, p, opts)?;
        let current_key = wizard::management_key(ctx, p)?;
        let fido2_current = if has_pin {
            Some(wizard::fido2_pin(ctx, &open, p)?)
        } else {
            None
        };
        let new_fido2 = if opts.separate_pins {
            if must_change {
                tell(p, "yb requires you to change the PIV PIN.");
                credentials.new_pin = Some(wizard::new_pin(p, family, PinKind::Piv)?);
            }
            // A FIDO2 PIN of its own (spec 0055).
            match &fido2_current {
                None => Some(ask_new_fido2_pin(p)?),
                Some(_) => None,
            }
        } else {
            // One PIN: a factory PIN, no FIDO2 PIN, or two different PINs
            // need a new common one.
            let differ = fido2_current
                .as_ref()
                .is_none_or(|fido2| **fido2 != credentials.pin);
            if must_change || differ {
                tell(
                    p,
                    "yb requires you to set the PIN and FIDO2 PIN to the same value.",
                );
                credentials.new_pin = Some(wizard::new_pin(p, family, PinKind::Common)?);
            }
            None
        };
        ask_puk(ctx, &report, p, opts, &mut credentials)?;
        (credentials, fido2_current, new_fido2, current_key)
    };

    // 3. The management key (spec 0059 S1, spec 0060).
    let key_plan = choose_management_key(ctx, &mut Section::new(p), &rules, current_key)?;

    // 4. Size (the device's maximum, spec 0055 S7), plan, confirmation.
    let object_count = family.profile().store.pq_max_chunks;
    let mut items: Vec<String> = Vec::new();
    items.extend(credentials_item(&credentials));
    if fido2_current.is_none() && opts.separate_pins {
        items.push("set the FIDO2 PIN".to_owned());
    }
    items.push(key_plan.plan_item());
    items.extend(kept_factory_item(&credentials));
    match EraseStep::from_store(&store) {
        EraseStep::Blobs(names) => items.push(format!(
            "erase the current store ({} blob{})",
            names.len(),
            if names.len() == 1 { "" } else { "s" }
        )),
        EraseStep::Empty | EraseStep::Unreadable => {
            items.push("erase the current store".to_owned())
        }
        EraseStep::NoStore => {}
    }
    items.push(format!(
        "create the store ({object_count} slots, 2 touches)"
    ));
    p.say("");
    tell(p, &plan_sentence(&items));
    confirm(family, ctx.serial(), &store, p)?;

    // 5. Execution (spec 0055 S8, spec 0059 S1): the FIDO2 half first, the
    // two touches with the FIDO2 PIN as it is (set first only where there
    // is none, which the credential may need), so that a missed touch
    // changes nothing on the PIV side; then the PIN, the PUK, the
    // management key and the FIDO2 PIN; then the store.
    if !ctx.quiet {
        p.say("");
    }
    let (key, algo) = key_plan.final_key(ctx)?;
    let final_pin = Zeroizing::new(credentials.final_pin().to_owned());
    let mut done: Vec<String> = Vec::new();
    // Confirmed: the changes, with the device open, and no more questions.
    let device = open().with_context(|| nothing_changed(family))?;
    let touch_pin: Zeroizing<String> = match (&fido2_current, opts.separate_pins) {
        (Some(current), _) => current.clone(),
        (None, separate) => {
            let pin = if separate {
                new_fido2.clone().expect("asked above")
            } else {
                final_pin.clone()
            };
            device
                .set_pin(&pin)
                .with_context(|| nothing_changed(family))?;
            done.push("setting the FIDO2 PIN".to_owned());
            pin
        }
    };
    ctx.set_fido2_pin(&touch_pin);
    let line = p.line_writer();
    wizard::count_touches(ctx, 2, line);
    let descriptor = prepare_post_quantum_descriptor(
        &device,
        &touch_pin,
        &key,
        algo,
        object_count,
        &*ctx.on_touch,
    )
    .context("formatting the store")
    .with_context(|| stopped(&done, family))?;

    done.extend(credentials.apply(ctx, p)?);
    apply_management_key(ctx, p, &key_plan).with_context(|| stopped(&done, family))?;
    if key_plan.change.is_some() {
        done.push("changing the management key".to_owned());
    } else if !key_plan.current.kept {
        done.push("keeping the management key on the device".to_owned());
    }
    let fido2_pin: Zeroizing<String> = match (&fido2_current, opts.separate_pins) {
        (Some(current), true) => current.clone(),
        (Some(old), false) if **old != *final_pin => {
            device
                .change_pin(old, &final_pin)
                .with_context(|| stopped(&done, family))?;
            final_pin.clone()
        }
        _ => touch_pin.clone(),
    };
    ctx.set_fido2_pin(&fido2_pin);
    if !ctx.quiet {
        let mut changed = Vec::new();
        if credentials.new_pin.is_some() {
            changed.push("PIN");
        }
        if credentials.new_puk.is_some() {
            changed.push("PUK");
        }
        if key_plan.change.is_some() {
            changed.push("management key");
        }
        if let Some(line) = changed_line(&changed) {
            p.say(&line);
        }
    }
    yb_core::store::Store::format_post_quantum(&ctx.reader, ctx.piv.as_ref(), descriptor, &key)
        .context("formatting the store")
        .with_context(|| stopped(&done, family))?;
    if !ctx.quiet {
        p.say("");
        closing(ctx, p, opts.separate_pins, &credentials.kept_factory);
    }
    Ok(())
}

/// The context of a failure after some changes were made.
fn stopped(done: &[String], family: yb_core::piv::DeviceFamily) -> String {
    if done.is_empty() {
        nothing_changed(family)
    } else {
        format!("yb format stopped; already done: {}", done.join(", "))
    }
}

fn ask_new_fido2_pin(p: &mut dyn Prompter) -> Result<Zeroizing<String>> {
    loop {
        let pin = Zeroizing::new(
            p.ask_secret("New FIDO2 PIN (at least 6 characters; protects this store): ")?,
        );
        if pin.chars().count() < MIN_NEW_PIN || pin.len() > 63 {
            p.say("The FIDO2 PIN must have 6 to 63 characters.");
            continue;
        }
        let again = Zeroizing::new(p.ask_secret("New FIDO2 PIN again: ")?);
        if *again != *pin {
            p.say("The two PINs differ.");
            continue;
        }
        return Ok(pin);
    }
}

fn confirm(
    family: yb_core::piv::DeviceFamily,
    serial: &str,
    store: &StorePresence,
    p: &mut dyn Prompter,
) -> Result<()> {
    let destroys = match EraseStep::from_store(store) {
        EraseStep::Blobs(names) => Some(format!("{} blob(s)", names.len())),
        EraseStep::Unreadable => Some("an unreadable store".to_owned()),
        EraseStep::NoStore | EraseStep::Empty => None,
    };
    let cancelled = || -> anyhow::Error { crate::cli::guided::Cancelled.into() };
    match destroys {
        Some(what) => {
            p.say(&format!("This will destroy {what} on {family} {serial}."));
            let answer = p.ask(&format!(
                "Type the serial number of this {family} to confirm: "
            ))?;
            if answer.trim() != serial {
                p.say("Cancelled: nothing was changed.");
                return Err(cancelled());
            }
        }
        None => {
            let answer = p.ask("Proceed? [Y/n] ")?;
            if matches!(answer.trim().to_ascii_lowercase().as_str(), "n" | "no") {
                p.say("Cancelled: nothing was changed.");
                return Err(cancelled());
            }
        }
    }
    Ok(())
}
