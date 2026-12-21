// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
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
use yb_core::auxiliaries::{
    enable_pin_protected_management_key, generate_random_management_key, is_factory_management_key,
    KeySwitch, ProtectionMode,
};
use yb_core::errors::YbError;
use yb_core::fido2::{pairing, Device};
use yb_core::orchestrator::post_quantum::create_post_quantum_store;
use yb_core::report::StorePresence;
use yb_core::{Context, MgmtAlgo, Zeroizing};

use crate::cli::format::{EraseStep, FormatArgs};
use crate::cli::guided::{nothing_changed, Credentials, Prompter};
use crate::cli::util::quote_name;
use crate::cli::wizard;

/// yb's minimum for a new FIDO2 PIN (the YubiKey accepts 4).
const MIN_NEW_PIN: usize = 6;

const PIN_WARNING: &str = "The FIDO2 PIN has no unblocking code: 8 wrong PINs block it for \
                           good, and only a FIDO2 reset clears it, which destroys this store.  \
                           Keep backups.";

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
    if !ctx.quiet {
        eprintln!(
            "Formatted a quantum-safe store of {object_count} objects on {} {}.  Keep \
             backups: a FIDO2 or PIV reset destroys it.",
            ctx.family(),
            ctx.serial()
        );
    }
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
        .fix("drop them: `yb format` makes a quantum-safe store")
        .into());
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
            "Plan: a quantum-safe store of {object_count} objects on {} {}: create a FIDO2 \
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
    )
}

/// The guided format, once the user gave the PIV credentials (spec
/// 0055): the management key (a factory key is
/// replaced by a random one kept on the device, amending D7), the FIDO2
/// PIN, one plan, one confirmation, then the changes.
pub(crate) fn run_guided(
    ctx: &mut Context,
    p: &mut dyn Prompter,
    store: &StorePresence,
    mut credentials: Credentials,
) -> Result<()> {
    let family = ctx.family();
    // 1. The FIDO2 side of this security key.
    let device = pairing::open_paired(&ctx.device, ctx.piv_same_family(), &*ctx.on_touch)
        .with_context(|| nothing_changed(family))?;

    // 2. The management key, before the FIDO2 PIN: a key that can't be
    // used stops the flow first.
    let key = wizard::management_key(ctx, p)?;
    let algo = ctx
        .piv
        .management_key_algorithm(&ctx.reader)
        .with_context(|| nothing_changed(family))?;
    if key.factory {
        p.say(&format!(
            "That's the factory management key: yb will replace it with a random one, kept \
             on the {family} and unlocked by your PIV PIN; you'll never need to type it."
        ));
    }

    // 3. The FIDO2 PIN.
    p.say("");
    p.say(PIN_WARNING);
    let (pin, new_pin) = if device.has_pin() {
        ctx.check_fido2_pin_attempts(&device)
            .with_context(|| nothing_changed(family))?;
        let pin = match ctx.require_fido2_pin()? {
            Some(pin) => pin,
            None => Zeroizing::new(p.ask_secret("FIDO2 PIN: ")?),
        };
        (pin, false)
    } else {
        p.say(&format!("This {family} has no FIDO2 PIN yet: choose one."));
        let pin = loop {
            let pin = ask_new_fido2_pin(p)?;
            if *pin != credentials.final_pin() {
                break pin;
            }
            let answer =
                p.ask("Same as your PIV PIN: one leaked PIN would open both.  Keep it?  [y/N] ")?;
            if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                break pin;
            }
        };
        (pin, true)
    };

    // 4. Size (the device's maximum, spec 0055 S7), plan, confirmation.
    let object_count = ctx.family().profile().store.pq_max_chunks;
    let mut plan = vec![format!("Plan for {family} {}:", ctx.serial())];
    if credentials.new_pin.is_some() {
        plan.push("  - change the PIV PIN".to_owned());
    }
    if credentials.new_puk.is_some() {
        plan.push("  - change the PUK".to_owned());
    }
    if key.factory {
        plan.push(format!(
            "  - replace the factory management key ({}) with a random one, kept on the \
             {family} and unlocked by your PIV PIN",
            algo.name()
        ));
    } else {
        plan.push(format!(
            "  - keep your management key ({}){}",
            algo.name(),
            if key.kept {
                format!(", kept on the {family}")
            } else {
                String::new()
            }
        ));
    }
    if new_pin {
        plan.push("  - set the FIDO2 PIN".to_owned());
    }
    plan.push(format!(
        "  - create a quantum-safe store of {object_count} objects, protected by the \
         {family}'s FIDO2 application (two touches)"
    ));
    plan.push("  - backups are mandatory: a FIDO2 or PIV reset destroys the store".to_owned());
    if key.factory || key.kept {
        plan.push(
            "  - note: with the management key kept on the device, anyone with the PIV PIN \
             can delete blobs, though not read or forge them"
                .to_owned(),
        );
    }
    p.say("");
    p.say(&plan.join("\n"));
    confirm(family, ctx.serial(), store, p)?;

    // 5. Execution (spec 0055 S8): PIN, PUK, management key, FIDO2 PIN,
    // store.
    let mut done = credentials.apply(ctx, p)?;
    let key = if key.factory {
        let new_key = generate_random_management_key(algo);
        crate::cli::util::warn_close_sac(ctx);
        enable_pin_protected_management_key(
            &ctx.reader,
            ctx.piv.as_ref(),
            &KeySwitch {
                old_key: &key.key,
                old_key_in_printed: false,
                new_key: &new_key,
                algo,
                clearing_legacy_flag: ctx.protection == ProtectionMode::LegacyOrPukBlocked,
            },
        )
        .with_context(|| stopped(&done, family))?;
        done.push("replacing the management key".to_owned());
        if !ctx.quiet {
            p.say(&format!(
                "Management key replaced, kept on the {family}, unlocked by your PIV PIN."
            ));
        }
        new_key
    } else {
        key.key
    };
    if new_pin {
        device
            .set_pin(&pin)
            .with_context(|| stopped(&done, family))?;
        ctx.set_fido2_pin(&pin);
    }
    wizard::count_touches(ctx, 2);
    apply(ctx, &device, &pin, &key, algo, object_count)?;
    if !ctx.quiet {
        p.say(&format!(
            "Done.  Keep your PIV PIN, PUK and FIDO2 PIN.  The management key is {}.",
            if credentials.kept_factory {
                "on the device (the factory PIN or PUK was kept: change them soon)"
            } else {
                "kept on the device: you never need to type it"
            }
        ));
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
            let answer = p.ask("Proceed?  [Y/n] ")?;
            if matches!(answer.trim().to_ascii_lowercase().as_str(), "n" | "no") {
                p.say("Cancelled: nothing was changed.");
                return Err(cancelled());
            }
        }
    }
    Ok(())
}
