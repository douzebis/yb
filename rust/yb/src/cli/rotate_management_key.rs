// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! `yb rotate-management-key` (spec 0027): replace the management key with
//! a random one, kept on the security key and unlocked by the PIN, without
//! touching the store.

use anyhow::{Context as _, Result};
use clap::Args;
use yb_core::report::StorePresence;
use yb_core::Zeroizing;
use yb_core::{
    auxiliaries::{
        enable_pin_protected_management_key, generate_random_management_key, KeySwitch,
        ProtectionMode,
    },
    errors::YbError,
    Context, SecretOp,
};

use crate::cli::new_key::KeyRules;
use crate::cli::util::read_back_hint;

#[derive(Args, Debug, Default)]
pub struct RotateManagementKeyArgs {
    /// The new key's algorithm: aes128, aes192, aes256 or 3des [default:
    /// the strongest the device supports: AES-256 on a YubiKey from
    /// firmware 5.4; an eToken keeps its own].
    #[arg(long = "management-key-algorithm", value_enum)]
    pub management_key_algorithm: Option<crate::cli::new_key::AlgorithmArg>,
}

pub fn run(ctx: &Context, args: &RotateManagementKeyArgs) -> Result<()> {
    // A store of the current mechanism uses the device's own key (spec
    // 0028, D7).
    if let StorePresence::Present(store) = StorePresence::probe(&ctx.reader, ctx.piv.as_ref()) {
        if store.kind.is_post_quantum() {
            anyhow::bail!(
                "this store uses your own management key; change it with ykman, then run \
                 `yb management-key set`"
            );
        }
    }
    // The new key's algorithm: the strongest the device supports, or the
    // one forced, checked before anything (spec 0060 S2, S3, S6).
    let rules = KeyRules::for_device(ctx, args.management_key_algorithm.map(|a| a.algo()))
        .with_context(|| format!("nothing was changed on the {}", ctx.family()))?;
    let (old_key, old_key_in_printed, was_stored) =
        preflight(ctx).with_context(|| format!("nothing was changed on the {}", ctx.family()))?;

    // The switch: spec 0022 B1.
    let (reader, piv) = (ctx.reader.as_str(), ctx.piv.as_ref());
    let algo = rules.random_algo();
    let new_key = generate_random_management_key(algo);
    crate::cli::util::warn_close_sac(ctx);
    enable_pin_protected_management_key(
        reader,
        piv,
        &KeySwitch {
            old_key: &old_key,
            old_key_in_printed,
            new_key: &new_key,
            algo,
            clearing_legacy_flag: ctx.protection == ProtectionMode::LegacyOrPukBlocked,
        },
    )?;

    if !ctx.quiet {
        if was_stored {
            eprintln!("Management key rotated ({algo}).");
        } else {
            eprintln!(
                "Management key replaced, and now kept on the {}, unlocked by your PIN ({algo}).",
                ctx.family()
            );
        }
        eprintln!("{}", read_back_hint(ctx.family()));
    }
    Ok(())
}

/// Spec 0027 §2: checks that write nothing.  Returns the current key,
/// whether PRINTED holds it (§3a), and whether it is already stored there
/// (spec 0023 §3a).
fn preflight(ctx: &Context) -> Result<(Zeroizing<String>, bool, bool)> {
    ctx.ensure_supported_protection()?;
    ctx.enforce_default_policy(SecretOp::RotateManagementKey)?;
    let pin = ctx.require_pin()?.ok_or_else(|| {
        YbError::new("a PIN is needed to change the management key")
            .fix("set YB_PIN, use --pin-stdin, or run yb in a terminal")
    })?;
    ctx.piv.verify_pin(&ctx.reader, &pin)?;
    let old_key = ctx.management_key_for_write()?;
    let old_key_in_printed = ctx.management_key_in_printed()?;
    let was_stored = ctx.management_key_protected()?;
    Ok((old_key, old_key_in_printed, was_stored))
}
