// SPDX-FileCopyrightText: 2025 - 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

use anyhow::Result;
use clap::Args;
use clap_complete::engine::ArgValueCompleter;
use yb_core::session::RemoveOptions;
use yb_core::{Context, SecretOp};

use crate::cli::util::{open_session, resolve_patterns, with_pin};
use crate::complete::complete_blob_names;

#[derive(Args, Debug)]
pub struct RemoveArgs {
    /// Blob name(s) or glob patterns to remove.
    #[arg(required = true, add = ArgValueCompleter::new(complete_blob_names))]
    pub patterns: Vec<String>,

    /// Silently skip patterns that match nothing; exit 0 even if nothing was removed.
    #[arg(short = 'f', long = "ignore-missing")]
    pub ignore_missing: bool,
}

pub fn run(ctx: &Context, args: &RemoveArgs) -> Result<()> {
    let mut session = open_session(ctx)?;
    crate::cli::util::warn_legacy_store(ctx, session.store());
    // The PIV credentials protect legacy stores only (spec 0024, 0028).
    if !session.store().kind.is_post_quantum() {
        ctx.enforce_default_policy(SecretOp::Remove)?;
    }

    let all_blob_names: Vec<String> = session.list().into_iter().map(|b| b.name).collect();

    // Resolve all patterns to a deduplicated list of blob names to remove.
    let to_remove = resolve_patterns(&args.patterns, &all_blob_names, args.ignore_missing)?;

    if to_remove.is_empty() {
        return Ok(());
    }

    // One write pass, heads first (spec 0031); on a store, one touch.
    let names: Vec<&str> = to_remove.iter().map(String::as_str).collect();
    with_pin(ctx, &mut session, |s, pin| {
        s.remove(&names, pin, RemoveOptions::default(), None)
    })?;

    if !ctx.quiet {
        for name in &to_remove {
            eprintln!("Removed '{name}'");
        }
    }

    Ok(())
}
