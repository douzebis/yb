// SPDX-FileCopyrightText: 2025-2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

use anyhow::{bail, Result};
use clap::Args;
use clap_complete::engine::{ArgValueCompleter, PathCompleter};
use std::collections::HashMap;
use std::io::Read;
use std::path::PathBuf;
pub use yb_core::orchestrator::{bytes_for, objects_for, MEMORY_MARGIN};
use yb_core::session::PutOptions;
use yb_core::{Context, SecretOp};

use crate::cli::util::{open_session, with_pin, ExitStatus, StatusError};

#[derive(Args, Debug)]
pub struct StoreArgs {
    /// Source files to store.  Blob name defaults to each file's basename.
    /// If no files are given, payload is read from stdin (requires --name).
    #[arg(add = ArgValueCompleter::new(PathCompleter::file()))]
    pub files: Vec<PathBuf>,

    /// Override blob name (required when reading from stdin; only valid with a single file).
    #[arg(short = 'n', long = "name")]
    pub name: Option<String>,

    /// Encrypt the blob (default).
    #[arg(
        short = 'e',
        long = "encrypted",
        default_value_t = true,
        overrides_with = "unencrypted"
    )]
    pub encrypted: bool,

    /// Store the blob unencrypted.
    #[arg(short = 'u', long = "unencrypted")]
    pub unencrypted: bool,

    /// Skip compression (useful for already-compressed data).
    #[arg(long = "no-compress")]
    pub no_compress: bool,
}

pub fn run(ctx: &Context, args: &StoreArgs) -> Result<()> {
    let mut session = open_session(ctx)?;
    crate::cli::util::warn_legacy_store(ctx, session.store());
    // The PIV credentials protect legacy stores only (spec 0024, 0028).
    if !session.store().kind.is_post_quantum() {
        ctx.enforce_default_policy(SecretOp::Store)?;
    }
    let encrypted = !args.unencrypted;
    let options = PutOptions {
        encrypt: encrypted,
        compress: !args.no_compress,
        if_unchanged: false,
    };

    // Build list of (blob_name, payload) pairs.
    let entries: Vec<(String, Vec<u8>)> = if args.files.is_empty() {
        // Stdin mode: --name required.
        let name = args
            .name
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("--name is required when reading from stdin"))?
            .to_owned();
        let mut buf = Vec::new();
        std::io::stdin().read_to_end(&mut buf)?;
        vec![(name, buf)]
    } else {
        if args.name.is_some() && args.files.len() > 1 {
            bail!("--name can only be used with a single file");
        }
        let mut entries = Vec::with_capacity(args.files.len());
        for path in &args.files {
            let name = if let Some(ref n) = args.name {
                n.clone()
            } else {
                path.file_name()
                    .and_then(|n| n.to_str())
                    .map(|s| s.to_owned())
                    .ok_or_else(|| anyhow::anyhow!("cannot derive blob name from {:?}", path))?
            };
            let payload = std::fs::read(path)?;
            entries.push((name, payload));
        }

        // Detect basename collisions before writing anything.
        let mut seen: HashMap<&str, &PathBuf> = HashMap::new();
        for (i, (name, _)) in entries.iter().enumerate() {
            if let Some(prev) = seen.get(name.as_str()) {
                bail!(
                    "duplicate blob name '{}' from '{}' and '{}'",
                    name,
                    prev.display(),
                    args.files[i].display()
                );
            }
            seen.insert(name.as_str(), &args.files[i]);
        }

        entries
    };

    // All or nothing, before the first write (S2).
    let sizes: Vec<(&str, usize)> = entries
        .iter()
        .map(|(name, payload)| (name.as_str(), payload.len()))
        .collect();
    session
        .check_room(&sizes, encrypted)
        .map_err(|e| StatusError::new(ExitStatus::StoreFull, format!("{e:#}")))?;

    // Each blob is protected before anything of it is written; on a store,
    // one touch per blob.
    for (name, payload) in &entries {
        with_pin(ctx, &mut session, |s, pin| {
            s.put(name, payload, pin, options, None)
        })?;
        report_stored(ctx, name, payload.len(), encrypted);
    }
    Ok(())
}

fn report_stored(ctx: &Context, name: &str, len: usize, encrypted: bool) {
    if !ctx.quiet {
        eprintln!(
            "Stored '{}' ({} bytes{})",
            name,
            len,
            if encrypted { ", encrypted" } else { "" }
        );
    }
}
