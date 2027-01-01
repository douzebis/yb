// SPDX-FileCopyrightText: 2025 - 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

use anyhow::Result;
use chrono::{DateTime, Duration, Local, Utc};
use clap::Args;
use clap_complete::engine::ArgValueCompleter;
use globset::GlobBuilder;
use yb_core::Context;

use crate::cli::util::{quote_name, SigVerdict};
use crate::complete::complete_blob_names;

#[derive(Args, Debug)]
pub struct ListArgs {
    /// Glob pattern to filter blob names (default: all).
    #[arg(add = ArgValueCompleter::new(complete_blob_names))]
    pub pattern: Option<String>,

    /// Long format: flag, chunks, date, size, name.
    #[arg(short = 'l', long = "long")]
    pub long: bool,

    /// One name per line (default; explicit flag for scripting).
    #[arg(short = '1')]
    pub one_per_line: bool,

    /// Sort by modification time, newest first.
    #[arg(short = 't', long = "sort-time")]
    pub sort_time: bool,

    /// Reverse the sort order.
    #[arg(short = 'r', long = "reverse")]
    pub reverse: bool,
}

pub fn run(ctx: &Context, args: &ListArgs) -> Result<()> {
    let matcher = match &args.pattern {
        Some(pat) => {
            let glob = GlobBuilder::new(pat)
                .case_insensitive(false)
                .build()?
                .compile_matcher();
            Some(glob)
        }
        None => None,
    };

    let session = crate::cli::util::open_session(ctx)?;
    crate::cli::util::warn_legacy_store(ctx, session.store());
    let post_quantum = session.store().kind.is_post_quantum();
    // Only the legacy store says what it is (spec 0059: "store" and
    // "legacy store" are the only names).
    if !post_quantum && args.long {
        println!("legacy store");
    }

    let mut blobs = session.list();

    // Filter.
    if let Some(ref m) = matcher {
        blobs.retain(|b| m.is_match(&b.name));
    }

    // Sort.
    if args.sort_time {
        blobs.sort_by_key(|b| std::cmp::Reverse(b.mtime)); // newest first
    }
    // Default sort (by name ascending) is already applied by the session.

    if args.reverse {
        blobs.reverse();
    }

    let mut any_corrupted = false;
    for b in &blobs {
        // The check that needs no PIN, from the session's copy.
        let verdict = session.quick_check(&b.name);
        if verdict == Some(SigVerdict::Corrupted) {
            any_corrupted = true;
        }
        let displayed_name = quote_name(&b.name);
        // CORRUPTED alone; otherwise UNSIGNED and LEGACY (spec 0034 G4).
        let suffix = match verdict {
            Some(SigVerdict::Corrupted) => "  CORRUPTED".to_owned(),
            _ => {
                let mut s = String::new();
                if verdict == Some(SigVerdict::Unsigned) {
                    s.push_str("  UNSIGNED");
                }
                if b.is_legacy_encryption {
                    s.push_str("  LEGACY");
                }
                s
            }
        };
        if args.long {
            let enc_flag = if b.is_encrypted { '-' } else { 'P' };
            let date = format_mtime(b.mtime);
            println!(
                "{enc_flag} {:2}  {}  {:6}  {displayed_name}{suffix}",
                b.chunk_count, date, b.plain_size,
            );
        } else {
            println!("{displayed_name}{suffix}");
        }
    }

    if any_corrupted {
        // A post-quantum store's checksum (spec 0028): status 4.
        std::process::exit(if post_quantum { 4 } else { 1 });
    }

    Ok(())
}

fn format_mtime(unix: u32) -> String {
    if unix == 0 {
        return "            ".to_owned();
    }
    let dt: DateTime<Local> =
        DateTime::from(DateTime::<Utc>::from_timestamp(unix as i64, 0).unwrap());
    let now = Local::now();
    if now.signed_duration_since(dt) < Duration::days(180) {
        dt.format("%b %e %H:%M").to_string()
    } else {
        dt.format("%b %e  %Y").to_string()
    }
}
