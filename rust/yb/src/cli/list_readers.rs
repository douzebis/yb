// SPDX-FileCopyrightText: 2025 - 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

use anyhow::Result;
use clap::Args;
use yb_core::{
    errors::{explain_pcsc, PcscCode},
    open_backend,
};

#[derive(Args, Debug)]
pub struct ListReadersArgs {}

/// Run list-readers without constructing a Context (works when no security key is connected).
pub fn run(_args: &ListReadersArgs) -> Result<()> {
    let readers = open_backend()?.list_readers()?;
    if readers.is_empty() {
        // Same explanation as "no security key found" elsewhere (spec 0025 §4);
        // still exit 0, as before.
        eprintln!("No PC/SC readers found.");
        if let Some(fix) = explain_pcsc(&PcscCode::NoReaders).and_then(|e| e.fix) {
            eprintln!("  Try: {fix}.");
        }
    } else if atty::is(atty::Stream::Stdout) {
        // In a terminal, what each reader holds (spec 0054 S10); piped,
        // the bare names, as before, for scripts.
        let devices = open_backend()?.list_devices().unwrap_or_default();
        for r in &readers {
            match devices.iter().find(|d| &d.reader == r) {
                Some(d) => {
                    let label = d
                        .label
                        .as_deref()
                        .map(|l| format!(", {l}"))
                        .unwrap_or_default();
                    // A serial another device shows too: the qualified
                    // form, which --serial takes (spec 0056 S1).
                    let shared = devices.iter().filter(|o| o.serial == d.serial).count() > 1;
                    let serial = if shared {
                        format!("{} (also shown by another device)", d.qualified_serial())
                    } else {
                        d.serial.clone()
                    };
                    println!(
                        "{r}\n    {} {}, serial {serial}{label}",
                        d.family,
                        super::picker::version_label(d),
                    );
                }
                None => println!("{r}"),
            }
        }
    } else {
        for r in &readers {
            println!("{r}");
        }
    }
    Ok(())
}
