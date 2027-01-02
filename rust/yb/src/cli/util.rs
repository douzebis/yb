// SPDX-FileCopyrightText: 2025, 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Shared CLI helpers.

use anyhow::{bail, Result};
use globset::GlobBuilder;
use std::collections::HashSet;
use yb_core::session::{
    kind_of, Kind, PinKind, StoreSession, StoreUnreadable, TouchObserver, TouchReason,
};

// ---------------------------------------------------------------------------
// Exit statuses (spec 0032)
// ---------------------------------------------------------------------------

/// yb's exit statuses besides 0 (success) and 1 (any other error), so that
/// callers need not parse messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitStatus {
    /// A blob name or pattern matched nothing (`fetch`, `rm` without `-f`).
    NotFound = 2,
    /// The store has no room for the blob; it was not written (`store`).
    StoreFull = 3,
    /// An integrity check failed on a post-quantum store (spec 0028):
    /// checksum, seal or management key; nothing was returned or written.
    Integrity = 4,
}

/// An error that ends yb with a specific [`ExitStatus`].
#[derive(Debug)]
pub struct StatusError {
    pub status: ExitStatus,
    message: String,
}

impl std::fmt::Display for StatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for StatusError {}

impl StatusError {
    pub fn new(status: ExitStatus, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

/// The exit status for `err`: its [`StatusError`]'s, 3 for a store that
/// another program filled since yb's own check, 4 for a failed integrity
/// check of a post-quantum store, or 1.
pub fn exit_status(err: &anyhow::Error) -> i32 {
    if let Some(e) = err.chain().find_map(|e| e.downcast_ref::<StatusError>()) {
        return e.status as i32;
    }
    if kind_of(err).0 == Kind::StoreFull {
        return ExitStatus::StoreFull as i32;
    }
    // A touch request ended by a signal: 128 + the signal (spec 0063 S2).
    // No FIDO2 on Windows.
    #[cfg(not(windows))]
    if let Some(t) = err
        .chain()
        .find_map(|e| e.downcast_ref::<yb_core::fido2::TouchInterrupted>())
    {
        return t.signal.map_or(1, |s| 128 + s);
    }
    #[cfg(not(windows))]
    if err.chain().any(|e| {
        e.downcast_ref::<yb_core::orchestrator::post_quantum::IntegrityError>()
            .is_some()
    }) {
        return ExitStatus::Integrity as i32;
    }
    1
}

// ---------------------------------------------------------------------------
// Signature verdict
// ---------------------------------------------------------------------------

// The verdicts and the check live in yb-core (specs 0017, 0033).
pub use yb_core::orchestrator::{check_blob_signature, SigVerdict};

// ---------------------------------------------------------------------------
// Name quoting (spec 0018)
// ---------------------------------------------------------------------------

/// Return true if `name` contains any byte outside the safe ASCII set:
/// `a–z A–Z 0–9 . - _ + , / :`
///
/// All safe characters are ASCII, so iterating bytes is both correct and
/// sufficient — any non-ASCII byte will fail the match and trigger quoting.
fn needs_quoting(name: &str) -> bool {
    name.bytes().any(|b| !matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'_' | b'+' | b',' | b'/' | b':'))
}

/// Return the name as it should appear in `yb ls` output.
///
/// Names in the safe set are returned unchanged.  All other names are
/// wrapped in POSIX single quotes, with embedded `'` escaped as `'\''`.
pub fn quote_name(name: &str) -> String {
    if !needs_quoting(name) {
        return name.to_owned();
    }
    let escaped = name.replace('\'', r"'\''");
    format!("'{escaped}'")
}

/// Resolve a list of glob/literal patterns against a list of blob names.
///
/// - Glob patterns (`*`, `?`, `[`) expand to all matching names.
/// - Literal names must exist unless `ignore_missing` is true.
/// - Result is deduplicated and preserves first-seen order.
pub fn resolve_patterns(
    patterns: &[String],
    blob_names: &[String],
    ignore_missing: bool,
) -> Result<Vec<String>> {
    let mut result: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for pattern in patterns {
        let is_glob = pattern.chars().any(|c| matches!(c, '*' | '?' | '['));
        if is_glob {
            let glob = GlobBuilder::new(pattern)
                .case_insensitive(false)
                .build()?
                .compile_matcher();
            let hits: Vec<&str> = blob_names
                .iter()
                .filter(|n| glob.is_match(n.as_str()))
                .map(|n| n.as_str())
                .collect();
            if hits.is_empty() {
                if ignore_missing {
                    continue;
                }
                return Err(StatusError::new(
                    ExitStatus::NotFound,
                    format!("pattern '{pattern}' matched no blobs"),
                )
                .into());
            }
            for name in hits {
                if seen.insert(name.to_owned()) {
                    result.push(name.to_owned());
                }
            }
        } else {
            if !blob_names.iter().any(|n| n == pattern) {
                if ignore_missing {
                    continue;
                }
                return Err(StatusError::new(
                    ExitStatus::NotFound,
                    format!("blob '{pattern}' not found"),
                )
                .into());
            }
            if seen.insert(pattern.clone()) {
                result.push(pattern.clone());
            }
        }
    }

    Ok(result)
}

/// How to read back the management key yb keeps on the device, for the
/// rare case it is needed.  Never the key itself.
pub fn read_back_hint(family: yb_core::piv::DeviceFamily) -> String {
    match family {
        yb_core::piv::DeviceFamily::YubiKey => format!(
            "To read it back if ever needed: \
             yubico-piv-tool -a verify-pin -a read-object --id 0x{:06x}",
            yb_core::auxiliaries::OBJ_PRINTED
        ),
        // yubico-piv-tool selects PIV with the short AID, which the eToken
        // refuses (spec 0054).
        yb_core::piv::DeviceFamily::ETokenFusion => format!(
            "It is kept in the eToken's PRINTED object (0x{:06X}), readable with the PIN.",
            yb_core::auxiliaries::OBJ_PRINTED
        ),
    }
}

/// Before yb changes an eToken's management key (spec 0054 S2b): a SAC
/// tool still logged in with the old key would spend one of the token's
/// 16 tries on its next administrative operation.  Said only where SAC
/// runs (spec 0059 S2).
pub fn warn_close_sac(ctx: &yb_core::Context) {
    if ctx.family() == yb_core::piv::DeviceFamily::ETokenFusion
        && !ctx.quiet
        && crate::cli::text::sac_detected()
    {
        eprintln!(
            "Note: close SafeNet Authentication Client's tools first: one still logged in \
             with the old management key would spend one of the token's 16 tries."
        );
    }
}

// ---------------------------------------------------------------------------
// Legacy stores (spec 0058)
// ---------------------------------------------------------------------------

/// What yb says about a legacy store, once per command (spec 0058 S4).
#[cfg(not(windows))]
pub const LEGACY_STORE_WARNING: &str = "Warning: this is a legacy store: less secure, it relies \
     on public-key cryptography that a future quantum computer could break.  Consider moving its \
     blobs to a new store (yb format).";
/// What yb says about a legacy store, once per command (spec 0058 S4):
/// on Windows, the only kind of store yb makes for now.
#[cfg(windows)]
pub const LEGACY_STORE_WARNING: &str = "Warning: this is a legacy store: less secure, it relies \
     on public-key cryptography that a future quantum computer could break.";

/// The legacy-store warning, the first time a command reads a legacy
/// store and `quiet` is off; `None` otherwise (spec 0058 S4).
pub fn legacy_store_warning(quiet: bool, kind: &yb_core::store::StoreKind) -> Option<&'static str> {
    use std::sync::atomic::{AtomicBool, Ordering};
    static WARNED: AtomicBool = AtomicBool::new(false);
    if quiet || kind.is_post_quantum() || WARNED.swap(true, Ordering::Relaxed) {
        return None;
    }
    Some(LEGACY_STORE_WARNING)
}

/// A data command's session on the selected device (spec 0066 S3.3): it
/// reads the store, waits for its turn as the command does, and announces
/// its touches.
pub fn open_session(ctx: &yb_core::Context) -> Result<StoreSession> {
    let opened = StoreSession::on(ctx, yb_core::runtime::Wait::Unbounded);
    let mut session = opened.map_err(|e| {
        // What is wrong with the store, without the library's preamble.
        match e.downcast::<StoreUnreadable>() {
            Ok(unreadable) => unreadable.0,
            Err(e) => e,
        }
    })?;
    if !ctx.quiet {
        session.set_touch_observer(Some(Box::new(Announce(ctx.family()))));
    }
    Ok(session)
}

struct Announce(yb_core::piv::DeviceFamily);

impl TouchObserver for Announce {
    fn waiting(&mut self, _: TouchReason) {
        crate::cli::text::announce_touch(self.0);
    }
    fn done(&mut self) {}
}

/// Run `call`, a device call of `session`, without a PIN; if it needs one,
/// again with the PIN given to yb or typed now: nothing is held while the
/// user types (spec 0066 S3.9.2).  With no PIN at all, a legacy store's
/// call goes as far as the device allows.
pub fn with_pin<T>(
    ctx: &yb_core::Context,
    session: &mut StoreSession,
    mut call: impl FnMut(&mut StoreSession, Option<&str>) -> Result<T>,
) -> Result<T> {
    match call(session, None) {
        Err(e) if kind_of(&e).0 == Kind::PinRequired => {}
        done => return done,
    }
    let pin = match session.pin_kind() {
        PinKind::Piv => ctx.require_pin()?.map(yb_core::Zeroizing::new),
        PinKind::Fido2 => match ctx.require_fido2_pin()? {
            None => bail!("the PIN is required (prompt, --pin-stdin or YB_PIN)"),
            pin => pin,
        },
    };
    if pin.is_none() {
        session.go_without_pin();
    }
    call(session, pin.as_ref().map(|p| p.as_str()))
}

/// Print the legacy-store warning on standard error, once per command.
pub fn warn_legacy_store(ctx: &yb_core::Context, store: &yb_core::store::Store) {
    if let Some(warning) = legacy_store_warning(ctx.quiet, &store.kind) {
        eprintln!("{warning}");
    }
}

/// Ask a question on standard error and read the answer, shown as typed
/// (a management key, spec 0059 S2).
pub fn read_visible_line(prompt: &str) -> anyhow::Result<String> {
    use std::io::{BufRead, Write};
    let mut err = std::io::stderr();
    write!(err, "{prompt}")?;
    err.flush()?;
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line)? == 0 {
        anyhow::bail!("no answer (input closed)");
    }
    Ok(line.trim_end_matches(['\n', '\r']).to_owned())
}
