// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! How yb's guided text looks (spec 0059 S2, S3): prose wrapped to the
//! terminal, at most 80 columns, with balanced lines; one touch prompt per
//! device family; the devices' short names.

use yb_core::piv::DeviceFamily;

/// The widest yb's prose gets, whatever the terminal (spec 0059 S2).
pub const MAX_WIDTH: usize = 80;

/// The width for prose: the terminal's (standard error's), at most
/// [`MAX_WIDTH`]; [`MAX_WIDTH`] when it can't be told.
pub fn terminal_width() -> usize {
    match crossterm::terminal::size() {
        Ok((cols, _)) if cols > 0 => usize::from(cols).min(MAX_WIDTH),
        _ => MAX_WIDTH,
    }
}

/// A word and the spaces before it in the source (one, or two after a
/// sentence).
struct Word<'a> {
    gap: usize,
    text: &'a str,
}

fn words(paragraph: &str) -> Vec<Word<'_>> {
    let mut out = Vec::new();
    let mut gap = 0;
    for piece in paragraph.split(' ') {
        if piece.is_empty() {
            gap += 1;
            continue;
        }
        out.push(Word {
            gap: if out.is_empty() { 0 } else { gap + 1 },
            text: piece,
        });
        gap = 0;
    }
    out
}

fn width_of(s: &str) -> usize {
    s.chars().count()
}

/// Greedy lines of at most `width` columns (a longer word stands alone).
fn greedy<'a>(words: &[Word<'a>], width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for w in words {
        if line.is_empty() {
            line.push_str(w.text);
        } else if width_of(&line) + w.gap + width_of(w.text) <= width {
            line.extend(std::iter::repeat_n(' ', w.gap));
            line.push_str(w.text);
        } else {
            lines.push(std::mem::take(&mut line));
            line.push_str(w.text);
        }
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

/// One paragraph, balanced (spec 0059 S2): the fewest lines that fit in
/// `width`, laid out at the narrowest width that keeps that many lines
/// and gives no earlier line shorter than the last, so that the lines are
/// about equal, the text reads top-heavy, and the last one is no
/// straggler.  Greedy filling gives the fewest lines for a width, so the
/// narrowest width is found by trying narrower ones, then widened until
/// the earlier lines are at least as long as the last.
pub fn wrap_paragraph(paragraph: &str, width: usize) -> Vec<String> {
    let words = words(paragraph);
    if words.is_empty() {
        return vec![String::new()];
    }
    let width = width.max(1);
    let lines = greedy(&words, width).len();
    let longest_word = words.iter().map(|w| width_of(w.text)).max().unwrap_or(1);
    let mut best = width;
    let mut narrower = width;
    while narrower > longest_word {
        narrower -= 1;
        if greedy(&words, narrower).len() > lines {
            break;
        }
        best = narrower;
    }
    // Widen until no earlier line is shorter than the last one.
    let laid = (best..=width)
        .map(|candidate| greedy(&words, candidate))
        .find(|laid| {
            let last = laid.last().map_or(0, |l| width_of(l));
            laid.len() == lines && laid[..lines - 1].iter().all(|l| width_of(l) >= last)
        })
        .unwrap_or_else(|| greedy(&words, best));
    // A no-break space binds two words (spec 0059 S2); it prints as a space.
    laid.into_iter().map(|l| l.replace('\u{a0}', " ")).collect()
}

/// Text of one or more paragraphs (separated by `\n`), each wrapped with
/// [`wrap_paragraph`].
pub fn wrap(text: &str, width: usize) -> String {
    text.split('\n')
        .map(|p| wrap_paragraph(p, width).join("\n"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The device's short name in sentences: "the eToken", "the YubiKey".
pub fn short_name(family: DeviceFamily) -> &'static str {
    match family {
        DeviceFamily::YubiKey => "YubiKey",
        DeviceFamily::ETokenFusion => "eToken",
    }
}

/// The eToken's wording for a missed touch (spec 0063 S1).
pub const ETOKEN_NO_TOUCH: &str = "no touch on the eToken in time: nothing was changed";

/// Before a command's first eToken touch prompt (spec 0063 S1): each
/// cycle listens only after about a second, and the eToken counts only a
/// press that starts while it listens (its tip blinks throughout).
pub const ETOKEN_TOUCH_HINT: &str = "(eToken: if your touch isn't taken, touch again)";

static TOUCH_HINT_GIVEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// [`ETOKEN_TOUCH_HINT`] the first time it is asked for on an eToken in
/// this process; `None` after, and on a YubiKey.
pub fn touch_hint_once(family: DeviceFamily) -> Option<&'static str> {
    use std::sync::atomic::Ordering;
    (family == DeviceFamily::ETokenFusion && !TOUCH_HINT_GIVEN.swap(true, Ordering::Relaxed))
        .then_some(ETOKEN_TOUCH_HINT)
}

/// Say on standard error that the key waits for a touch: one wording per
/// family, in every command (spec 0059 S3).
pub fn announce_touch(family: DeviceFamily) {
    if let Some(hint) = touch_hint_once(family) {
        eprintln!("{hint}");
    }
    eprintln!("{}", touch_prompt(family, None));
}

/// An error's text for a report line: the eToken's wording for a missed
/// touch (spec 0063 S1), else the error as it is.
pub fn error_text(family: DeviceFamily, e: &anyhow::Error) -> String {
    // No FIDO2 on Windows (legacy stores only, spec 0028 D9).
    #[cfg(not(windows))]
    {
        use yb_core::fido2::Fido2Error;
        let no_touch = e
            .chain()
            .any(|c| c.downcast_ref::<Fido2Error>() == Some(&Fido2Error::NoTouch));
        if family == DeviceFamily::ETokenFusion && no_touch {
            return ETOKEN_NO_TOUCH.to_owned();
        }
    }
    #[cfg(windows)]
    let _ = family;
    format!("{e:#}")
}

/// The touch prompt (spec 0059 S3), the same in every command: "Touch the
/// tip of the eToken…" or "Touch your YubiKey…", with " (N of M)" when the
/// command needs several touches.
pub fn touch_prompt(family: DeviceFamily, count: Option<(u32, u32)>) -> String {
    let what = match family {
        DeviceFamily::ETokenFusion => "the tip of the eToken",
        DeviceFamily::YubiKey => "your YubiKey",
    };
    match count {
        Some((n, total)) if total > 1 => format!("Touch {what} ({n} of {total})…"),
        _ => format!("Touch {what}…"),
    }
}

/// Whether SafeNet Authentication Client runs here (spec 0059 S2): its
/// socket `/tmp/SACSrv`, or a process named `SACSrv`.
pub fn sac_detected() -> bool {
    std::path::Path::new("/tmp/SACSrv").exists() || sac_process_running()
}

/// A process named `SACSrv` (Linux: its `/proc/<pid>/comm`).
#[cfg(target_os = "linux")]
fn sac_process_running() -> bool {
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return false;
    };
    dir.flatten().any(|entry| {
        std::fs::read_to_string(entry.path().join("comm")).is_ok_and(|comm| comm.trim() == "SACSrv")
    })
}

/// Elsewhere only the socket is checked.
#[cfg(not(target_os = "linux"))]
fn sac_process_running() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn earlier_lines_are_not_shorter_than_the_last() {
        let puk = "⚠ Make sure the PUK isn't the factory one (12345678): anyone who knows it \
                   can reset your PIN.";
        assert_eq!(
            wrap_paragraph(puk, 80),
            [
                "⚠ Make sure the PUK isn't the factory one (12345678):",
                "anyone who knows it can reset your PIN.",
            ]
        );
    }

    #[test]
    fn the_intro_wraps_as_the_mock_up() {
        let intro = "yb will create a store protected by the eToken's FIDO2 application: each \
                     secret needs your PIN and a touch.";
        assert_eq!(
            wrap_paragraph(intro, 80),
            [
                "yb will create a store protected by the eToken's FIDO2",
                "application: each secret needs your PIN and a touch.",
            ]
        );
        // A paragraph that takes three lines: balanced, no straggler.
        let closing = "Your PIN protects it.  If the PIN is lost or blocked, or the eToken is \
                       reset, the store is lost for good: there is no recovery.  Back up your \
                       secrets.";
        assert_eq!(
            wrap_paragraph(closing, 60),
            [
                "Your PIN protects it.  If the PIN is lost or blocked,",
                "or the eToken is reset, the store is lost for good:",
                "there is no recovery.  Back up your secrets.",
            ]
        );
    }

    #[test]
    fn short_text_stays_on_one_line() {
        assert_eq!(wrap_paragraph("Proceed?", 80), ["Proceed?"]);
        assert_eq!(wrap("a b\n\nc", 80), "a b\n\nc");
    }

    #[test]
    fn a_long_word_stands_alone() {
        let lines = wrap_paragraph("a 0123456789 b", 5);
        assert_eq!(lines, ["a", "0123456789", "b"]);
    }

    #[test]
    fn touch_prompts() {
        assert_eq!(
            touch_prompt(DeviceFamily::ETokenFusion, Some((1, 2))),
            "Touch the tip of the eToken (1 of 2)…"
        );
        assert_eq!(
            touch_prompt(DeviceFamily::YubiKey, None),
            "Touch your YubiKey…"
        );
        assert_eq!(
            touch_prompt(DeviceFamily::YubiKey, Some((1, 1))),
            "Touch your YubiKey…"
        );
    }
}
