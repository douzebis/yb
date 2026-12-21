// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Reading a secret (a PIN, a key) from the terminal, showing `●` for each
//! character typed (spec 0059 S2): the user sees that keys are taken and
//! how many, never which.  Backspace erases the last one, Ctrl-U all of
//! them, Enter ends, Ctrl-C and Ctrl-D (on an empty line) cancel.  The
//! terminal is restored whatever happens.  Without a terminal (input from
//! a pipe), the line is read as before, without echo.

use std::io::{IsTerminal, Write};

use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::terminal;
use yb_core::Zeroizing;

/// What is shown for each character typed.
pub const MASK: char = '●';

/// Puts the terminal back in its normal mode when dropped.
struct RawMode;

impl RawMode {
    fn enable() -> Result<Self> {
        terminal::enable_raw_mode()?;
        Ok(Self)
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
    }
}

/// Ask for a secret after `prompt` (written to standard error).
pub fn read_secret(prompt: &str) -> Result<Zeroizing<String>> {
    if !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
        return Ok(Zeroizing::new(rpassword::prompt_password(prompt)?));
    }
    let mut err = std::io::stderr();
    write!(err, "{prompt}")?;
    err.flush()?;
    let mut secret = Zeroizing::new(String::new());
    let outcome = {
        let _raw = RawMode::enable()?;
        read_masked(&mut secret, &mut err)
    };
    // Raw mode is off again: end the line in the normal way.
    writeln!(err)?;
    outcome?;
    Ok(secret)
}

/// The key loop, in raw mode: each key edits `secret` and the mask.
fn read_masked(secret: &mut String, err: &mut impl Write) -> Result<()> {
    loop {
        let Event::Key(KeyEvent {
            code,
            modifiers,
            kind,
            ..
        }) = event::read()?
        else {
            continue;
        };
        if kind == KeyEventKind::Release {
            continue;
        }
        let ctrl = modifiers.contains(KeyModifiers::CONTROL);
        match code {
            KeyCode::Enter => return Ok(()),
            KeyCode::Char('c') if ctrl => anyhow::bail!("cancelled"),
            KeyCode::Char('d') if ctrl && secret.is_empty() => {
                anyhow::bail!("no answer (input closed)")
            }
            KeyCode::Char('u') if ctrl => {
                for _ in 0..secret.chars().count() {
                    write!(err, "\x08 \x08")?;
                }
                // The bytes stay in the buffer until `Zeroizing` wipes it
                // (capacity included) when the secret is dropped.
                secret.clear();
            }
            // Some terminals send Backspace as Ctrl-H.
            KeyCode::Backspace => erase_one(secret, err)?,
            KeyCode::Char('h') if ctrl => erase_one(secret, err)?,
            KeyCode::Char(c) if !ctrl => {
                secret.push(c);
                write!(err, "{MASK}")?;
            }
            _ => {}
        }
        err.flush()?;
    }
}

/// Erase the last character typed, and its mask.
fn erase_one(secret: &mut String, err: &mut impl Write) -> Result<()> {
    if secret.pop().is_some() {
        write!(err, "\x08 \x08")?;
    }
    Ok(())
}
