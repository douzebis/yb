// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Test tool: a stream of `yb self-test --jobs N --client` through the Rust
//! API (spec 0066 S3.13.3).  One session, which keeps the management key;
//! one request a line on its input, one answer a line on its output, as
//! `yb/src/cli/self_test_jobs.rs` describes them.  Built by
//! `scripts/check-self-test-jobs`, not shipped.

use std::error::Error;
use std::io::{BufRead as _, Write as _};
use yubiblob::{ErrorKind, OpenOptions, Pin, RemoveOptions, Session, StoreOptions};

fn to_hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(text: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    if text.len() % 2 != 0 || !text.is_ascii() {
        return Err("not hexadecimal".into());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(&text[i..i + 2], 16)?))
        .collect()
}

/// The answer to one request.
fn answer(session: &mut Session, pin: &Pin, request: &str) -> Result<String, Box<dyn Error>> {
    let words: Vec<&str> = request.split(' ').collect();
    let done = match words[..] {
        ["refresh"] => session.refresh(None).map(|()| "ok".to_owned()),
        ["list"] => {
            let names: Vec<String> = session.list().iter().map(|b| b.name().to_owned()).collect();
            Ok(format!("ok {}", names.join(" ")))
        }
        ["fetch", name] => session
            .fetch(name, Some(pin), None)
            .map(|content| format!("ok {}", to_hex(content.as_ref()))),
        ["store", name, flags, content] => {
            let options = StoreOptions::new()
                .encrypt(flags.contains('e'))
                .if_unchanged(flags.contains('u'));
            session
                .store(name, &from_hex(content)?, Some(pin), &options, None)
                .map(|()| "ok".to_owned())
        }
        ["remove", name] => session
            .remove(name, Some(pin), &RemoveOptions::new(), None)
            .map(|()| "ok".to_owned()),
        _ => return Err(format!("not a request: {request:.40}").into()),
    };
    match done {
        Ok(answer) => Ok(answer),
        Err(e) => match e.kind() {
            ErrorKind::NotFound => Ok("missing".to_owned()),
            ErrorKind::StoreFull => Ok("full".to_owned()),
            ErrorKind::Changed => Ok("changed".to_owned()),
            _ => Err(e.into()),
        },
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let serial = std::env::args().nth(1).ok_or("usage: stream <serial>")?;
    let pin = Pin::new(std::env::var("YB_PIN")?);
    let options = OpenOptions::new().cache_management_key(true);
    let mut session = Session::open(Some(&serial), &options, None)?;
    let mut output = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let reply = answer(&mut session, &pin, &line?)
            .unwrap_or_else(|e| format!("error {}", e.to_string().replace('\n', " ")));
        writeln!(output, "{reply}")?;
        output.flush()?;
    }
    Ok(())
}
