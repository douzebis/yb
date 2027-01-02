// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! The checker of event traces (spec 0066 S3.13.3): given the events that
//! several processes appended to one [`trace`](crate::trace) file, verify
//! the guarantees across them:
//!
//! - one holder of the turn at a time, and every exchange with a security
//!   key, and every FIDO2 device opened, inside its process's turn
//!   (invariant 0036);
//! - nothing sent to any security key while a touch request is pending
//!   (invariant 0027);
//! - admin alone: never beside a session, a mount, a data command or
//!   another admin (invariant 0037; the trace is of one security key).
//!
//! The processes must have ended: one that still holds something at the
//! end of the trace is a violation.

use std::collections::BTreeMap;

/// What a trace without violation contained.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TraceSummary {
    pub processes: usize,
    pub turns: usize,
    pub exchanges: usize,
    pub touches: usize,
    /// How many times admin held the use lock.
    pub admin: usize,
}

#[derive(Default)]
struct Checker {
    /// The process and thread that hold the turn.
    turn: Option<(u32, u64)>,
    /// Touch requests pending, by process.
    touches: BTreeMap<u32, usize>,
    /// Holds of the use lock, shared and alone, by process.
    shared: BTreeMap<u32, usize>,
    alone: BTreeMap<u32, usize>,
    /// FIDO2 devices open, by process.
    fido2: BTreeMap<u32, usize>,
    summary: TraceSummary,
    violations: Vec<String>,
}

/// Verify a trace: what it contained, or each violation found, in words.
pub fn check_trace(text: &str) -> Result<TraceSummary, Vec<String>> {
    let mut events = Vec::new();
    for (i, line) in text.lines().enumerate() {
        match parse(line) {
            Some(e) => events.push(e),
            None => return Err(vec![format!("line {}: not an event: {line:?}", i + 1)]),
        }
    }
    // The file's order is that of the writes, which may differ from that of
    // the events when two processes write at once.  Stable: a process's
    // own events of the same instant keep their order.
    events.sort_by_key(|e| e.time);
    let mut checker = Checker::default();
    let start = events.first().map_or(0, |e| e.time);
    for event in &events {
        checker.event(event, (event.time - start) as f64 / 1e6);
    }
    checker.end();
    checker.summary.processes = events
        .iter()
        .map(|e| e.process)
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    if checker.violations.is_empty() {
        Ok(checker.summary)
    } else {
        Err(checker.violations)
    }
}

struct Line<'a> {
    time: u128,
    process: u32,
    thread: u64,
    name: &'a str,
}

fn parse(line: &str) -> Option<Line<'_>> {
    let mut words = line.split(' ');
    let event = Line {
        time: words.next()?.parse().ok()?,
        process: words.next()?.parse().ok()?,
        thread: words.next()?.parse().ok()?,
        name: words.next()?,
    };
    words.next().is_none().then_some(event)
}

fn add(counts: &mut BTreeMap<u32, usize>, process: u32) {
    *counts.entry(process).or_default() += 1;
}

/// One hold less; false if there was none.
fn take(counts: &mut BTreeMap<u32, usize>, process: u32) -> bool {
    let Some(n) = counts.get_mut(&process) else {
        return false;
    };
    *n -= 1;
    if *n == 0 {
        counts.remove(&process);
    }
    true
}

impl Checker {
    fn event(&mut self, e: &Line, ms: f64) {
        let p = e.process;
        let mut violation = |what: String| {
            self.violations
                .push(format!("at {ms:.3} ms, process {p}: {what}"));
        };
        match e.name {
            "turn.taken" => {
                self.summary.turns += 1;
                if let Some((other, _)) = self.turn {
                    violation(format!("took the turn while process {other} held it"));
                }
                self.turn = Some((p, e.thread));
            }
            "turn.released" => {
                if self.turn.is_some_and(|(holder, _)| holder == p) {
                    self.turn = None;
                } else {
                    violation("released a turn it didn't hold".to_owned());
                }
            }
            "piv.exchange" | "fido2.open" => {
                self.summary.exchanges += usize::from(e.name == "piv.exchange");
                let what = if e.name == "piv.exchange" {
                    "sent a command"
                } else {
                    "opened a FIDO2 device"
                };
                if self.turn.is_none_or(|(holder, _)| holder != p) {
                    violation(format!("{what} outside its turn"));
                }
                if let Some(toucher) = self.touches.keys().next() {
                    violation(format!("{what} during the touch of process {toucher}"));
                }
                if e.name == "fido2.open" {
                    add(&mut self.fido2, p);
                }
            }
            "fido2.close" => {
                if !take(&mut self.fido2, p) {
                    violation("closed a FIDO2 device it hadn't opened".to_owned());
                }
            }
            "touch.start" => {
                self.summary.touches += 1;
                if self.turn.is_none_or(|(holder, _)| holder != p) {
                    violation("asked for a touch outside its turn".to_owned());
                }
                add(&mut self.touches, p);
            }
            "touch.end" => {
                if !take(&mut self.touches, p) {
                    violation("ended a touch it hadn't started".to_owned());
                }
            }
            "use.shared" => {
                if let Some(admin) = self.alone.keys().next() {
                    violation(format!("used the key while process {admin} was admin"));
                }
                add(&mut self.shared, p);
            }
            "use.alone" => {
                self.summary.admin += 1;
                if let Some(user) = self.shared.keys().chain(self.alone.keys()).next() {
                    violation(format!("was admin while process {user} used the key"));
                }
                add(&mut self.alone, p);
            }
            "use.released" => {
                if !take(&mut self.alone, p) && !take(&mut self.shared, p) {
                    violation("released a use lock it didn't hold".to_owned());
                }
            }
            other => violation(format!("unknown event {other:?}")),
        }
    }

    fn end(&mut self) {
        let mut left = |process: &u32, what: &str| {
            self.violations
                .push(format!("at the end, process {process} still {what}"));
        };
        if let Some((holder, _)) = &self.turn {
            left(holder, "held the turn");
        }
        for p in self.touches.keys() {
            left(p, "waited for a touch");
        }
        for p in self.fido2.keys() {
            left(p, "had a FIDO2 device open");
        }
        for p in self.shared.keys().chain(self.alone.keys()) {
            left(p, "held the use lock");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A trace from "process event" words, one per microsecond.
    fn trace(events: &[(u32, &str)]) -> String {
        events
            .iter()
            .enumerate()
            .map(|(i, (p, e))| format!("{} {p} 1 {e}\n", i * 1000))
            .collect()
    }

    fn violations(events: &[(u32, &str)]) -> Vec<String> {
        check_trace(&trace(events)).unwrap_err()
    }

    #[test]
    fn turns_that_follow_each_other_pass() {
        let good = trace(&[
            (1, "use.shared"),
            (2, "use.shared"),
            (1, "turn.taken"),
            (1, "piv.exchange"),
            (1, "fido2.open"),
            (1, "touch.start"),
            (1, "touch.end"),
            (1, "piv.exchange"),
            (1, "fido2.close"),
            (1, "turn.released"),
            (2, "turn.taken"),
            (2, "piv.exchange"),
            (2, "turn.released"),
            (2, "use.released"),
            (1, "use.released"),
            (3, "use.alone"),
            (3, "use.released"),
        ]);
        let summary = check_trace(&good).unwrap();
        assert_eq!(
            summary,
            TraceSummary {
                processes: 3,
                turns: 2,
                exchanges: 3,
                touches: 1,
                admin: 1,
            }
        );
        // The file's order doesn't matter, the events' times do.
        let reversed: String = good.lines().rev().map(|l| format!("{l}\n")).collect();
        assert_eq!(check_trace(&reversed).unwrap(), summary);
    }

    #[test]
    fn each_guarantee_broken_is_found() {
        // 0036: two turns at once; a command outside a turn, or in
        // another's.
        let found = violations(&[
            (1, "turn.taken"),
            (2, "turn.taken"),
            (2, "turn.released"),
            (1, "turn.released"),
        ]);
        assert!(found[0].contains("while process 1 held it"), "{found:?}");
        assert!(violations(&[(1, "piv.exchange")])[0].contains("outside its turn"));
        let found = violations(&[
            (1, "turn.taken"),
            (2, "fido2.open"),
            (2, "fido2.close"),
            (1, "turn.released"),
        ]);
        assert!(found[0].contains("outside its turn"), "{found:?}");
        // 0027: anything during a touch, its own process's included.
        for p in [1, 2] {
            let found = violations(&[
                (1, "turn.taken"),
                (1, "touch.start"),
                (p, "piv.exchange"),
                (1, "touch.end"),
                (1, "turn.released"),
            ]);
            assert!(
                found.iter().any(|v| v.contains("during the touch")),
                "{found:?}"
            );
        }
        // 0037: admin beside a user, a user beside admin.
        let found = violations(&[
            (1, "use.shared"),
            (2, "use.alone"),
            (2, "use.released"),
            (1, "use.released"),
        ]);
        assert!(found[0].contains("was admin while process 1"), "{found:?}");
        let found = violations(&[
            (2, "use.alone"),
            (1, "use.shared"),
            (1, "use.released"),
            (2, "use.released"),
        ]);
        assert!(found[0].contains("while process 2 was admin"), "{found:?}");
    }

    #[test]
    fn what_is_left_held_and_what_is_not_an_event_are_found() {
        let found = violations(&[(1, "use.shared"), (1, "turn.taken")]);
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(check_trace("12 1 1\n").is_err());
        assert!(check_trace("12 1 1 turn.taken more\n").is_err());
        assert!(violations(&[(1, "nonsense")])[0].contains("unknown event"));
    }
}
