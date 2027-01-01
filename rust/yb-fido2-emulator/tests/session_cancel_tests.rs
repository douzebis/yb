// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0066 S3.8, S3.13.1: cancel tokens and a stopped program, ordered
//! by the seeded scheduler.
//!
//! - Invariant 0033: a token canceled at any step (waiting for the turn, at
//!   a touch, in between) ends only its own call, and a call that ends with
//!   `Canceled` wrote nothing.
//! - Invariant 0038: behind a program stopped while it holds the turn, a
//!   library call ends with `Busy`, nothing written; a yb command waits
//!   until that program goes on.
//!
//! (Linux, where a token ends a touch early.  One test: `YB_FIDO2_SOCKET`
//! is process-wide.)

#![cfg(target_os = "linux")]

mod held;

use held::{ServerTouches, Setup, PIN};
use std::sync::Arc;
use yb_core::fido2::socket::set_io_hooks;
use yb_core::piv::lock::ThreadLock;
use yb_core::piv::PivBackend;
use yb_core::runtime::turn::{set_test_hook, BOUND};
use yb_core::runtime::{Turn, Wait};
use yb_core::session::{kind_of, Kind, PutOptions, SessionOptions, StoreSession};
use yb_core::test_utils::fuzz::Scheduler;
use yb_core::Cancel;
use yb_fido2_emulator::Touch;

const CLIENTS: usize = 4;

/// A session, opened again while a stopped program is in the way.
fn session(setup: &Setup, wait: Wait) -> StoreSession {
    loop {
        let opened = StoreSession::with_backend(
            setup.piv.clone() as Arc<dyn PivBackend>,
            SessionOptions {
                wait,
                ..SessionOptions::default()
            },
        );
        match opened {
            Ok(s) => return s,
            Err(e) => assert_eq!(kind_of(&e).0, Kind::Busy, "{e:#}"),
        }
    }
}

/// A library that saves with a Cancel button: after each call, the key
/// holds what the answers say.
fn canceling(c: usize, sched: &Scheduler, setup: &Setup) -> Vec<String> {
    let mut s = session(setup, Wait::Bounded(BOUND));
    let mut expected = s.fetch_unencrypted("mine").ok().map(|(data, _)| data);
    let mut answers = Vec::new();
    for v in 0..5 {
        let data = format!("version {v}").into_bytes();
        let token = Cancel::new();
        sched.give_token(c, &token);
        let put = s.put(
            "mine",
            &data,
            Some(PIN),
            PutOptions::default(),
            Some(&token),
        );
        let canceled = sched.end_token(c);
        let kind = put.as_ref().err().map(|e| kind_of(e).0);
        match kind {
            None => expected = Some(data),
            Some(Kind::Canceled) => assert!(canceled, "Canceled without a cancel"),
            Some(Kind::NoTouch | Kind::Busy) => {}
            // The emulator ends a touch as an eToken does, with an error
            // frame, which libfido2 reports so on a YubiKey.
            Some(Kind::Internal)
                if format!("{:#}", put.as_ref().unwrap_err()).contains("FIDO_ERR_RX") => {}
            Some(k) => panic!("{k:?}: {:#}", put.unwrap_err()),
        }
        answers.push(match kind {
            None if canceled => "stored, canceled too late".to_owned(),
            None => "stored".to_owned(),
            Some(k) => format!("{k:?}"),
        });
        // The copy, then the key itself.
        let copy = s.fetch_unencrypted("mine").ok().map(|(data, _)| data);
        assert_eq!(copy, expected, "the copy after {answers:?}");
        while let Err(e) = s.refresh(None) {
            assert_eq!(kind_of(&e).0, Kind::Busy, "{e:#}");
        }
        let key = s.fetch_unencrypted("mine").ok().map(|(data, _)| data);
        assert_eq!(key, expected, "the key after {answers:?}");
    }
    answers
}

fn client(c: usize, sched: &Scheduler, setup: &Setup) -> Vec<String> {
    match c {
        0 => canceling(c, sched, setup),
        // A library without a token: nobody else's cancel reaches it.
        1 => {
            let mut s = session(setup, Wait::Bounded(BOUND));
            (0..3)
                .map(|_| match s.fetch("a", Some(PIN), None) {
                    Ok(_) => "fetched".to_owned(),
                    Err(e) => format!("{:?}", kind_of(&e).0),
                })
                .collect()
        }
        // A program stopped while it holds the turn.
        2 => {
            for _ in 0..3 {
                sched.idle(c, 15);
                if let Ok(_turn) = Turn::take(Wait::Unbounded, None) {
                    sched.freeze(c);
                }
            }
            Vec::new()
        }
        // A yb command: it waits as long as it takes.
        _ => {
            let mut s = session(setup, Wait::Unbounded);
            (0..3)
                .map(|_| match s.refresh(None) {
                    Ok(()) => "refreshed".to_owned(),
                    Err(e) => format!("{:?}", kind_of(&e).0),
                })
                .collect()
        }
    }
}

type Done = (Vec<String>, Vec<String>, Vec<Vec<String>>);

fn run(setup: &Setup, seed: u64) -> Done {
    let touches = Arc::new(ServerTouches {
        server: Arc::clone(&setup.server),
        // Only the clients' tokens cancel here.
        cancels: false,
    });
    let sched = Scheduler::with_touches(seed, CLIENTS, 0.0, true, touches);
    sched.use_turn(true);
    setup.server.set_touch_mode(Touch::Never);
    setup.piv.set_scheduler(sched.clone());
    set_test_hook(Some(sched.clone()));
    set_io_hooks(Some(sched.clone()));
    let answers = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..CLIENTS)
            .map(|c| {
                let sched = &sched;
                scope.spawn(move || sched.run_client(c, || client(c, sched, setup)))
            })
            .collect();
        sched.release(CLIENTS);
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    set_io_hooks(None);
    set_test_hook(None);
    setup.piv.set_scheduler(Arc::new(ThreadLock::default()));
    (sched.trace(), sched.violations(), answers)
}

/// The seeds start from the same key.
fn clean(setup: &Setup) {
    setup.server.set_touch_mode(Touch::Now(true));
    let mut s = session(setup, Wait::Unbounded);
    s.put("mine", b"start", Some(PIN), PutOptions::default(), None)
        .unwrap();
}

#[test]
fn a_cancel_ends_its_own_call_and_a_stopped_holder_gives_busy() {
    let setup = Setup::new();
    let (mut at_touch, mut waiting, mut late, mut busy) = (0, 0, 0, 0);
    for seed in 0..15 {
        clean(&setup);
        let (trace, violations, answers) = run(&setup, seed);
        assert!(violations.is_empty(), "seed {seed}: {violations:#?}");
        // No other call ends by the cancel; a yb command never by Busy.
        assert!(!answers[1].iter().any(|a| a == "Canceled"), "seed {seed}");
        assert!(
            answers[3].iter().all(|a| a == "refreshed"),
            "seed {seed}: {:?}",
            answers[3]
        );
        // Where the cancels fell.
        let own: Vec<&String> = trace.iter().filter(|e| e.starts_with("0: ")).collect();
        for pair in own.windows(2) {
            if pair[1] == "0: token canceled" {
                at_touch += usize::from(pair[0] == "0: touch pending");
                waiting += usize::from(pair[0].starts_with("0: turn released"));
            }
        }
        busy += answers[..2]
            .iter()
            .flatten()
            .filter(|a| *a == "Busy")
            .count();
        late += answers[0]
            .iter()
            .filter(|a| a.ends_with("too late"))
            .count();
        clean(&setup);
        let again = run(&setup, seed);
        assert_eq!(trace, again.0, "seed {seed}: the trace differs");
        assert_eq!(answers, again.2, "seed {seed}: the answers differ");
    }
    assert!(
        at_touch > 0 && waiting > 0 && late > 0 && busy > 0,
        "canceled at a touch {at_touch}, before the turn {waiting}, during the write {late}; \
         busy {busy}"
    );
}
