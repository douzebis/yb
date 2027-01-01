// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0066 S3.13.2 — the turn and the use lock, with real `flock`s in a
//! private runtime directory: threads, and a helper process (this test
//! binary, run again as `helper`).  One test runs the cases in order:
//! `XDG_RUNTIME_DIR` is process-wide.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use yb_core::runtime::turn::ABANDONED_TOUCH;
use yb_core::runtime::{Busy, InUse, Turn, Use, Wait};
use yb_core::Cancel;

const SHORT: Duration = Duration::from_millis(300);

fn busy(r: anyhow::Result<Turn>) -> bool {
    matches!(r, Err(e) if e.downcast_ref::<Busy>() == Some(&Busy::Turn))
}

/// The helper: takes the turn (and records a touch on `touch`, if set),
/// says "held", and waits until killed.
#[test]
#[ignore = "run by the_turn_and_the_use_lock as a helper process"]
fn helper() {
    if std::env::var_os("YB_TURN_HELPER").is_none() {
        return;
    }
    let turn = Turn::take(Wait::Unbounded, None).unwrap();
    if let Ok(device) = std::env::var("YB_TURN_HELPER_TOUCH") {
        turn.touch_started(&device);
    }
    let _use = std::env::var("YB_TURN_HELPER_USE")
        .ok()
        .map(|d| Use::shared(&d).unwrap());
    println!("held");
    std::io::stdout().flush().unwrap();
    std::thread::sleep(Duration::from_secs(600));
}

/// Start the helper, and wait until it holds the turn.
fn start_helper(envs: &[(&str, &str)]) -> Child {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args([
        "--exact",
        "helper",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ])
    .env("YB_TURN_HELPER", "1")
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    loop {
        line.clear();
        assert!(out.read_line(&mut line).unwrap() > 0, "the helper ended");
        // libtest may print "test helper ... " before it, on the line.
        if line.trim_end().ends_with("held") {
            break;
        }
    }
    // Keep reading its output so it never blocks.
    std::thread::spawn(move || {
        let mut sink = String::new();
        while out.read_line(&mut sink).unwrap_or(0) > 0 {
            sink.clear();
        }
    });
    child
}

fn signal(child: &Child, sig: i32) {
    // SAFETY: a signal to our own child.
    unsafe { libc::kill(child.id() as i32, sig) };
}

#[test]
fn the_turn_and_the_use_lock() {
    let dir = std::env::temp_dir().join(format!("yb-turn-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::env::set_var("XDG_RUNTIME_DIR", &dir);

    // Reentrant per thread; exclusive between threads.
    let outer = Turn::take(Wait::Unbounded, None).unwrap();
    let inner = Turn::take(Wait::Never, None).unwrap();
    std::thread::scope(|s| {
        s.spawn(|| assert!(busy(Turn::take(Wait::Never, None))));
        s.spawn(|| {
            let start = Instant::now();
            assert!(busy(Turn::take(Wait::Bounded(SHORT), None)));
            assert!(start.elapsed() >= SHORT);
        });
        s.spawn(|| {
            let cancel = Cancel::new();
            let c = cancel.clone();
            let canceler = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(50));
                c.cancel();
            });
            let start = Instant::now();
            let r = Turn::take(Wait::Unbounded, Some(&cancel));
            assert!(r.is_err_and(|e| e.downcast_ref::<yb_core::cancel::Canceled>().is_some()));
            assert!(start.elapsed() < Duration::from_secs(1));
            canceler.join().unwrap();
        });
    });
    drop(inner);
    std::thread::scope(|s| {
        s.spawn(|| assert!(busy(Turn::take(Wait::Never, None))));
    });
    drop(outer);
    std::thread::scope(|s| {
        s.spawn(|| drop(Turn::take(Wait::Never, None).unwrap()));
    });

    // A waiter gets the turn once the holder releases it.
    let holder = Turn::take(Wait::Unbounded, None).unwrap();
    std::thread::scope(|s| {
        let waiter = s.spawn(|| {
            let start = Instant::now();
            drop(Turn::take(Wait::Bounded(Duration::from_secs(5)), None).unwrap());
            start.elapsed()
        });
        std::thread::sleep(Duration::from_millis(100));
        drop(holder);
        assert!(waiter.join().unwrap() < Duration::from_secs(2));
    });

    // Hand-over: a thread that takes the turn again and again doesn't
    // starve a waiter.
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        let stop = &stop;
        s.spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                let _t = Turn::take(Wait::Unbounded, None).unwrap();
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        std::thread::sleep(Duration::from_millis(30));
        let got = s.spawn(|| Turn::take(Wait::Bounded(Duration::from_secs(5)), None).is_ok());
        assert!(got.join().unwrap(), "the waiter was starved");
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
    });

    // A waiter that is stopped (its mark held, no polling) costs a
    // re-taker 20 ms per take and blocks nobody.
    {
        use std::os::unix::io::AsRawFd;
        drop(Turn::take(Wait::Unbounded, None).unwrap());
        let mark = std::fs::File::open(dir.join("yb/turn.next")).unwrap();
        // SAFETY: a valid descriptor.
        assert_eq!(unsafe { libc::flock(mark.as_raw_fd(), libc::LOCK_SH) }, 0);
        let start = Instant::now();
        for _ in 0..5 {
            drop(Turn::take(Wait::Bounded(SHORT), None).unwrap());
        }
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(80), "{took:?}");
        assert!(took < Duration::from_secs(1), "{took:?}");
    }

    // Another process holds it: Busy within the bound; killed, the turn
    // is free at once.
    let mut child = start_helper(&[]);
    assert!(busy(Turn::take(Wait::Bounded(SHORT), None)));
    child.kill().unwrap();
    child.wait().unwrap();
    drop(Turn::take(Wait::Bounded(Duration::from_secs(1)), None).unwrap());

    // Stopped (SIGSTOP): Busy after the bound.
    let mut child = start_helper(&[]);
    signal(&child, libc::SIGSTOP);
    assert!(busy(Turn::take(Wait::Bounded(SHORT), None)));
    signal(&child, libc::SIGCONT);
    child.kill().unwrap();
    child.wait().unwrap();

    // Killed during a touch: the next taker finds the touch, within its
    // 30 s; a YubiKey's work isn't held up by it (the caller decides).
    let mut child = start_helper(&[("YB_TURN_HELPER_TOUCH", "etoken-VIRT0001")]);
    child.kill().unwrap();
    child.wait().unwrap();
    let turn = Turn::take(Wait::Bounded(Duration::from_secs(1)), None).unwrap();
    let abandoned = turn.abandoned_touch().expect("the touch record");
    assert_eq!(abandoned.device, "etoken-VIRT0001");
    assert!(abandoned.remaining <= ABANDONED_TOUCH);
    assert!(abandoned.remaining > ABANDONED_TOUCH - Duration::from_secs(10));
    drop(turn);
    // The dead holder's record stays until its 30 s are over.
    let turn = Turn::take(Wait::Never, None).unwrap();
    assert!(turn.abandoned_touch().is_some());
    // A living holder's record replaces it, and is cleared after.
    turn.touch_started("yubikey-1");
    turn.touch_ended();
    drop(turn);
    let turn = Turn::take(Wait::Never, None).unwrap();
    assert_eq!(turn.abandoned_touch(), None);
    drop(turn);

    // The lock file removed under a holder: later takers go on.
    let holder = Turn::take(Wait::Unbounded, None).unwrap();
    std::fs::remove_file(dir.join("yb/turn")).unwrap();
    drop(holder);
    drop(Turn::take(Wait::Never, None).unwrap());

    // Not inherited: a child started while the turn is held doesn't keep
    // it.
    let holder = Turn::take(Wait::Unbounded, None).unwrap();
    let mut sleeper = Command::new("sleep").arg("5").spawn().unwrap();
    drop(holder);
    std::thread::scope(|s| {
        s.spawn(|| drop(Turn::take(Wait::Never, None).unwrap()));
    });
    sleeper.kill().unwrap();
    sleeper.wait().unwrap();

    // The use lock: shared beside shared; admin refused beside a user, and
    // a user refused beside admin; all free once dropped.
    let a = Use::shared("yubikey-1").unwrap();
    let b = Use::shared("yubikey-1").unwrap();
    let refused = Use::alone("yubikey-1").err().unwrap();
    assert!(refused.downcast_ref::<InUse>().is_some(), "{refused:#}");
    assert!(!refused.to_string().contains("yubikey-1"), "{refused}");
    drop(Use::alone("yubikey-2").unwrap());
    drop((a, b));
    let admin = Use::alone("yubikey-1").unwrap();
    let e = Use::shared("yubikey-1").err().unwrap();
    assert_eq!(e.downcast_ref::<Busy>(), Some(&Busy::Admin));
    drop(admin);
    // Across processes, and released when the holder dies.
    let mut child = start_helper(&[("YB_TURN_HELPER_USE", "yubikey-1")]);
    assert!(Use::alone("yubikey-1").is_err());
    child.kill().unwrap();
    child.wait().unwrap();
    drop(Use::alone("yubikey-1").unwrap());

    let _ = std::fs::remove_dir_all(&dir);
}
