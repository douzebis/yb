// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0032: `yb self-test` end to end, on a simulated YubiKey that the
//! self-test shares with its `yb` children through `YB_FIXTURE`.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;
use yb_core::piv::virtual_piv::fixtures;
use yb_core::{PivBackend, VirtualPiv};

/// A set-up YubiKey: PIN 654321, a key in slot 0x82.
fn card(dir: &TempDir) -> PathBuf {
    let path = dir.path().join("card.yaml");
    std::fs::write(&path, fixtures::WITH_KEY).unwrap();
    path
}

fn self_test(card: &Path, answer: &str, args: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_yb"))
        .env("YB_FIXTURE", card)
        // The self-test relies on no credential of the user's (G6).
        .env_remove("YB_PIN")
        .env_remove("YB_MANAGEMENT_KEY")
        .args(["self-test", "--no-flash"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(answer.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

/// From a set-up YubiKey: reset, set-up, random operations including
/// refused stores (checked as genuinely full, G4), clean-up, final reset.
#[test]
fn self_test_passes_and_leaves_a_reset_yubikey() {
    let dir = TempDir::new().unwrap();
    let card = card(&dir);
    let out = self_test(&card, "yes\n", &["--count", "300", "--seed", "2"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(stderr.contains("ALL TESTS PASSED"), "{stderr}");
    assert!(stderr.contains("FULL ("), "no store was refused:\n{stderr}");

    // Factory state: PIN 123456, no key, no object.
    let piv = VirtualPiv::from_fixture(&card).unwrap();
    let reader = piv.reader_name();
    piv.verify_pin(&reader, "123456").unwrap();
    assert!(piv.read_certificate(&reader, 0x82).is_err());
    assert!(piv.read_object(&reader, 0x5F_0000).is_err());
}

/// `--quiet`: no progress lines, the report still shown.
#[test]
fn quiet_self_test_shows_the_report_only() {
    let dir = TempDir::new().unwrap();
    let card = card(&dir);
    let out = self_test(&card, "yes\n", &["--count", "20"]);
    let loud = String::from_utf8_lossy(&out.stderr).into_owned();
    let out = Command::new(env!("CARGO_BIN_EXE_yb"))
        .env("YB_FIXTURE", &card)
        .args(["--quiet", "self-test", "--no-flash", "--count", "20"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.take().unwrap().write_all(b"yes\n")?;
            c.wait_with_output()
        })
        .unwrap();
    let quiet = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{quiet}");
    assert!(loud.contains("remaining]"));
    assert!(!quiet.contains("remaining]"), "{quiet}");
    assert!(quiet.contains("ALL TESTS PASSED"), "{quiet}");
}

/// Anything but "yes": nothing changes.
#[test]
fn cancelled_self_test_changes_nothing() {
    let dir = TempDir::new().unwrap();
    let card = card(&dir);
    let before = std::fs::read(&card).unwrap();
    let out = self_test(&card, "no\n", &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(std::fs::read(&card).unwrap(), before);
}

/// Several streams at once (spec 0066 S3.13.3): `yb` commands on one store,
/// with an admin command refused meanwhile, and the locks of real devices.
#[cfg(unix)]
mod jobs {
    use super::*;
    use yb_core::runtime::{FIXTURE_LOCKS_ENV, FIXTURE_NO_TURN_ENV};

    fn run(env: &[(&str, &str)], args: &[&str]) -> (Output, TempDir) {
        let dir = TempDir::new().unwrap();
        let card = card(&dir);
        let runtime = dir.path().join("run");
        std::fs::create_dir(&runtime).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_yb"))
            .env("YB_FIXTURE", card)
            .env("XDG_RUNTIME_DIR", runtime)
            .env_remove("YB_PIN")
            .env_remove("YB_MANAGEMENT_KEY")
            .envs(env.iter().copied())
            .args(["--quiet", "self-test", "--no-flash"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Refused arguments end it before it reads the answer.
        let _ = child.stdin.take().unwrap().write_all(b"yes\n");
        (child.wait_with_output().unwrap(), dir)
    }

    #[test]
    fn streams_at_once_take_turns_and_lose_nothing() {
        let (out, dir) = run(
            &[(FIXTURE_LOCKS_ENV, "1")],
            &["--jobs", "4", "--count", "80", "--seed", "3"],
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        for expected in [
            "ALL TESTS PASSED",
            "Streams:  4",
            "TOTAL     80 ops    80 passed",
            "no violation",
            "as it must be",
            "no update lost",
        ] {
            assert!(stderr.contains(expected), "no {expected:?}:\n{stderr}");
        }
        // The trace is removed when it shows nothing.
        let left: Vec<_> = std::fs::read_dir(dir.path().join("run/yb"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.ends_with(".trace"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }

    /// The negative run: processes that don't wait for their turn.  The
    /// checker finds it, whatever else goes wrong.
    #[test]
    fn without_the_turn_the_trace_shows_it() {
        let (out, _dir) = run(
            &[(FIXTURE_LOCKS_ENV, "1"), (FIXTURE_NO_TURN_ENV, "1")],
            &["--jobs", "4", "--count", "40"],
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains("violation(s)"), "{stderr}");
        assert!(stderr.contains("took the turn while process"), "{stderr}");
    }

    /// What can't be honored is refused before anything is reset.
    #[test]
    fn refused_arguments_change_nothing() {
        for (env, args, expected) in [
            (&[][..], &["--jobs", "2"][..], "needs YB_FIXTURE_LOCKS=1"),
            (
                &[(FIXTURE_LOCKS_ENV, "1")],
                &["--client", "/bin/sh"],
                "--jobs <N>",
            ),
            (
                &[(FIXTURE_LOCKS_ENV, "1")],
                &["--jobs", "2", "--client", "/nonexistent"],
                "no program /nonexistent",
            ),
        ] {
            let (out, dir) = run(env, args);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "{stderr}");
            assert!(stderr.contains(expected), "no {expected:?}:\n{stderr}");
            assert_eq!(
                std::fs::read_to_string(dir.path().join("card.yaml")).unwrap(),
                fixtures::WITH_KEY
            );
        }
    }
}
