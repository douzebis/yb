// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0063 S2, S4: signals sent to a running `yb` during an eToken touch
//! request.  The `yb` binary runs on a simulated eToken (`YB_FIXTURE`)
//! whose FIDO2 side is the emulator served on a socket (`YB_FIDO2_SOCKET`),
//! with short touch durations (`YB_TOUCH_TIMING`).

#![cfg(target_os = "linux")]

use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};
use yb_core::fido2::socket::{SOCKET_ENV, SOCKET_IO, TOUCH_TIMING_ENV};
use yb_core::fido2::Device;
use yb_core::orchestrator::post_quantum::create_post_quantum_store;
use yb_core::piv::hardware::HardwarePiv;
use yb_core::piv::virtual_etoken::{VirtualETokenState, VIRTUAL_ETOKEN_READER as READER};
use yb_core::piv::{MgmtAlgo, PivBackend};
use yb_fido2_emulator::server::Server;
use yb_fido2_emulator::Touch;

const PIN: &str = "654321";
const FACTORY: &str = "01020304050607080102030405060708";
const MGMT: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90";

/// A simulated eToken with a store, its emulator, and a temporary folder.
struct Token {
    dir: tempfile::TempDir,
    server: Server,
}

impl Token {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let server = Server::start(&dir.path().join("fido2.sock"), None).unwrap();
        let piv = HardwarePiv::virtual_etoken(VirtualETokenState::default());
        piv.set_management_key(READER, FACTORY, MGMT, MgmtAlgo::Aes128)
            .unwrap();
        let dev = Device::open_with_io_path(server.path.to_str().unwrap(), &SOCKET_IO).unwrap();
        dev.set_pin(PIN).unwrap();
        create_post_quantum_store(&piv, READER, &dev, PIN, MGMT, MgmtAlgo::Aes128, 19, &|| {})
            .unwrap();
        drop(dev);
        piv.save_fixture(&dir.path().join("card.yaml")).unwrap();
        Self { dir, server }
    }

    fn card(&self) -> PathBuf {
        self.dir.path().join("card.yaml")
    }

    /// `yb args…` started on the token, with touch durations
    /// `cycle,hold,limit,backstop` (ms).
    fn spawn(&self, args: &[&str], timing: &str, stdin: Stdio) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_yb"));
        cmd.env("YB_FIXTURE", self.card())
            .env(SOCKET_ENV, &self.server.path)
            .env(TOUCH_TIMING_ENV, timing)
            .env("YB_PIN", PIN)
            .args(args)
            .stdin(stdin)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }

    /// Wait until the emulator holds a touch request.
    fn wait_pending(&self) {
        let start = Instant::now();
        while self.server.pending_since().is_none() {
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "no touch request"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn kill(child: &Child, sig: i32) {
    // SAFETY: a signal to our own child process.
    unsafe { libc::kill(child.id() as i32, sig) };
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Short cycles, a limit long enough for the signal to come first.
const TIMING: &str = "300,100,8000,5000";

fn a_signal_cancels_the_touch(sig: i32) {
    let token = Token::new();
    token.server.set_touch_mode(Touch::Never);
    let child = token
        .spawn(&["fsck", "--seals"], TIMING, Stdio::null())
        .spawn()
        .unwrap();
    token.wait_pending();
    kill(&child, sig);
    let out = child.wait_with_output().unwrap();
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(128 + sig), "{err}");
    assert!(err.contains("interrupted: nothing was changed"), "{err}");
    // The request's cancel was read; fsck stopped, with no report.
    assert!(token.server.record().cancelled >= 1);
    assert!(!String::from_utf8_lossy(&out.stdout).contains("Checked with the FIDO2 PIN"));
}

#[test]
fn sigint_cancels_the_touch() {
    a_signal_cancels_the_touch(libc::SIGINT);
}

#[test]
fn sigterm_cancels_the_touch() {
    a_signal_cancels_the_touch(libc::SIGTERM);
}

#[test]
fn sighup_cancels_the_touch() {
    a_signal_cancels_the_touch(libc::SIGHUP);
}

#[test]
fn a_second_signal_exits_at_once() {
    let token = Token::new();
    token.server.set_touch_mode(Touch::Never);
    // A long hold: the first signal's cancel waits, the second one comes
    // while the request is still interrupted and pending.
    let child = token
        .spawn(&["fsck", "--seals"], "2000,1500,8000,5000", Stdio::null())
        .spawn()
        .unwrap();
    token.wait_pending();
    kill(&child, libc::SIGINT);
    std::thread::sleep(Duration::from_millis(100));
    kill(&child, libc::SIGINT);
    let out = child.wait_with_output().unwrap();
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(130), "{err}");
    assert!(err.contains("the eToken may need a replug"), "{err}");
}

#[test]
fn no_touch_says_so_on_an_etoken() {
    let token = Token::new();
    token.server.set_touch_mode(Touch::Never);
    let out = token
        .spawn(&["fsck", "--seals"], "300,100,1500,1000", Stdio::null())
        .output()
        .unwrap();
    let err = stderr(&out);
    assert!(
        err.contains("(eToken: if your touch isn't taken, touch again)"),
        "{err}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("no touch on the eToken in time: nothing was changed"),
        "{stdout}\n{err}"
    );
}

#[test]
fn a_signal_outside_a_touch_has_its_default_effect() {
    let token = Token::new();
    // `yb store` reads its payload before any touch: blocked on stdin.
    let child = token
        .spawn(&["store", "--name", "x"], TIMING, Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(500));
    kill(&child, libc::SIGINT);
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.signal(), Some(libc::SIGINT), "{}", stderr(&out));
}

#[test]
fn an_ignored_sighup_stays_ignored() {
    let token = Token::new();
    token.server.set_touch_mode(Touch::Never);
    let mut cmd = token.spawn(&["fsck", "--seals"], "300,100,2000,1500", Stdio::null());
    // As `nohup` does.
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
            Ok(())
        });
    }
    let child = cmd.spawn().unwrap();
    token.wait_pending();
    kill(&child, libc::SIGHUP);
    let out = child.wait_with_output().unwrap();
    // Not interrupted: the request ran to the limit ("no touch").
    assert!(!stderr(&out).contains("interrupted"), "{}", stderr(&out));
    assert_eq!(out.status.signal(), None);
}
