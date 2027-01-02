// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0066 S3.13.3 — `yb self-test --jobs N --on-store`: several programs
//! at once on a store made by `yb format`, with touches: yb commands, a
//! `yb mount`, and the clients of `YB_TEST_CLIENTS` (`:`-separated, given
//! by scripts/check-self-test-jobs).  On a simulated YubiKey and a simulated
//! eToken, whose FIDO2 side is the emulator served on a socket.  Each touch
//! comes a little after it is asked for: time for another program to send
//! something meanwhile, which the trace checker would find.
//!
//! The mount needs `/dev/fuse` and `fusermount3`: without them, the streams
//! run without it, or the test fails if `YB_REQUIRE_FUSE` is set (the CI job
//! that has them).

#![cfg(target_os = "linux")]

use std::io::Write as _;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use yb_core::fido2::socket::{SOCKET_ENV, SOCKET_IO, TOUCH_TIMING_ENV};
use yb_core::fido2::Device;
use yb_core::orchestrator::post_quantum::create_post_quantum_store;
use yb_core::piv::hardware::HardwarePiv;
use yb_core::piv::virtual_etoken::{VirtualETokenState, VIRTUAL_ETOKEN_READER};
use yb_core::piv::virtual_piv::fixtures;
use yb_core::piv::{MgmtAlgo, PivBackend};
use yb_core::runtime::FIXTURE_LOCKS_ENV;
use yb_core::VirtualPiv;
use yb_fido2_emulator::server::Server;
use yb_fido2_emulator::Touch;

const PIN: &str = "654321";
/// How long after a request the finger comes.
const FINGER: Duration = Duration::from_millis(40);

fn fuse() -> bool {
    let available = Path::new("/dev/fuse").exists()
        && Command::new("fusermount3")
            .arg("-V")
            .output()
            .is_ok_and(|o| o.status.success());
    assert!(
        available || std::env::var_os("YB_REQUIRE_FUSE").is_none(),
        "YB_REQUIRE_FUSE is set, and /dev/fuse or fusermount3 is missing"
    );
    available
}

/// A key with an empty store, its FIDO2 side served, and its finger.
struct Key {
    dir: tempfile::TempDir,
    server: Arc<Server>,
    stop: Arc<AtomicBool>,
    finger: Option<std::thread::JoinHandle<()>>,
}

impl Key {
    fn new(etoken: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (piv, reader, serial): (Box<dyn PivBackend>, String, Option<u32>) = if etoken {
            let piv = HardwarePiv::virtual_etoken(VirtualETokenState::default());
            (Box::new(piv), VIRTUAL_ETOKEN_READER.to_owned(), None)
        } else {
            let piv = VirtualPiv::from_fixture_yaml(fixtures::WITH_KEY).unwrap();
            let reader = piv.reader_name();
            (Box::new(piv), reader, Some(88_888_888))
        };
        let (factory, key, algorithm, objects) = if etoken {
            (
                "01020304050607080102030405060708",
                "a1b2c3d4e5f60718293a4b5c6d7e8f90",
                MgmtAlgo::Aes128,
                19,
            )
        } else {
            (
                "010203040506070801020304050607080102030405060708",
                "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718",
                MgmtAlgo::Tdes,
                32,
            )
        };
        let server = Server::start(&dir.path().join("fido2.sock"), serial).unwrap();
        piv.set_management_key(&reader, factory, key, algorithm)
            .unwrap();
        let dev = Device::open_with_io_path(server.path.to_str().unwrap(), &SOCKET_IO).unwrap();
        dev.set_pin(PIN).unwrap();
        create_post_quantum_store(
            piv.as_ref(),
            &reader,
            &dev,
            PIN,
            key,
            algorithm,
            objects,
            &|| {},
        )
        .unwrap();
        drop(dev);
        piv.save_fixture(&dir.path().join("card.yaml")).unwrap();
        std::fs::create_dir(dir.path().join("run")).unwrap();

        let server = Arc::new(server);
        let stop = Arc::new(AtomicBool::new(false));
        let finger = std::thread::spawn({
            let (server, stop) = (Arc::clone(&server), Arc::clone(&stop));
            move || {
                while !stop.load(Ordering::Relaxed) {
                    // The next request is touched `FINGER` after it starts.
                    if server.pending_since().is_none() {
                        server.set_touch_mode(Touch::At(Instant::now() + FINGER));
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        });
        Self {
            dir,
            server,
            stop,
            finger: Some(finger),
        }
    }

    fn yb(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_yb"));
        command
            .env("YB_FIXTURE", self.dir.path().join("card.yaml"))
            .env(FIXTURE_LOCKS_ENV, "1")
            .env(SOCKET_ENV, &self.server.path)
            .env(TOUCH_TIMING_ENV, "300,100,8000,5000")
            .env("XDG_RUNTIME_DIR", self.dir.path().join("run"))
            .env("YB_PIN", PIN)
            .env_remove("YB_MANAGEMENT_KEY")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn start_self_test(&self, args: &[&str]) -> Child {
        let mut child = self
            .yb(&["self-test", "--on-store"])
            .args(args)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(b"yes\n");
        child
    }

    fn self_test(&self, args: &[&str]) -> Output {
        self.start_self_test(args).wait_with_output().unwrap()
    }

    fn names(&self) -> String {
        let out = self.yb(&["ls"]).output().unwrap();
        String::from_utf8(out.stdout).unwrap()
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(finger) = self.finger.take() {
            let _ = finger.join();
        }
    }
}

fn programs_at_once(etoken: bool, seed: &str) {
    // Another sequence of operations, for a longer look.
    let given = std::env::var("YB_TEST_SEED").ok();
    let seed = given.as_deref().unwrap_or(seed);
    let key = Key::new(etoken);
    let clients = std::env::var("YB_TEST_CLIENTS").unwrap_or_default();
    let mut args = vec!["--count", "48", "--seed", seed, "--jobs", "4"];
    for client in clients.split(':').filter(|c| !c.is_empty()) {
        args.extend(["--client", client]);
    }
    if fuse() {
        args.push("--mount");
    } else {
        eprintln!("without the mount: no /dev/fuse or fusermount3");
    }
    let out = key.self_test(&args);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    for expected in ["TOTAL     48 ops    48 passed", "no violation"] {
        assert!(stderr.contains(expected), "no {expected:?}:\n{stderr}");
    }
    // Something was touched, and nothing of the run is left.
    assert!(!stderr.contains(" 0 touches"), "{stderr}");
    assert_eq!(key.names(), "");
    let left: Vec<_> = std::fs::read_dir(key.dir.path().join("run/yb"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("self-test"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    // For scripts/check-self-test-jobs, which shows it.
    if let Some(at) = stderr.find("Results:") {
        println!("{}", &stderr[at..]);
    }
}

#[test]
fn programs_at_once_on_a_yubikey() {
    programs_at_once(false, "1");
}

/// Beside a run, `yb store` commands are frozen for a while or killed, at
/// any moment: waiting for the turn, during their touch, while they write.
/// The others go on once the lock is free, with no answer wrong; what the
/// killed ones wrote is a whole version, or nothing (invariant 0001).
#[test]
fn programs_frozen_or_killed_don_t_disturb_the_others() {
    let key = Key::new(false);
    let mut run = key.start_self_test(&["--count", "40", "--seed", "5", "--jobs", "4"]);
    // What a version of the victims' blob holds: several objects' worth.
    let version = |i: usize| format!("version {i:03}. ").repeat(600).into_bytes();
    let signal = |child: &Child, signal: i32| {
        // SAFETY: a signal to our own child process, not waited for yet.
        unsafe { libc::kill(child.id() as i32, signal) };
    };
    let (mut victims, mut killed) = (0, 0);
    while run.try_wait().unwrap().is_none() {
        let file = key.dir.path().join("victim");
        std::fs::write(&file, version(victims)).unwrap();
        let mut victim = key
            .yb(&["store", "--encrypted", file.to_str().unwrap()])
            .spawn()
            .unwrap();
        // Later and later, over the time that such a command takes.
        std::thread::sleep(Duration::from_millis((victims as u64 * 37) % 400));
        if victims % 2 == 0 {
            signal(&victim, libc::SIGKILL);
        } else {
            signal(&victim, libc::SIGSTOP);
            std::thread::sleep(Duration::from_millis(150));
            signal(&victim, libc::SIGCONT);
        }
        let status = victim.wait().unwrap();
        killed += usize::from(status.code().is_none());
        victims += 1;
    }
    let out = run.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(killed >= 3, "{killed} of {victims} commands killed");

    let out = key.yb(&["fetch", "--stdout", "victim"]).output().unwrap();
    assert!(
        (0..victims).any(|i| out.stdout == version(i)),
        "the killed commands left {} bytes: {}",
        out.stdout.len(),
        String::from_utf8_lossy(&out.stderr)
    );
    println!("{victims} commands beside the run, {killed} killed");
}

#[test]
fn programs_at_once_on_an_etoken() {
    programs_at_once(true, "2");
}
