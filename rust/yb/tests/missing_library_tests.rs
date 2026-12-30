// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0066 S2.5: yb without libfido2 at run time.  The spawned `yb`
//! looks only where `YB_LIBFIDO2` says (`YB_TEST_LIBRARY_ENV_ONLY`, test
//! builds only), as a build that recorded no path would on a system
//! without libfido2.  It runs on a simulated eToken (`YB_FIXTURE`) holding
//! a store made through the FIDO2 emulator (`YB_FIDO2_SOCKET`).

#![cfg(target_os = "linux")]

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use yb_core::fido2::socket::{SOCKET_ENV, SOCKET_IO};
use yb_core::fido2::Device;
use yb_core::orchestrator::post_quantum::create_post_quantum_store;
use yb_core::piv::hardware::HardwarePiv;
use yb_core::piv::virtual_etoken::{VirtualETokenState, VIRTUAL_ETOKEN_READER as READER};
use yb_core::piv::{MgmtAlgo, PivBackend};
use yb_core::LIBRARY_ENV_ONLY_ENV;
use yb_fido2_emulator::server::Server;

const PIN: &str = "654321";
const FACTORY: &str = "01020304050607080102030405060708";
const MGMT: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90";

/// A simulated eToken with a store, and the emulator that made it.
fn token(dir: &Path) -> Server {
    let server = Server::start(&dir.join("fido2.sock"), None).unwrap();
    let piv = HardwarePiv::virtual_etoken(VirtualETokenState::default());
    piv.set_management_key(READER, FACTORY, MGMT, MgmtAlgo::Aes128)
        .unwrap();
    let dev = Device::open_with_io_path(server.path.to_str().unwrap(), &SOCKET_IO).unwrap();
    dev.set_pin(PIN).unwrap();
    create_post_quantum_store(&piv, READER, &dev, PIN, MGMT, MgmtAlgo::Aes128, 19, &|| {}).unwrap();
    piv.save_fixture(&dir.join("card.yaml")).unwrap();
    server
}

/// `yb args…` on the token; with `without_libfido2`, libfido2 is nowhere
/// to be found.
fn yb(dir: &Path, server: &Server, args: &[&str], without_libfido2: bool) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_yb"));
    cmd.env("YB_FIXTURE", dir.join("card.yaml"))
        .env(SOCKET_ENV, &server.path)
        .env("YB_PIN", PIN)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if without_libfido2 {
        cmd.env("YB_LIBFIDO2", "/nonexistent/libfido2.so.1")
            .env(LIBRARY_ENV_ONLY_ENV, "1");
    }
    let mut child = cmd.spawn().unwrap();
    child.stdin.take().unwrap().write_all(b"a secret").unwrap();
    child.wait_with_output().unwrap()
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// What needs FIDO2 fails, naming the places tried and the remedy; what
/// doesn't still works.
#[test]
fn without_libfido2_only_fido2_operations_fail() {
    let dir = tempfile::tempdir().unwrap();
    let server = token(dir.path());
    let out = yb(dir.path(), &server, &["store", "--name", "x"], false);
    assert!(out.status.success(), "{}", text(&out));
    let touches = server.touches();

    // A fetch fails, with the renderer's explanation.
    let out = yb(dir.path(), &server, &["fetch", "x"], true);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(
        err.starts_with("Error: libfido2 could not be loaded.\n"),
        "{err}"
    );
    assert!(
        err.contains("\n  Tried /nonexistent/libfido2.so.1 (YB_LIBFIDO2): "),
        "{err}"
    );
    assert!(err.contains("  Try: install libfido2"), "{err}");
    assert!(
        err.contains("; or set YB_LIBFIDO2 to its full path."),
        "{err}"
    );

    // fsck reports it among its findings.
    let out = yb(dir.path(), &server, &["fsck", "--seals"], true);
    assert!(
        text(&out).contains("ERROR: libfido2 could not be loaded (tried /nonexistent/"),
        "{}",
        text(&out)
    );

    // Every FIDO2 call needs libfido2 loaded first, so these make none:
    // they succeed, and say nothing of libfido2.
    for args in [&["list"][..], &["list-readers"]] {
        let out = yb(dir.path(), &server, args, true);
        assert!(out.status.success(), "yb {args:?}: {}", text(&out));
        assert!(
            !text(&out).contains("libfido2"),
            "yb {args:?}: {}",
            text(&out)
        );
    }
    assert_eq!(server.touches(), touches, "a touch was asked for");
}
