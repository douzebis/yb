// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0066 S3.11 — several `yb` processes at once on one `YB_FIXTURE`:
//! the file is the card, locked for each command as PC/SC's transaction
//! is, so every process's writes land.  (Before, each process saved its
//! whole copy when it exited, and the last one won.)

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use tempfile::TempDir;
use yb_core::piv::virtual_piv::fixtures;
use yb_core::store::Store;
use yb_core::{PivBackend, VirtualPiv};

const MGMT: &str = "010203040506070801020304050607080102030405060708";
const PIN: &str = "654321";
const WRITERS: usize = 6;

/// A YubiKey with an empty legacy store, made with yb-core.
fn card(dir: &TempDir) -> PathBuf {
    let piv = VirtualPiv::from_fixture_yaml(fixtures::WITH_KEY).unwrap();
    let reader = piv.reader_name();
    piv.generate_certificate(&reader, 0x82, "CN=Test", MGMT, None)
        .unwrap();
    Store::format(&reader, &piv, 12, 0x82, MGMT).unwrap();
    let path = dir.path().join("card.yaml");
    piv.save_fixture(&path).unwrap();
    path
}

fn yb(card: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_yb"));
    cmd.env("YB_FIXTURE", card)
        .env("YB_PIN", PIN)
        .env_remove("YB_MANAGEMENT_KEY")
        .arg("--allow-defaults")
        .arg("--quiet")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

/// `yb list-readers` and `yb ls` on a shared fixture end: a guard of the
/// device's state held while its card lock is released would deadlock
/// the save (seen in `list-readers`, spec 0066 S3.11).
#[test]
fn commands_on_a_shared_fixture_end() {
    let dir = TempDir::new().unwrap();
    let card = card(&dir);
    for args in [&["list-readers"][..], &["ls"], &["fsck"]] {
        let mut child = yb(&card, args).spawn().unwrap();
        let start = std::time::Instant::now();
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success(), "{args:?}: {status}");
                break;
            }
            if start.elapsed() > std::time::Duration::from_secs(20) {
                let _ = child.kill();
                panic!("{args:?}: still running after 20 s");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}

#[test]
fn concurrent_yb_processes_keep_every_write() {
    let dir = TempDir::new().unwrap();
    let card = card(&dir);
    let children: Vec<(String, Child)> = (0..WRITERS)
        .map(|i| {
            let name = format!("blob{i}");
            let file = dir.path().join(&name);
            std::fs::write(&file, format!("content {i}").repeat(50)).unwrap();
            let child = yb(&card, &["store", "-u", file.to_str().unwrap()])
                .spawn()
                .unwrap();
            (name, child)
        })
        .collect();
    for (name, child) in children {
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let out = yb(&card, &["ls"]).output().unwrap();
    let listed = String::from_utf8_lossy(&out.stdout);
    for i in 0..WRITERS {
        assert!(
            listed.contains(&format!("blob{i}")),
            "blob{i} lost: {listed}"
        );
        let out = yb(&card, &["fetch", "--stdout", &format!("blob{i}")])
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("content {i}").repeat(50)
        );
    }
}
