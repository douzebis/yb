// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0066 S3.11: `yb store`, `ls`, `fetch` and `rm`, run as a user runs
//! them, on a simulated YubiKey (`YB_FIXTURE`) whose FIDO2 side is the
//! emulator (`YB_FIDO2_SOCKET`).  What they print, their exit status, the
//! touches they ask and the files they write are compared with
//! `tests/expected/`, recorded before they moved onto the session layer.
//! `YB_RECORD=1` records them again.

#![cfg(target_os = "linux")]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use yb_core::auxiliaries::{enable_pin_protected_management_key, KeySwitch};
use yb_core::fido2::socket::{SOCKET_ENV, SOCKET_IO};
use yb_core::fido2::Device;
use yb_core::orchestrator::post_quantum::create_post_quantum_store;
use yb_core::piv::virtual_piv::fixtures;
use yb_core::piv::{MgmtAlgo, PivBackend, VirtualPiv};
use yb_core::store::Store;
use yb_fido2_emulator::server::Server;

const PIN: &str = "654321";
const FACTORY: &str = "010203040506070801020304050607080102030405060708";
const KEPT: &str = "b1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60719";
const MGMT: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718";

/// A simulated YubiKey and the transcript of what yb does with it.
struct Key {
    dir: tempfile::TempDir,
    server: Server,
    socket: PathBuf,
    /// `YB_MANAGEMENT_KEY`.
    management_key: Option<&'static str>,
    transcript: String,
}

impl Key {
    /// `objects`: the store's size; `legacy`: a legacy store.
    fn new(objects: u8, legacy: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("out")).unwrap();
        let server = Server::start(&dir.path().join("fido2.sock"), Some(88_888_888)).unwrap();
        let piv = VirtualPiv::from_fixture_yaml(fixtures::WITH_KEY).unwrap();
        let reader = piv.reader_name();
        piv.set_management_key(&reader, FACTORY, MGMT, MgmtAlgo::Tdes)
            .unwrap();
        if legacy {
            piv.generate_certificate(&reader, 0x82, "CN=Test", MGMT, None)
                .unwrap();
            Store::format(&reader, &piv, objects, 0x82, MGMT).unwrap();
        } else {
            let dev = Device::open_with_io_path(server.path.to_str().unwrap(), &SOCKET_IO).unwrap();
            dev.set_pin(PIN).unwrap();
            create_post_quantum_store(
                &piv,
                &reader,
                &dev,
                PIN,
                MGMT,
                MgmtAlgo::Tdes,
                objects,
                &|| {},
            )
            .unwrap();
        }
        piv.save_fixture(&dir.path().join("card.yaml")).unwrap();
        for (name, content) in [("a", "first"), ("b", "second"), ("c", "third")] {
            std::fs::write(dir.path().join(name), content).unwrap();
        }
        std::fs::write(dir.path().join("big"), noise(9_000)).unwrap();
        let socket = server.path.clone();
        Self {
            dir,
            server,
            socket,
            management_key: Some(MGMT),
            transcript: String::new(),
        }
    }

    fn note(&mut self, text: &str) {
        writeln!(self.transcript, "# {text}").unwrap();
    }

    /// Run `yb args…` in an empty directory, the files of the test one
    /// level up, and write down what it does.
    fn yb(&mut self, pin: Option<&str>, args: &str) {
        let out_dir = self.dir.path().join("out");
        let touches = self.server.touches();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_yb"));
        cmd.env("YB_FIXTURE", self.dir.path().join("card.yaml"))
            .env(SOCKET_ENV, &self.socket)
            .env_remove("YB_MANAGEMENT_KEY")
            .env_remove("YB_PIN")
            .current_dir(&out_dir)
            .args(args.split(' '))
            .stdin(Stdio::null());
        if let Some(pin) = pin {
            cmd.env("YB_PIN", pin);
        }
        if let Some(key) = self.management_key {
            cmd.env("YB_MANAGEMENT_KEY", key);
        }
        let out = cmd.output().unwrap();
        let t = &mut self.transcript;
        let given = match pin {
            None => " (no PIN)",
            Some(PIN) => "",
            Some(_) => " (wrong PIN)",
        };
        writeln!(t, "$ yb {args}{given}").unwrap();
        for (what, text) in [("out", &out.stdout), ("err", &out.stderr)] {
            for line in String::from_utf8_lossy(text).lines() {
                writeln!(t, "{what}: {line}").unwrap();
            }
        }
        let mut files: Vec<PathBuf> = std::fs::read_dir(&out_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        files.sort();
        for f in files {
            let content = std::fs::read(&f).unwrap();
            let content = String::from_utf8_lossy(&content);
            let name = f.file_name().unwrap().to_string_lossy().into_owned();
            writeln!(t, "file: {name} = {content}").unwrap();
            std::fs::remove_file(f).unwrap();
        }
        let touches = self.server.touches() - touches;
        writeln!(t, "exit {:?}, {touches} touches\n", out.status.code()).unwrap();
    }

    /// Change the key between two commands.
    fn change(&self, f: impl FnOnce(&VirtualPiv, &str)) {
        let card = self.dir.path().join("card.yaml");
        let piv = VirtualPiv::from_fixture(&card).unwrap();
        f(&piv, &piv.reader_name());
        piv.save_fixture(&card).unwrap();
    }

    /// Flip a byte of the blob `name`'s first object, as no yb would.
    fn damage(&self, name: &str) {
        self.change(|piv, reader| Self::damage_on(piv, reader, name));
    }

    fn damage_on(piv: &VirtualPiv, reader: &str, name: &str) {
        let store = Store::from_device(reader, piv).unwrap();
        let head = store.find_head(name).unwrap();
        let id = store.object_id(head.index());
        let mut raw = piv.read_object(reader, id).unwrap();
        // The blob's modification time, which both kinds check.
        raw[0x0C] ^= 0x01;
        piv.write_object(reader, id, &raw, MGMT).unwrap();
    }

    fn check(self, expected: &str) {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/expected")
            .join(expected);
        if std::env::var_os("YB_RECORD").is_some() {
            std::fs::write(&path, &self.transcript).unwrap();
        }
        let recorded = std::fs::read_to_string(&path).unwrap();
        for (i, (now, then)) in self.transcript.lines().zip(recorded.lines()).enumerate() {
            assert_eq!(now, then, "{expected}, line {}", i + 1);
        }
        assert_eq!(self.transcript, recorded, "{expected}: its length");
    }
}

/// Content that doesn't compress, the same each time.
fn noise(len: usize) -> Vec<u8> {
    let mut x = 0x2545_F491_u32;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 24) as u8
        })
        .collect()
}

/// What is the same for both kinds of store.
fn everyday(k: &mut Key) {
    k.note("store");
    k.yb(None, "store ../a");
    k.yb(Some(PIN), "store ../a");
    k.yb(Some(PIN), "store -u ../b ../c");
    k.yb(Some(PIN), "-q store -u -n quiet ../c");
    k.yb(Some(PIN), "store ../a ../out/../a");
    k.yb(Some(PIN), "store -n x ../a ../b");
    k.yb(Some(PIN), "store");
    k.yb(Some(PIN), "store -n empty");
    k.yb(Some(PIN), "store ../big ../a");
    k.yb(Some(PIN), "store ../big");
    k.yb(Some(PIN), "store -u ../b ../big ../a");
    k.yb(Some(PIN), "store --no-compress ../big");
    k.yb(Some(PIN), "store -n  ../a");
    k.yb(Some(PIN), &format!("store -n {} ../a", "n".repeat(256)));
    k.yb(Some("000000"), "store ../a");
    k.yb(None, "ls");

    k.note("fetch");
    k.yb(None, "fetch b");
    k.yb(None, "fetch a");
    k.yb(Some(PIN), "fetch a b");
    k.yb(Some(PIN), "fetch a a -O .");
    k.yb(Some(PIN), "fetch -p a");
    k.yb(Some(PIN), "fetch -o copy a");
    k.yb(Some(PIN), "fetch -p *");
    k.yb(Some(PIN), "fetch -p -o copy a");
    k.yb(Some(PIN), "fetch missing");
    k.yb(Some(PIN), "fetch a missing*");
    k.yb(Some("000000"), "fetch b a");
    k.yb(Some(PIN), "fetch a");
    k.yb(None, "fetch --no-check b");
    k.yb(None, "fetch --no-check b c");
    k.yb(None, "fetch --no-check b a");

    k.note("rm");
    k.yb(None, "rm b");
    k.yb(Some("000000"), "rm b");
    k.yb(Some(PIN), "rm missing");
    k.yb(Some(PIN), "rm b missing");
    k.yb(Some(PIN), "rm -f missing");
    k.yb(Some(PIN), "rm -f b missing c");
    k.yb(Some(PIN), "-q rm quiet");
    k.yb(None, "ls");

    k.note("a damaged blob");
    k.yb(Some(PIN), "store -u ../b ../c");
    k.damage("b");
    k.yb(None, "ls");
    k.yb(Some(PIN), "fetch c b");
    k.yb(None, "fetch --no-check b");
    k.yb(Some(PIN), "rm b");
    k.yb(None, "ls");
}

#[test]
fn on_a_store() {
    let mut k = Key::new(10, false);
    everyday(&mut k);

    k.note("no touch");
    k.server.set_touch(false);
    k.yb(Some(PIN), "store ../b");
    k.yb(Some(PIN), "fetch a c");
    k.yb(Some(PIN), "rm a");
    k.server.set_touch(true);

    k.note("3 wrong PINs in a row, with a replug between series");
    k.server.replug();
    k.yb(Some("000000"), "fetch c");
    k.yb(Some("000000"), "fetch a");
    k.yb(Some("000000"), "fetch c");
    k.yb(Some(PIN), "fetch c");
    k.yb(Some(PIN), "store ../b");
    k.yb(Some(PIN), "rm c");
    k.server.replug();
    k.yb(Some("000000"), "fetch c");
    k.yb(Some("000000"), "fetch c");

    k.note("3 attempts left");
    k.yb(Some(PIN), "fetch c");
    k.yb(Some(PIN), "fetch a");
    k.yb(Some(PIN), "store ../b");
    k.yb(Some(PIN), "rm c");
    k.yb(Some(PIN), "--allow-low-pin-attempts fetch c");
    k.yb(Some(PIN), "fetch c");

    k.note("the FIDO2 side after a reset: no PIN, then another PIN");
    let reset = Server::start(&k.dir.path().join("reset.sock"), Some(88_888_888)).unwrap();
    k.socket.clone_from(&reset.path);
    k.yb(Some(PIN), "fetch c");
    let dev = Device::open_with_io_path(reset.path.to_str().unwrap(), &SOCKET_IO).unwrap();
    dev.set_pin(PIN).unwrap();
    drop(dev);
    k.yb(Some(PIN), "fetch c");
    k.yb(Some(PIN), "fetch a");
    k.yb(Some(PIN), "store ../b");
    k.yb(Some(PIN), "rm c");

    k.note("another key's FIDO2 side only");
    let other = Server::start(&k.dir.path().join("other.sock"), Some(77_777_777)).unwrap();
    k.socket.clone_from(&other.path);
    k.yb(Some(PIN), "fetch c");
    k.yb(Some(PIN), "store ../b");
    k.check("store.txt");
}

#[test]
fn on_a_legacy_store() {
    let mut k = Key::new(10, true);
    everyday(&mut k);

    k.note("a wrong YB_MANAGEMENT_KEY");
    k.management_key = Some(FACTORY);
    k.yb(Some(PIN), "store ../b");
    k.yb(Some(PIN), "rm a");

    k.note("no management key given, and none kept on the YubiKey");
    k.management_key = None;
    k.yb(Some(PIN), "store ../b");
    k.yb(Some(PIN), "rm a");
    k.yb(None, "rm a");

    k.note("the management key kept on the YubiKey");
    k.change(|piv, reader| {
        piv.verify_pin(reader, PIN).unwrap();
        let switch = KeySwitch {
            old_key: MGMT,
            old_key_in_printed: false,
            new_key: KEPT,
            algo: MgmtAlgo::Tdes,
            clearing_legacy_flag: false,
        };
        enable_pin_protected_management_key(reader, piv, &switch).unwrap();
    });
    k.yb(None, "store ../b");
    k.yb(None, "rm a");
    k.yb(Some("000000"), "store ../b");
    k.yb(Some(PIN), "store ../b ../c");
    k.yb(Some("000000"), "rm a");
    k.yb(Some(PIN), "rm a b");

    k.note("a new key, without its certificate");
    k.change(|piv, reader| {
        piv.generate_key(reader, 0x82, Some(KEPT)).unwrap();
    });
    k.yb(Some(PIN), "store ../b");
    k.yb(Some(PIN), "rm c");
    k.check("legacy_store.txt");
}

#[test]
fn on_a_legacy_store_with_factory_credentials() {
    let mut k = Key::new(10, true);
    let piv = VirtualPiv::from_fixture_yaml(fixtures::DEFAULT).unwrap();
    let reader = piv.reader_name();
    piv.generate_key(&reader, 0x82, Some(FACTORY)).unwrap();
    piv.generate_certificate(&reader, 0x82, "CN=Test", FACTORY, None)
        .unwrap();
    Store::format(&reader, &piv, 10, 0x82, FACTORY).unwrap();
    piv.save_fixture(&k.dir.path().join("card.yaml")).unwrap();
    k.management_key = None;
    for pin in [None, Some("123456")] {
        k.yb(pin, "store ../a");
        k.yb(pin, "--allow-defaults store ../a ../b");
        k.yb(pin, "-q --allow-defaults store ../c");
        k.yb(pin, "fetch a");
        k.yb(pin, "rm a");
        k.yb(pin, "--allow-defaults rm a b");
    }
    k.check("factory_credentials.txt");
}
