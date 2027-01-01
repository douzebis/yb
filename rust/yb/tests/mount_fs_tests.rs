// SPDX-FileCopyrightText: 2026, 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0062 S10: `StoreFs`, the filesystem logic of `yb mount`, on a
//! simulated YubiKey (and eToken) with the FIDO2 emulator: touches per
//! operation, the change counter, one state per file, conflicts, renames,
//! removal of open files, the store's room, missed touches, read-only
//! mounts, a PIN changed under the mount, and a deactivated eToken key.

#![cfg(target_os = "linux")]

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;
use yb::cli::mount::fs::{Key, Options, StoreFs};
use yb_core::fido2::ffi::FidoDevIo;
use yb_core::fido2::Device;
use yb_core::orchestrator::post_quantum::{create_post_quantum_store, PostQuantumProtection};
use yb_core::orchestrator::store_blob_with;
use yb_core::piv::hardware::HardwarePiv;
use yb_core::piv::virtual_etoken::{VirtualETokenState, VIRTUAL_ETOKEN_READER};
use yb_core::piv::{MgmtAlgo, PivBackend, VirtualPiv};
use yb_core::runtime;
use yb_core::store::Store;
use yb_core::{list_blobs, Compression};
use yb_fido2_emulator as emulator;

const IO: FidoDevIo = FidoDevIo {
    open: emulator::io_open,
    close: emulator::io_close,
    read: emulator::io_read,
    write: emulator::io_write,
};
const PIN: &str = "654321";
const FACTORY_MGMT: &str = "010203040506070801020304050607080102030405060708";
const MGMT: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718";

/// `XDG_RUNTIME_DIR` is process-wide, and the emulator per thread: the
/// tests share one runtime directory, each with its own device name.
fn runtime_dir() {
    static DIR: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    let dir = DIR.get_or_init(|| tempfile::tempdir().unwrap());
    std::env::set_var("XDG_RUNTIME_DIR", dir.path());
}

struct T {
    piv: VirtualPiv,
    reader: String,
    serial: String,
    dev: Device,
    said: Rc<RefCell<Vec<String>>>,
    pins: Rc<RefCell<Vec<String>>>,
    say_fn: Box<dyn Fn(&str)>,
    ask_fn: Box<dyn Fn() -> Option<String>>,
}

impl T {
    fn new(objects: u8) -> Self {
        runtime_dir();
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../yb-core/tests/fixtures/with_key.yaml");
        let piv = VirtualPiv::from_fixture(&fixture).unwrap();
        let reader = piv.reader_name();
        let serial = piv.list_devices().unwrap()[0].serial.clone();
        piv.set_management_key(&reader, FACTORY_MGMT, MGMT, MgmtAlgo::Tdes)
            .unwrap();
        emulator::power_on(Some(66_666_666));
        emulator::set_touch(true);
        let dev = Device::open_with_io(&IO).unwrap();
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
        // Not registered: every test's simulated YubiKey has the same
        // reader name, and registration is per reader, process-wide.  The
        // tests bump their counter themselves, as a registered front end
        // does after each write (runtime_files_tests covers registration).
        let said: Rc<RefCell<Vec<String>>> = Rc::default();
        let pins: Rc<RefCell<Vec<String>>> = Rc::default();
        let say_fn: Box<dyn Fn(&str)> = {
            let said = Rc::clone(&said);
            Box::new(move |line| said.borrow_mut().push(line.to_owned()))
        };
        let ask_fn: Box<dyn Fn() -> Option<String>> = {
            let pins = Rc::clone(&pins);
            Box::new(move || pins.borrow_mut().pop())
        };
        Self {
            piv,
            reader,
            serial,
            dev,
            said,
            pins,
            say_fn,
            ask_fn,
        }
    }

    /// A device name of this test's own, for its change counter.
    fn device(&self) -> String {
        let name = format!("t{:p}", &self.piv as *const _);
        runtime::device_name(yb_core::piv::DeviceFamily::YubiKey, &name)
    }

    /// Another program's write (`yb store`, no session cache), counted as
    /// a registered front end counts it.
    fn external_store(&self, name: &str, data: &[u8], encrypt: bool) {
        self.external_store_uncounted(name, data, encrypt);
        runtime::bump_changes(&self.device());
    }

    /// A write that skips the counter (an older yb, another user's).
    fn external_store_uncounted(&self, name: &str, data: &[u8], encrypt: bool) {
        let mut store = Store::from_device(&self.reader, &self.piv).unwrap();
        let descriptor = store.descriptor().unwrap().clone();
        let p = PostQuantumProtection {
            piv: &self.piv,
            reader: &self.reader,
            descriptor: &descriptor,
            fido2: &self.dev,
            pin: PIN,
            on_touch: &|| {},
            on_touched: &|| {},
            cache: None,
        };
        assert!(store_blob_with(
            &mut store,
            &self.piv,
            &p,
            name,
            data,
            encrypt,
            Compression::None,
            None,
        )
        .unwrap());
    }

    fn fs(&self, read_only: bool) -> StoreFs<'_> {
        self.fs_with_pin(read_only, PIN)
    }

    fn fs_with_pin<'a>(&'a self, read_only: bool, pin: &'a str) -> StoreFs<'a> {
        let seen = yb_core::runtime::changes(&self.device());
        let store = Store::from_device(&self.reader, &self.piv).unwrap();
        self.fs_of(store, seen, read_only, pin)
    }

    /// The filesystem of `store`, read when the change counter was `seen`.
    fn fs_of<'a>(&'a self, store: Store, seen: u64, read_only: bool, pin: &'a str) -> StoreFs<'a> {
        let key = Key {
            piv: &self.piv,
            reader: &self.reader,
            family: yb_core::piv::DeviceFamily::YubiKey,
            serial: &self.serial,
            fido2: &|| Device::open_with_io(&IO),
            pin,
            ask_pin: &*self.ask_fn,
            allow_low_pin_attempts: false,
            on_touch: &|_| {},
            say: &*self.say_fn,
            device: Some(self.device()),
        };
        StoreFs::new(
            key,
            store,
            seen,
            Options {
                read_only,
                compression: Compression::None,
            },
        )
        .unwrap()
    }

    fn on_key(&self) -> Vec<(String, bool)> {
        let store = Store::from_device(&self.reader, &self.piv).unwrap();
        list_blobs(&store)
            .into_iter()
            .map(|b| (b.name, b.is_encrypted))
            .collect()
    }
}

/// Touches the emulator counted while `f` ran.
fn touches<R>(f: impl FnOnce() -> R) -> (R, u32) {
    let before = emulator::touches();
    let r = f();
    (r, emulator::touches() - before)
}

fn read_all(fs: &mut StoreFs<'_>, name: &str) -> Vec<u8> {
    let ino = fs.lookup(name).unwrap().ino;
    let fh = fs.open(ino, false, false, "cat").unwrap();
    let data = fs.read(fh, 0, 1 << 20, "cat").unwrap();
    fs.release(fh);
    data
}

fn write_file(fs: &mut StoreFs<'_>, name: &str, data: &[u8]) -> Result<(), i32> {
    let ino = fs.lookup(name).map(|a| a.ino);
    let fh = match ino {
        Ok(ino) => fs.open(ino, true, true, "vim")?,
        Err(_) => fs.create(name, "vim")?.1,
    };
    fs.write(fh, 0, data, false)?;
    let r = fs.flush(fh, "vim");
    fs.release(fh);
    r
}

#[test]
fn mounting_takes_one_touch_and_reads_take_at_most_half() {
    let t = T::new(16);
    for name in ["a", "b", "c", "d", "e"] {
        t.external_store(name, name.as_bytes(), true);
    }
    let mut fs = t.fs(false);
    let ((), n) = touches(|| fs.unlock().unwrap());
    assert_eq!(n, 1, "mounting: one touch, which also opens one file");
    let (data, n) = touches(|| {
        ["a", "b", "c", "d", "e"]
            .iter()
            .map(|f| read_all(&mut fs, f))
            .collect::<Vec<_>>()
    });
    assert_eq!(data, [b"a", b"b", b"c", b"d", b"e"]);
    assert!(n <= 2, "the four others take at most two touches: {n}");
    let (_, n) = touches(|| read_all(&mut fs, "c"));
    assert_eq!(n, 0, "later reads: from memory");
}

#[test]
fn listing_and_management_salt_reads_take_no_touch() {
    let t = T::new(16);
    t.external_store("notes.txt", b"plain", false);
    let mut fs = t.fs(false);
    fs.unlock().unwrap();
    let (r, n) = touches(|| {
        let names = fs.readdir().unwrap();
        let attr = fs.lookup("notes.txt").unwrap();
        (names.len(), attr.size, read_all(&mut fs, "notes.txt"))
    });
    assert_eq!(r, (1, 5, b"plain".to_vec()));
    assert_eq!(n, 0);
}

#[test]
fn commits_touch_only_for_encrypted_files() {
    let t = T::new(16);
    t.external_store("plain.txt", b"old", false);
    let mut fs = t.fs(false);
    fs.unlock().unwrap();
    let (r, n) = touches(|| write_file(&mut fs, "plain.txt", b"new"));
    assert_eq!((r, n), (Ok(()), 0), "unencrypted: no touch");
    let (r, n) = touches(|| write_file(&mut fs, "new.txt", b"secret"));
    assert_eq!((r, n), (Ok(()), 1), "a created file: encrypted, one touch");
    let on_key = t.on_key();
    assert!(on_key.contains(&("new.txt".to_owned(), true)), "{on_key:?}");
    assert!(
        on_key.contains(&("plain.txt".to_owned(), false)),
        "{on_key:?}"
    );
}

#[test]
fn two_handles_share_one_state_and_never_conflict_with_each_other() {
    let t = T::new(16);
    t.external_store("f", b"0", false);
    let mut fs = t.fs(false);
    fs.unlock().unwrap();
    let ino = fs.lookup("f").unwrap().ino;
    let h1 = fs.open(ino, true, false, "a").unwrap();
    let h2 = fs.open(ino, true, false, "b").unwrap();
    fs.write(h1, 0, b"one", false).unwrap();
    assert_eq!(fs.read(h2, 0, 10, "b").unwrap(), b"one");
    assert_eq!(fs.getattr(ino).unwrap().size, 3, "uncommitted size shown");
    fs.flush(h1, "a").unwrap();
    fs.write(h2, 0, b"two!", false).unwrap();
    fs.flush(h2, "b").unwrap();
    fs.release(h1);
    fs.release(h2);
    assert!(t
        .said
        .borrow()
        .iter()
        .all(|l| !l.contains("changed on the key")));
    assert_eq!(read_all(&mut t.fs(false), "f"), b"two!");
}

#[test]
fn another_program_s_write_is_seen_at_the_next_open() {
    let t = T::new(16);
    t.external_store("doc", b"v1", false);
    let mut fs = t.fs(false);
    fs.unlock().unwrap();
    assert_eq!(read_all(&mut fs, "doc"), b"v1");
    t.external_store("doc", b"v2", false);
    assert_eq!(read_all(&mut fs, "doc"), b"v2", "counted: seen");
    t.external_store("added", b"x", false);
    let names: Vec<String> = fs.readdir().unwrap().into_iter().map(|(_, n)| n).collect();
    assert!(names.contains(&"added".to_owned()));

    // A write that skips the counter is seen only at a whole read.
    t.external_store_uncounted("doc", b"v3", false);
    assert_eq!(read_all(&mut fs, "doc"), b"v2", "not counted: not seen yet");
    fs.reload().unwrap();
    assert_eq!(read_all(&mut fs, "doc"), b"v3");
}

/// A write between the mount's first read and its first request (while the
/// user types the PIN) is seen at the next open.
#[test]
fn a_write_during_the_mount_s_start_up_is_seen() {
    let t = T::new(16);
    t.external_store("doc", b"v1", false);
    let seen = yb_core::runtime::changes(&t.device());
    let store = Store::from_device(&t.reader, &t.piv).unwrap();
    t.external_store("doc", b"v2", false);
    let mut fs = t.fs_of(store, seen, false, PIN);
    fs.unlock().unwrap();
    assert_eq!(read_all(&mut fs, "doc"), b"v2");
}

#[test]
fn a_conflicting_commit_writes_nothing_and_write_anyway_works() {
    let t = T::new(16);
    t.external_store("doc", b"mine", false);
    let mut fs = t.fs(false);
    fs.unlock().unwrap();
    let ino = fs.lookup("doc").unwrap().ino;
    let fh = fs.open(ino, true, false, "vim").unwrap();
    // Another program writes while the editor has the file open.
    t.external_store("doc", b"theirs", false);
    fs.write(fh, 0, b"edited", false).unwrap();
    assert_eq!(fs.flush(fh, "vim"), Err(libc::EIO));
    fs.release(fh);
    assert!(t
        .said
        .borrow()
        .iter()
        .any(|l| l.contains("changed on the key")));
    // Their version stands, and the next open sees it.
    assert_eq!(read_all(&mut fs, "doc"), b"theirs");
    // The editor's "write anyway": opens again, writes, commits.
    assert_eq!(write_file(&mut fs, "doc", b"mine again"), Ok(()));
    assert_eq!(read_all(&mut t.fs(false), "doc"), b"mine again");
}

#[test]
fn a_rename_over_keeps_the_target_s_encryption() {
    let t = T::new(16);
    t.external_store("vault.kdbx", b"old vault", false);
    let mut fs = t.fs(false);
    fs.unlock().unwrap();
    write_file(&mut fs, "vault.kdbx.tmp", b"new vault").unwrap();
    fs.rename("vault.kdbx.tmp", "vault.kdbx", false, "keepass")
        .unwrap();
    assert_eq!(t.on_key(), [("vault.kdbx".to_owned(), false)]);
    assert_eq!(read_all(&mut fs, "vault.kdbx"), b"new vault");
    // RENAME_NOREPLACE over an existing file.
    write_file(&mut fs, "other", b"x").unwrap();
    assert_eq!(
        fs.rename("other", "vault.kdbx", true, "mv"),
        Err(libc::EEXIST)
    );
}

#[test]
fn an_unlinked_open_file_stays_readable_and_is_never_recreated() {
    let t = T::new(16);
    t.external_store("tmp", b"data", false);
    let mut fs = t.fs(false);
    fs.unlock().unwrap();
    let ino = fs.lookup("tmp").unwrap().ino;
    let fh = fs.open(ino, true, false, "a").unwrap();
    fs.unlink("tmp").unwrap();
    assert_eq!(fs.read(fh, 0, 10, "a").unwrap(), b"data");
    fs.write(fh, 0, b"more", false).unwrap();
    fs.flush(fh, "a").unwrap();
    fs.release(fh);
    assert!(t.on_key().is_empty());
    assert_eq!(fs.lookup("tmp"), Err(libc::ENOENT));
}

#[test]
fn a_write_past_the_store_s_room_is_enospc() {
    let t = T::new(4);
    let mut fs = t.fs(false);
    fs.unlock().unwrap();
    let (_, fh) = fs.create("big", "dd").unwrap();
    let huge = vec![7u8; 64 * 1024];
    assert_eq!(fs.write(fh, 0, &huge, false), Err(libc::ENOSPC));
    fs.release(fh);
}

#[test]
fn a_commit_without_a_touch_is_eacces_and_writes_nothing() {
    let t = T::new(16);
    let mut fs = t.fs(false);
    fs.unlock().unwrap();
    emulator::set_touch(false);
    let r = write_file(&mut fs, "secret", b"x");
    emulator::set_touch(true);
    assert_eq!(r, Err(libc::EACCES), "{:?}", t.said.borrow());
    assert!(t.on_key().is_empty());
}

#[test]
fn a_read_only_mount_touches_only_to_read() {
    let t = T::new(16);
    t.external_store("plain", b"p", false);
    t.external_store("secret", b"s", true);
    let (mut fs, n) = touches(|| t.fs(true));
    assert_eq!(n, 0, "no touch at mount");
    assert_eq!(fs.create("x", "touch").err(), Some(libc::EROFS));
    let ino = fs.lookup("plain").unwrap().ino;
    assert_eq!(fs.open(ino, true, false, "vim"), Err(libc::EROFS));
    // The first read caches the management key, and opens one more.
    let (data, n) = touches(|| read_all(&mut fs, "plain"));
    assert_eq!((data, n), (b"p".to_vec(), 1));
    let (data, n) = touches(|| read_all(&mut fs, "secret"));
    assert_eq!(data, b"s");
    assert!(n <= 1);
}

#[test]
fn a_pin_changed_under_the_mount_is_dropped_and_asked_again() {
    let t = T::new(16);
    t.external_store("secret", b"s", true);
    // Newer: the one the mount's touch opens, leaving "secret" unread.
    t.external_store("newer", b"n", true);
    let mut fs = t.fs(false);
    fs.unlock().unwrap();
    // Another tool changes the PIN; the mount's copy is now wrong.
    t.dev.change_pin(PIN, "112233").unwrap();
    let before = t.dev.pin_retries().unwrap();
    // Nothing given when asked: EACCES, and the old PIN cost one try only.
    let ino = fs.lookup("secret").unwrap().ino;
    assert_eq!(fs.open(ino, false, false, "cat"), Err(libc::EACCES));
    assert_eq!(t.dev.pin_retries().unwrap(), before - 1);
    assert!(t
        .said
        .borrow()
        .iter()
        .any(|l| l.contains("PIN was refused")));
    // The next request asks again; the new PIN works.
    t.pins.borrow_mut().push("112233".to_owned());
    let fh = fs.open(ino, false, false, "cat").unwrap();
    assert_eq!(fs.read(fh, 0, 10, "cat").unwrap(), b"s");
    assert_eq!(
        t.dev.pin_retries().unwrap(),
        8,
        "the new PIN reset the count"
    );
}

#[test]
fn a_deactivated_etoken_management_key_refuses_before_any_touch() {
    runtime_dir();
    const FACTORY: &str = "01020304050607080102030405060708";
    const AES: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let piv = HardwarePiv::virtual_etoken(VirtualETokenState::default());
    let reader = VIRTUAL_ETOKEN_READER;
    piv.set_management_key(reader, FACTORY, AES, MgmtAlgo::Aes128)
        .unwrap();
    emulator::power_on(Some(55_555_555));
    emulator::set_touch(true);
    let dev = Device::open_with_io(&IO).unwrap();
    dev.set_pin(PIN).unwrap();
    create_post_quantum_store(&piv, reader, &dev, PIN, AES, MgmtAlgo::Aes128, 8, &|| {}).unwrap();
    let mut state = piv.virtual_etoken_state().unwrap();
    state.management_key_state = 0x04;
    let piv = HardwarePiv::virtual_etoken(state);
    let serial = piv.list_devices().unwrap()[0].serial.clone();
    let store = Store::from_device(reader, &piv).unwrap();
    let key = Key {
        piv: &piv,
        reader,
        family: yb_core::piv::DeviceFamily::ETokenFusion,
        serial: &serial,
        fido2: &|| Device::open_with_io(&IO),
        pin: PIN,
        ask_pin: &|| None,
        allow_low_pin_attempts: false,
        on_touch: &|_| {},
        say: &|_| {},
        device: None,
    };
    let mut fs = StoreFs::new(
        key,
        store,
        0,
        Options {
            read_only: false,
            compression: Compression::None,
        },
    )
    .unwrap();
    let (r, n) = touches(|| fs.unlock());
    let e = r.unwrap_err();
    assert!(format!("{e:#}").contains("deactivated"), "{e:#}");
    assert_eq!(n, 0);
}

#[test]
fn forgetting_drops_every_content_and_secret() {
    // Invariant 0030: at unmount and at removal, the contents and the
    // cached management key are dropped; reading again needs a touch.
    let t = T::new(16);
    t.external_store("plain", b"p", false);
    let mut fs = t.fs(false);
    fs.unlock().unwrap();
    assert_eq!(read_all(&mut fs, "plain"), b"p");
    fs.forget_everything();
    let (data, n) = touches(|| read_all(&mut fs, "plain"));
    assert_eq!(data, b"p");
    assert_eq!(n, 1, "the management key had to be asked again");
}
