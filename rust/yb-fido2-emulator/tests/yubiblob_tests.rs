// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0028, spec 0066 S3.7: stores through libyubiblob's C functions, on a simulated YubiKey (`YB_FIXTURE`) whose FIDO2 side is
//! the emulator, served on a socket (`YB_FIDO2_SOCKET`).

use std::ffi::{c_void, CStr, CString};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

use tempfile::TempDir;
use yb_core::fido2::pairing::open_yubikey;
use yb_core::fido2::socket::SOCKET_ENV;
use yb_core::orchestrator::post_quantum::{create_post_quantum_store, PostQuantumProtection};
use yb_core::orchestrator::store_blob_with;
use yb_core::piv::virtual_piv::fixtures;
use yb_core::piv::{MgmtAlgo, PivBackend, VirtualPiv};
use yb_core::store::Store;
use yb_core::Compression;
use yb_fido2_emulator::server::Server;
use yubiblob::capi::*;

const SERIAL: u32 = 88_888_888;
const FACTORY_MGMT: &str = "010203040506070801020304050607080102030405060708";
const OWN_MGMT: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718";
const FIDO2_PIN: &[u8] = b"fido2-pin";
/// The fixture's PIV PIN: never tried as the FIDO2 PIN.
const PIV_PIN: &[u8] = b"654321";

/// `YB_FIXTURE`, `YB_FIDO2_SOCKET` and the emulator are process-wide: one
/// test at a time.
static LOCK: Mutex<()> = Mutex::new(());

/// A YubiKey with a store of 16 objects, made as `yb format` does, and its FIDO2 side served by the emulator.
struct Card {
    dir: TempDir,
    server: Server,
}

impl Card {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let server = serve(&dir, "fido2.sock", SERIAL);
        let piv = VirtualPiv::from_fixture_yaml(fixtures::WITH_KEY).unwrap();
        let reader = piv.reader_name();
        piv.set_management_key(&reader, FACTORY_MGMT, OWN_MGMT, MgmtAlgo::Tdes)
            .unwrap();
        let dev = open_yubikey(SERIAL, 1, &|| {}).unwrap();
        let pin = std::str::from_utf8(FIDO2_PIN).unwrap();
        dev.set_pin(pin).unwrap();
        create_post_quantum_store(
            &piv,
            &reader,
            &dev,
            pin,
            OWN_MGMT,
            MgmtAlgo::Tdes,
            16,
            &|| {},
        )
        .unwrap();
        drop(dev);
        let card = Self { dir, server };
        piv.save_fixture(&card.path()).unwrap();
        card
    }

    fn path(&self) -> PathBuf {
        self.dir.path().join("card.yaml")
    }

    /// Change the card in place (between sessions).
    fn change(&self, f: impl FnOnce(&VirtualPiv, &str)) {
        let piv = VirtualPiv::from_fixture(&self.path()).unwrap();
        let reader = piv.reader_name();
        f(&piv, &reader);
        piv.save_fixture(&self.path()).unwrap();
    }

    /// Store an unencrypted blob, kept in the card's file (a library
    /// session's writes last as long as the session).
    fn put(&self, name: &str, data: &[u8]) {
        self.change(|piv, reader| {
            let mut store = Store::from_device(reader, piv).unwrap();
            let descriptor = store.descriptor().unwrap().clone();
            let dev = open_yubikey(SERIAL, 1, &|| {}).unwrap();
            let protection = PostQuantumProtection {
                piv,
                reader,
                descriptor: &descriptor,
                fido2: &dev,
                pin: std::str::from_utf8(FIDO2_PIN).unwrap(),
                on_touch: &|| {},
                on_touched: &|| {},
                cache: None,
            };
            let stored = store_blob_with(
                &mut store,
                piv,
                &protection,
                name,
                data,
                false,
                Compression::None,
                None,
            )
            .unwrap();
            assert!(stored);
        });
    }

    fn open(&self, flags: u32) -> Session {
        std::env::set_var("YB_FIXTURE", self.path());
        Session::open(flags)
    }
}

/// A fresh emulator reporting `serial`, served at `dir/name`, used by the
/// next calls.
fn serve(dir: &TempDir, name: &str, serial: u32) -> Server {
    let server = Server::start(&dir.path().join(name), Some(serial)).unwrap();
    std::env::set_var(SOCKET_ENV, &server.path);
    server
}

struct Session(*mut CSession);

impl Drop for Session {
    fn drop(&mut self) {
        unsafe { yubiblob_session_close(self.0) };
    }
}

/// A buffer's bytes, and the buffer freed.
fn take(buffer: *mut CBuffer) -> Vec<u8> {
    unsafe {
        let (data, len) = (yubiblob_buffer_data(buffer), yubiblob_buffer_len(buffer));
        let bytes = std::slice::from_raw_parts(data, len).to_vec();
        yubiblob_buffer_free(buffer);
        bytes
    }
}

impl Session {
    /// On the only device.
    fn open(flags: u32) -> Self {
        let mut s = ptr::null_mut();
        let status = unsafe { yubiblob_session_open(ptr::null(), flags, ptr::null(), &mut s) };
        assert_eq!(status, YUBIBLOB_OK, "{}", last_error());
        Self(s)
    }

    fn store(&self, name: &str, data: &[u8], flags: u32, pin: &[u8]) -> Status {
        self.store_with(name, data, flags, pin, ptr::null())
    }

    fn store_with(
        &self,
        name: &str,
        data: &[u8],
        flags: u32,
        pin: &[u8],
        cancel: *const CCancelToken,
    ) -> Status {
        let name = CString::new(name).unwrap();
        unsafe {
            yubiblob_session_store(
                self.0,
                name.as_ptr(),
                data.as_ptr(),
                data.len(),
                flags,
                pin.as_ptr(),
                pin.len(),
                cancel,
            )
        }
    }

    fn fetch(&self, name: &str, pin: &[u8]) -> Result<Vec<u8>, Status> {
        let name = CString::new(name).unwrap();
        let (pin, len) = (pin.as_ptr(), pin.len());
        let mut b = ptr::null_mut();
        match unsafe {
            yubiblob_session_fetch(self.0, name.as_ptr(), pin, len, ptr::null(), &mut b)
        } {
            YUBIBLOB_OK => Ok(take(b)),
            status => Err(status),
        }
    }

    /// `yubiblob_session_fetch_unencrypted`: the content and the verdict.
    fn fetch_unencrypted(&self, name: &str) -> Result<(Vec<u8>, u32), Status> {
        let name = CString::new(name).unwrap();
        let (mut b, mut verdict) = (ptr::null_mut(), u32::MAX);
        match unsafe {
            yubiblob_session_fetch_unencrypted(self.0, name.as_ptr(), &mut verdict, &mut b)
        } {
            YUBIBLOB_OK => Ok((take(b), verdict)),
            status => Err(status),
        }
    }

    fn remove(&self, name: &str, pin: &[u8]) -> Status {
        let name = CString::new(name).unwrap();
        let (pin, len) = (pin.as_ptr(), pin.len());
        unsafe { yubiblob_session_remove(self.0, name.as_ptr(), 0, pin, len, ptr::null()) }
    }

    /// (name, encrypted, verdict) of every blob.
    fn list(&self) -> Vec<(String, bool, u32)> {
        unsafe {
            let mut blobs = ptr::null_mut();
            let status = yubiblob_session_list(self.0, &mut blobs);
            assert_eq!(status, YUBIBLOB_OK, "{}", last_error());
            let listed = (0..yubiblob_blobs_count(blobs))
                .map(|i| {
                    let b = yubiblob_blobs_get(blobs, i);
                    let name = CStr::from_ptr(yubiblob_blob_name(b)).to_str().unwrap();
                    (
                        name.to_owned(),
                        yubiblob_blob_encrypted(b),
                        yubiblob_blob_verdict(b),
                    )
                })
                .collect();
            yubiblob_blobs_free(blobs);
            listed
        }
    }

    fn refresh(&self) -> Status {
        unsafe { yubiblob_session_refresh(self.0, ptr::null()) }
    }

    /// (the kind of store, the kind of PIN)
    fn kinds(&self) -> (u32, u32) {
        unsafe {
            (
                yubiblob_session_store_kind(self.0),
                yubiblob_session_pin_kind(self.0),
            )
        }
    }

    /// Count the touches announced, and ended.
    fn count_touches(&self, touches: &Touches) {
        let user = ptr::from_ref(touches).cast_mut().cast::<c_void>();
        let status = unsafe {
            yubiblob_session_set_touch_observer(self.0, Some(on_waiting), Some(on_done), user)
        };
        assert_eq!(status, YUBIBLOB_OK);
    }
}

#[derive(Default)]
struct Touches {
    waiting: AtomicU32,
    done: AtomicU32,
}

impl Touches {
    fn seen(&self) -> (u32, u32) {
        (
            self.waiting.load(Ordering::SeqCst),
            self.done.load(Ordering::SeqCst),
        )
    }
}

unsafe extern "C" fn on_waiting(reason: u32, user: *mut c_void) {
    assert_eq!(reason, YUBIBLOB_TOUCH_CONFIRM);
    (*user.cast::<Touches>())
        .waiting
        .fetch_add(1, Ordering::SeqCst);
}

unsafe extern "C" fn on_done(user: *mut c_void) {
    (*user.cast::<Touches>())
        .done
        .fetch_add(1, Ordering::SeqCst);
}

fn last_error() -> String {
    unsafe { CStr::from_ptr(yubiblob_last_error_message()) }
        .to_string_lossy()
        .into_owned()
}

fn lock() -> std::sync::MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[test]
fn round_trips_with_a_touch_per_blob() {
    let _lock = lock();
    let card = Card::new();
    let s = card.open(0);
    assert_eq!(s.kinds(), (YUBIBLOB_KIND_STORE, YUBIBLOB_PIN_FIDO2));

    let touches = Touches::default();
    s.count_touches(&touches);
    let before = card.server.touches();
    let secret = b"a secret to keep ".repeat(300);
    let flags = YUBIBLOB_STORE_ENCRYPT | YUBIBLOB_STORE_COMPRESS;
    assert_eq!(
        s.store("vault.kdbx", &secret, flags, FIDO2_PIN),
        YUBIBLOB_OK,
        "{}",
        last_error()
    );
    assert_eq!(s.store("public", b"plain", 0, FIDO2_PIN), YUBIBLOB_OK);
    assert_eq!(s.fetch("vault.kdbx", FIDO2_PIN).unwrap(), secret);
    assert_eq!(s.fetch("public", FIDO2_PIN).unwrap(), b"plain");
    assert_eq!(card.server.touches() - before, 4, "one touch per blob");
    assert_eq!(touches.seen(), (4, 4), "each announced, and its end");

    // Checked without PIN by the checksum.
    assert_eq!(
        s.list(),
        [
            ("public".to_owned(), false, YUBIBLOB_VERDICT_CHECKSUM_OK),
            ("vault.kdbx".to_owned(), true, YUBIBLOB_VERDICT_CHECKSUM_OK),
        ]
    );

    // Removing needs the management key: the PIN and one touch.
    assert_eq!(
        s.remove("public", FIDO2_PIN),
        YUBIBLOB_OK,
        "{}",
        last_error()
    );
    assert_eq!(touches.seen(), (5, 5));
    assert_eq!(s.list().len(), 1);

    // No observer: still works.
    let status = unsafe { yubiblob_session_set_touch_observer(s.0, None, None, ptr::null_mut()) };
    assert_eq!(status, YUBIBLOB_OK);
    assert_eq!(s.fetch("vault.kdbx", FIDO2_PIN).unwrap(), secret);
    assert_eq!(touches.seen(), (5, 5));
}

/// The FIDO2 PIN only: the PIV PIN is a wrong FIDO2 PIN, with the
/// attempts left; 3 in a row ask for a replug; then, with 3 attempts
/// left, the PIN is not tried (D10).
#[test]
fn fido2_pin_rules() {
    let _lock = lock();
    let card = Card::new();
    let s = card.open(0);
    assert_eq!(s.store("doc", b"data", 0, FIDO2_PIN), YUBIBLOB_OK);

    assert_eq!(s.fetch("doc", PIV_PIN), Err(YUBIBLOB_ERR_WRONG_PIN));
    assert_eq!(yubiblob_last_error_pin_tries(), 7);
    assert_eq!(s.fetch("doc", PIV_PIN), Err(YUBIBLOB_ERR_WRONG_PIN));
    assert_eq!(s.fetch("doc", PIV_PIN), Err(YUBIBLOB_ERR_REPLUG));
    assert_eq!(s.fetch("doc", FIDO2_PIN), Err(YUBIBLOB_ERR_REPLUG));
    card.server.replug();
    assert_eq!(s.fetch("doc", PIV_PIN), Err(YUBIBLOB_ERR_WRONG_PIN));
    assert_eq!(s.fetch("doc", PIV_PIN), Err(YUBIBLOB_ERR_WRONG_PIN));
    assert_eq!(yubiblob_last_error_pin_tries(), 3);

    assert_eq!(
        s.fetch("doc", FIDO2_PIN),
        Err(YUBIBLOB_ERR_FEW_PIN_ATTEMPTS)
    );
    assert_eq!(s.remove("doc", FIDO2_PIN), YUBIBLOB_ERR_FEW_PIN_ATTEMPTS);
    // Without the PIN, the blob can still be read.
    assert_eq!(s.fetch_unencrypted("doc").unwrap().0, b"data");
}

/// A refused touch: nothing written, nothing returned.
#[test]
fn no_touch() {
    let _lock = lock();
    let card = Card::new();
    let s = card.open(0);
    assert_eq!(s.store("doc", b"data", 0, FIDO2_PIN), YUBIBLOB_OK);
    let touches = Touches::default();
    s.count_touches(&touches);
    card.server.set_touch(false);
    assert_eq!(
        s.store("new", b"x", YUBIBLOB_STORE_ENCRYPT, FIDO2_PIN),
        YUBIBLOB_ERR_NO_TOUCH
    );
    assert_eq!(s.fetch("doc", FIDO2_PIN), Err(YUBIBLOB_ERR_NO_TOUCH));
    assert_eq!(s.remove("doc", FIDO2_PIN), YUBIBLOB_ERR_NO_TOUCH);
    // A refused touch ends too: a notice comes down (spec 0051 S5).
    assert_eq!(touches.seen(), (3, 3));
    card.server.set_touch(true);
    assert_eq!(s.list().len(), 1);
}

/// A changed byte is corrupted (checksum, no touch); a changed management
/// key, as after a PIV reset, is tampering (D11).
#[test]
fn corrupted_and_tampered() {
    let _lock = lock();
    let card = Card::new();
    card.put("a", &[0x11; 400]);
    card.put("b", b"kept");
    card.change(|piv, reader| {
        let store = Store::from_device(reader, piv).unwrap();
        let id = store.object_id(store.find_head("a").unwrap().index());
        let mut raw = piv.read_object(reader, id).unwrap();
        raw[40] ^= 0x01;
        piv.write_object(reader, id, &raw, OWN_MGMT).unwrap();
    });
    let s = card.open(0);
    let before = card.server.touches();
    assert_eq!(s.fetch("a", FIDO2_PIN), Err(YUBIBLOB_ERR_CORRUPTED));
    assert_eq!(
        card.server.touches(),
        before,
        "no touch for a corrupted blob"
    );
    assert_eq!(s.list()[0].2, YUBIBLOB_VERDICT_CORRUPTED);
    drop(s);

    card.change(|piv, reader| {
        piv.set_management_key(reader, OWN_MGMT, FACTORY_MGMT, MgmtAlgo::Tdes)
            .unwrap();
    });
    let s = card.open(0);
    assert_eq!(s.fetch("b", FIDO2_PIN), Err(YUBIBLOB_ERR_TAMPERED));
    assert_eq!(s.store("c", b"x", 0, FIDO2_PIN), YUBIBLOB_ERR_TAMPERED);
    assert_eq!(s.remove("b", FIDO2_PIN), YUBIBLOB_ERR_TAMPERED);
    assert_eq!(s.list().len(), 2);
}

/// The FIDO2 side missing, or reset (credential gone).
#[test]
fn fido2_side_missing_or_reset() {
    let _lock = lock();
    let card = Card::new();
    let s = card.open(0);
    assert_eq!(s.store("doc", b"data", 0, FIDO2_PIN), YUBIBLOB_OK);

    // Another YubiKey's FIDO2 side only.
    let _other = serve(&card.dir, "other.sock", SERIAL + 1);
    assert_eq!(s.fetch("doc", FIDO2_PIN), Err(YUBIBLOB_ERR_NO_FIDO2_ACCESS));

    // This YubiKey after a FIDO2 reset: no PIN, then a new PIN.
    let _reset = serve(&card.dir, "reset.sock", SERIAL);
    assert_eq!(s.fetch("doc", FIDO2_PIN), Err(YUBIBLOB_ERR_NO_CREDENTIAL));
    let dev = open_yubikey(SERIAL, 1, &|| {}).unwrap();
    dev.set_pin(std::str::from_utf8(FIDO2_PIN).unwrap())
        .unwrap();
    drop(dev);
    assert_eq!(s.fetch("doc", FIDO2_PIN), Err(YUBIBLOB_ERR_NO_CREDENTIAL));
}

/// Spec 0044: unencrypted blobs read with no PIN and no touch, even with
/// the FIDO2 PIN blocked; encrypted ones refused; corruption detected.
#[test]
fn fetch_unencrypted_without_fido2() {
    let _lock = lock();
    let card = Card::new();
    card.put("public", b"plain");
    let s = card.open(0);
    assert_eq!(
        s.store("secret", b"x", YUBIBLOB_STORE_ENCRYPT, FIDO2_PIN),
        YUBIBLOB_OK
    );
    // 3 wrong PINs in a row: the FIDO2 side refuses until replugged.
    for _ in 0..3 {
        assert_ne!(s.fetch("public", PIV_PIN), Ok(b"plain".to_vec()));
    }
    assert_eq!(s.fetch("public", FIDO2_PIN), Err(YUBIBLOB_ERR_REPLUG));

    let touches = card.server.touches();
    assert_eq!(
        s.fetch_unencrypted("public"),
        Ok((b"plain".to_vec(), YUBIBLOB_VERDICT_CHECKSUM_OK))
    );
    assert_eq!(card.server.touches(), touches, "no touch");
    assert_eq!(s.fetch_unencrypted("secret"), Err(YUBIBLOB_ERR_ENCRYPTED));
    assert_eq!(s.fetch_unencrypted("nothing"), Err(YUBIBLOB_ERR_NOT_FOUND));
    drop(s);

    card.change(|piv, reader| {
        let store = Store::from_device(reader, piv).unwrap();
        let id = store.object_id(store.find_head("public").unwrap().index());
        let mut raw = piv.read_object(reader, id).unwrap();
        raw[40] ^= 0x01;
        piv.write_object(reader, id, &raw, OWN_MGMT).unwrap();
    });
    let s = card.open(0);
    assert_eq!(s.fetch_unencrypted("public"), Err(YUBIBLOB_ERR_CORRUPTED));
}

/// A legacy store still says its kind.
#[test]
fn legacy_kind() {
    let _lock = lock();
    let dir = TempDir::new().unwrap();
    let path: PathBuf = dir.path().join("card.yaml");
    let piv = VirtualPiv::from_fixture_yaml(fixtures::WITH_KEY).unwrap();
    let reader = piv.reader_name();
    Store::format(&reader, &piv, 8, 0x82, FACTORY_MGMT).unwrap();
    piv.save_fixture(Path::new(&path)).unwrap();
    std::env::set_var("YB_FIXTURE", &path);
    let s = Session::open(0);
    assert_eq!(s.kinds(), (YUBIBLOB_KIND_LEGACY, YUBIBLOB_PIN_PIV));
    // Spec 0044 G5: an unencrypted legacy blob needs no PIN.
    assert_eq!(s.store("doc", b"legacy", 0, PIV_PIN), YUBIBLOB_OK);
    let (data, verdict) = s.fetch_unencrypted("doc").unwrap();
    assert_eq!(data, b"legacy");
    assert_ne!(verdict, YUBIBLOB_VERDICT_CORRUPTED);
}

/// Spec 0056 S5: with `YUBIBLOB_OPEN_CACHE_MANAGEMENT_KEY`, the first
/// assertion keeps the management key; then unencrypted blobs are written
/// and read without a touch, encrypted ones still take one; forgetting the
/// key brings the touch back; a session without the cache reads the blobs
/// written that way (one touch).
#[test]
fn cached_management_key_saves_touches() {
    let _lock = lock();
    let card = Card::new();
    let s = card.open(YUBIBLOB_OPEN_CACHE_MANAGEMENT_KEY);
    let touches = || card.server.touches();

    let t = touches();
    assert_eq!(
        s.store("vault.keyx", b"key file", YUBIBLOB_STORE_ENCRYPT, FIDO2_PIN),
        YUBIBLOB_OK,
        "{}",
        last_error()
    );
    assert_eq!(touches() - t, 1, "the first write: one touch");

    let t = touches();
    for version in [&b"vault v1"[..], b"vault v2", b"vault v3"] {
        assert_eq!(
            s.store("vault.kdbx", version, 0, b""),
            YUBIBLOB_OK,
            "{}",
            last_error()
        );
    }
    assert_eq!(s.fetch("vault.kdbx", FIDO2_PIN).unwrap(), b"vault v3");
    assert_eq!(touches() - t, 0, "unencrypted writes and reads: no touch");

    let t = touches();
    assert_eq!(s.fetch("vault.keyx", FIDO2_PIN).unwrap(), b"key file");
    assert_eq!(touches() - t, 1, "an encrypted read: one touch");

    unsafe { yubiblob_session_forget_management_key(s.0) };
    let t = touches();
    assert_eq!(
        s.store("vault.kdbx", b"vault v4", 0, FIDO2_PIN),
        YUBIBLOB_OK
    );
    assert_eq!(touches() - t, 1, "forgotten: one touch again");

    // Without a cached key, the blob is read as any other, its seal
    // checked with one touch (as a client without the cache reads it).
    unsafe { yubiblob_session_forget_management_key(s.0) };
    let t = touches();
    assert_eq!(s.fetch("vault.kdbx", FIDO2_PIN).unwrap(), b"vault v4");
    assert_eq!(touches() - t, 1);
}

/// What a touch callback may do (spec 0066 S3.8): cancel the call's token,
/// and read the session's device; the rest is refused, and the session
/// stays usable.
#[test]
fn inside_a_touch_callback() {
    struct Inside {
        session: *mut CSession,
        cancel: *const CCancelToken,
        seen: Mutex<Vec<Status>>,
    }
    unsafe extern "C" fn waiting(_reason: u32, user: *mut c_void) {
        let c = &*user.cast::<Inside>();
        let (mut list, mut blobs) = (ptr::null_mut(), ptr::null_mut());
        let device = yubiblob_session_device(c.session);
        assert_eq!(yubiblob_device_family(device), YUBIBLOB_FAMILY_YUBIKEY);
        assert_eq!(yubiblob_session_store_kind(c.session), YUBIBLOB_INVALID);
        *c.seen.lock().unwrap() = vec![
            yubiblob_devices_list(ptr::null(), &mut list),
            yubiblob_session_refresh(c.session, ptr::null()),
            yubiblob_session_list(c.session, &mut blobs),
            yubiblob_session_set_touch_observer(c.session, None, None, ptr::null_mut()),
        ];
        yubiblob_session_forget_management_key(c.session);
        yubiblob_session_close(c.session);
        yubiblob_cancel_token_cancel(c.cancel);
    }

    let _lock = lock();
    let card = Card::new();
    let s = card.open(0);
    let mut cancel = ptr::null_mut();
    assert_eq!(
        unsafe { yubiblob_cancel_token_new(&mut cancel) },
        YUBIBLOB_OK
    );
    let inside = Inside {
        session: s.0,
        cancel,
        seen: Mutex::default(),
    };
    let user = ptr::from_ref(&inside).cast_mut().cast::<c_void>();
    let status = unsafe { yubiblob_session_set_touch_observer(s.0, Some(waiting), None, user) };
    assert_eq!(status, YUBIBLOB_OK);
    assert_eq!(
        s.store_with("doc", b"data", 0, FIDO2_PIN, cancel),
        YUBIBLOB_ERR_CANCELED,
        "{}",
        last_error()
    );
    assert_eq!(
        *inside.seen.lock().unwrap(),
        [YUBIBLOB_ERR_INVALID_ARGUMENT; 4]
    );
    unsafe {
        yubiblob_cancel_token_free(cancel);
        yubiblob_session_set_touch_observer(s.0, None, None, ptr::null_mut());
    }
    assert_eq!(s.refresh(), YUBIBLOB_OK, "{}", last_error());
    assert!(s.list().is_empty(), "nothing written");
    assert_eq!(s.store("doc", b"data", 0, FIDO2_PIN), YUBIBLOB_OK);
}

/// A token canceled from a second thread, during a touch.
#[cfg(target_os = "linux")]
#[test]
fn a_second_thread_cancels_a_touch() {
    struct Token(*mut CCancelToken);
    unsafe impl Sync for Token {}
    impl Token {
        fn cancel(&self) {
            unsafe { yubiblob_cancel_token_cancel(self.0) };
        }
    }
    let _lock = lock();
    let card = Card::new();
    let s = card.open(0);
    let mut token = ptr::null_mut();
    assert_eq!(
        unsafe { yubiblob_cancel_token_new(&mut token) },
        YUBIBLOB_OK
    );
    let token = Token(token);
    card.server.set_touch_mode(yb_fido2_emulator::Touch::Never);
    let status = std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(300));
            token.cancel();
        });
        s.store_with("doc", b"data", 0, FIDO2_PIN, token.0)
    });
    assert_eq!(status, YUBIBLOB_ERR_CANCELED);
    unsafe { yubiblob_cancel_token_free(token.0) };
    assert!(s.list().is_empty(), "nothing written");
}
