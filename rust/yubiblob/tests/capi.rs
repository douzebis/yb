// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! libyubiblob's C functions, ABI 4 (spec 0066 S3.7), on a simulated
//! YubiKey with a legacy store (`YB_FIXTURE`).  Stores are tested in
//! `yb-fido2-emulator/tests/yubiblob_tests.rs`, the header and the built
//! library by `scripts/check-libyubiblob`.

use std::ffi::{c_char, CStr, CString};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Mutex;

use tempfile::TempDir;
use yb_core::auxiliaries::{
    enable_pin_protected_management_key, generate_random_management_key, KeySwitch,
};
use yb_core::piv::virtual_piv::fixtures;
use yb_core::store::Store;
use yb_core::{PivBackend, VirtualPiv};
use yubiblob::capi::*;

const FACTORY_KEY: &str = "010203040506070801020304050607080102030405060708";
const PIN: &[u8] = b"654321";

const ENCRYPTED: u32 = YUBIBLOB_STORE_ENCRYPT | YUBIBLOB_STORE_COMPRESS;

/// `YB_FIXTURE` is process-wide: one test at a time sets it and opens.
static FIXTURE: Mutex<()> = Mutex::new(());

/// A YubiKey as `yb format` leaves it: a certificate in slot 0x82, a store
/// of `objects` objects, the management key kept on the YubiKey behind the
/// PIN.  `before_save` may change the card further.
fn card(
    dir: &TempDir,
    yaml: &str,
    pin: &str,
    objects: u8,
    before_save: impl FnOnce(&VirtualPiv),
) -> PathBuf {
    let piv = VirtualPiv::from_fixture_yaml(yaml).unwrap();
    let reader = piv.reader_name();
    piv.generate_key(&reader, 0x82, Some(FACTORY_KEY)).unwrap();
    piv.generate_certificate(&reader, 0x82, "CN=Test", FACTORY_KEY, None)
        .unwrap();
    Store::format(&reader, &piv, objects, 0x82, FACTORY_KEY).unwrap();
    piv.verify_pin(&reader, pin).unwrap();
    let algo = piv.management_key_algorithm(&reader).unwrap();
    let new_key = generate_random_management_key(algo);
    enable_pin_protected_management_key(
        &reader,
        &piv,
        &KeySwitch {
            old_key: FACTORY_KEY,
            old_key_in_printed: false,
            new_key: &new_key,
            algo,
            clearing_legacy_flag: false,
        },
    )
    .unwrap();
    before_save(&piv);
    let path = dir.path().join("card.yaml");
    piv.save_fixture(&path).unwrap();
    path
}

fn standard_card(dir: &TempDir) -> PathBuf {
    card(dir, fixtures::WITH_KEY, "654321", 16, |_| {})
}

fn text(s: *const c_char) -> String {
    assert!(!s.is_null());
    let s = unsafe { CStr::from_ptr(s) };
    s.to_str().unwrap().to_owned()
}

fn last_error() -> String {
    text(yubiblob_last_error_message())
}

/// A session on the card in `path`, closed when dropped.
#[derive(Debug)]
struct Opened(*mut CSession);

impl Drop for Opened {
    fn drop(&mut self) {
        unsafe { yubiblob_session_close(self.0) };
    }
}

fn open_device(device: *const c_char, flags: u32) -> Result<Opened, Status> {
    let mut s = ptr::null_mut();
    match unsafe { yubiblob_session_open(device, flags, ptr::null(), &mut s) } {
        YUBIBLOB_OK => Ok(Opened(s)),
        status => {
            assert!(s.is_null(), "written on failure");
            Err(status)
        }
    }
}

fn open(path: &Path, flags: u32) -> Result<Opened, Status> {
    let _lock = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("YB_FIXTURE", path);
    open_device(ptr::null(), flags)
}

/// A buffer's bytes, and the buffer freed.
fn take(buffer: *mut CBuffer) -> Vec<u8> {
    unsafe {
        let data = yubiblob_buffer_data(buffer);
        assert!(!data.is_null());
        let bytes = std::slice::from_raw_parts(data, yubiblob_buffer_len(buffer)).to_vec();
        yubiblob_buffer_free(buffer);
        bytes
    }
}

#[derive(Debug, PartialEq)]
struct Listed {
    name: String,
    size: u64,
    generation: u64,
    encrypted: bool,
    verdict: u32,
}

impl Opened {
    fn store(&self, name: &str, data: &[u8], flags: u32, pin: &[u8]) -> Status {
        let name = CString::new(name).unwrap();
        let (data, len) = (data.as_ptr(), data.len());
        let (pin, pin_len) = (pin.as_ptr(), pin.len());
        unsafe {
            yubiblob_session_store(
                self.0,
                name.as_ptr(),
                data,
                len,
                flags,
                pin,
                pin_len,
                ptr::null(),
            )
        }
    }

    fn fetch(&self, name: &str, pin: &[u8]) -> Result<Vec<u8>, Status> {
        let name = CString::new(name).unwrap();
        let (pin, pin_len) = (pin.as_ptr(), pin.len());
        let mut b = ptr::null_mut();
        match unsafe {
            yubiblob_session_fetch(self.0, name.as_ptr(), pin, pin_len, ptr::null(), &mut b)
        } {
            YUBIBLOB_OK => Ok(take(b)),
            status => {
                assert!(b.is_null(), "written on failure");
                Err(status)
            }
        }
    }

    fn fetch_unencrypted(&self, name: &str) -> Result<(Vec<u8>, u32), Status> {
        let name = CString::new(name).unwrap();
        let (mut b, mut verdict) = (ptr::null_mut(), 77);
        match unsafe {
            yubiblob_session_fetch_unencrypted(self.0, name.as_ptr(), &mut verdict, &mut b)
        } {
            YUBIBLOB_OK => Ok((take(b), verdict)),
            status => {
                assert!(b.is_null() && verdict == 77, "written on failure");
                Err(status)
            }
        }
    }

    fn remove(&self, name: &str, flags: u32) -> Status {
        let name = CString::new(name).unwrap();
        let (pin, pin_len) = (PIN.as_ptr(), PIN.len());
        unsafe { yubiblob_session_remove(self.0, name.as_ptr(), flags, pin, pin_len, ptr::null()) }
    }

    fn room_for(&self, name: &str, flags: u32) -> u64 {
        let name = CString::new(name).unwrap();
        let mut room = 0;
        let status = unsafe { yubiblob_session_room_for(self.0, name.as_ptr(), flags, &mut room) };
        assert_eq!(status, YUBIBLOB_OK, "{}", last_error());
        room
    }

    fn list(&self) -> Vec<Listed> {
        unsafe {
            let mut blobs = ptr::null_mut();
            let status = yubiblob_session_list(self.0, &mut blobs);
            assert_eq!(status, YUBIBLOB_OK, "{}", last_error());
            let count = yubiblob_blobs_count(blobs);
            let listed = (0..count)
                .map(|i| {
                    let b = yubiblob_blobs_get(blobs, i);
                    assert!(yubiblob_blob_mtime(b) > 0);
                    Listed {
                        name: text(yubiblob_blob_name(b)),
                        size: yubiblob_blob_size(b),
                        generation: yubiblob_blob_generation(b),
                        encrypted: yubiblob_blob_encrypted(b),
                        verdict: yubiblob_blob_verdict(b),
                    }
                })
                .collect();
            assert!(yubiblob_blobs_get(blobs, count).is_null(), "out of range");
            yubiblob_blobs_free(blobs);
            listed
        }
    }
}

#[test]
fn versions() {
    assert_eq!((yubiblob_abi_version(), yubiblob_abi_minor()), (4, 0));
    assert_eq!(text(yubiblob_version()), env!("CARGO_PKG_VERSION"));
    assert_eq!(yubiblob_touch_cancel_supported(), cfg!(target_os = "linux"));
}

#[test]
fn devices() {
    let dir = TempDir::new().unwrap();
    let path = standard_card(&dir);
    let _lock = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("YB_FIXTURE", &path);
    unsafe {
        let mut list = ptr::null_mut();
        assert_eq!(yubiblob_devices_list(ptr::null(), &mut list), YUBIBLOB_OK);
        assert_eq!(yubiblob_devices_count(list), 1);
        assert!(yubiblob_devices_get(list, 1).is_null(), "out of range");
        let d = yubiblob_devices_get(list, 0);
        assert_eq!(text(yubiblob_device_id(d)), "yubikey/88888888");
        assert_eq!(text(yubiblob_device_serial(d)), "88888888");
        assert_eq!(yubiblob_device_family(d), YUBIBLOB_FAMILY_YUBIKEY);
        assert!(yubiblob_device_label(d).is_null(), "a YubiKey has no label");
        assert_eq!(text(yubiblob_device_firmware(d)), "5.4.3");
        assert!(yubiblob_device_has_store(d));
        yubiblob_devices_free(list);
    }

    // Opened by id, by serial, or as the only one.
    for device in [
        c"yubikey/88888888".as_ptr(),
        c"88888888".as_ptr(),
        ptr::null(),
    ] {
        let s = open_device(device, 0).unwrap();
        let d = unsafe { yubiblob_session_device(s.0) };
        assert_eq!(text(unsafe { yubiblob_device_id(d) }), "yubikey/88888888");
    }
    for (device, status) in [
        (c"433RFL61", YUBIBLOB_ERR_NO_DEVICE),
        (c"etoken/88888888", YUBIBLOB_ERR_NO_DEVICE),
        (c"nfc/88888888", YUBIBLOB_ERR_INVALID_ARGUMENT),
    ] {
        assert_eq!(open_device(device.as_ptr(), 0).unwrap_err(), status);
    }
}

/// Store, list, fetch, replace, remove, on a session that keeps up with its
/// own writes.
#[test]
fn a_blob_from_store_to_removal() {
    let dir = TempDir::new().unwrap();
    let s = open(&standard_card(&dir), 0).unwrap();
    unsafe {
        assert_eq!(yubiblob_session_store_kind(s.0), YUBIBLOB_KIND_LEGACY);
        assert_eq!(yubiblob_session_pin_kind(s.0), YUBIBLOB_PIN_PIV);
    }
    assert_eq!(
        s.store("vault", b"first version", ENCRYPTED, PIN),
        YUBIBLOB_OK,
        "{}",
        last_error()
    );
    let first = s.list();
    assert_eq!(first.len(), 1);
    assert_eq!((first[0].name.as_str(), first[0].size), ("vault", 13));
    assert!(first[0].encrypted);
    assert_eq!(first[0].verdict, YUBIBLOB_VERDICT_VERIFIED);
    assert_eq!(s.fetch("vault", PIN).unwrap(), b"first version");

    let checked = ENCRYPTED | YUBIBLOB_STORE_IF_UNCHANGED;
    assert_eq!(s.store("vault", b"second", checked, PIN), YUBIBLOB_OK);
    assert_ne!(s.list()[0].generation, first[0].generation);
    assert_eq!(s.fetch("vault", PIN).unwrap(), b"second");
    assert_eq!(
        unsafe { yubiblob_session_refresh(s.0, ptr::null()) },
        YUBIBLOB_OK
    );
    assert_eq!(s.fetch("vault", PIN).unwrap(), b"second");

    assert_eq!(s.remove("vault", YUBIBLOB_REMOVE_IF_UNCHANGED), YUBIBLOB_OK);
    assert!(s.list().is_empty());
    assert_eq!(s.remove("vault", 0), YUBIBLOB_ERR_NOT_FOUND);
    assert_eq!(s.fetch("vault", PIN), Err(YUBIBLOB_ERR_NOT_FOUND));
}

/// Unencrypted and empty blobs: no PIN to read, and a buffer's data is
/// never NULL.
#[test]
fn unencrypted_and_empty_blobs() {
    let dir = TempDir::new().unwrap();
    let s = open(&standard_card(&dir), 0).unwrap();
    assert_eq!(s.store("note", b"plain", 0, PIN), YUBIBLOB_OK);
    assert_eq!(s.store("empty", b"", 0, PIN), YUBIBLOB_OK);
    assert_eq!(s.fetch("note", b"").unwrap(), b"plain");
    let verified = YUBIBLOB_VERDICT_VERIFIED;
    assert_eq!(
        s.fetch_unencrypted("note"),
        Ok((b"plain".to_vec(), verified))
    );
    assert_eq!(s.fetch_unencrypted("empty"), Ok((Vec::new(), verified)));
    assert_eq!(s.store("s", b"x", ENCRYPTED, PIN), YUBIBLOB_OK);
    assert_eq!(s.fetch_unencrypted("s"), Err(YUBIBLOB_ERR_ENCRYPTED));
    // No verdict asked.
    let mut b = ptr::null_mut();
    let status = unsafe {
        yubiblob_session_fetch_unencrypted(s.0, c"note".as_ptr(), ptr::null_mut(), &mut b)
    };
    assert_eq!(status, YUBIBLOB_OK);
    assert_eq!(take(b), b"plain");
}

/// A wrong PIN is a wrong PIN, with the attempts left; a success doesn't
/// clear the last error.
#[test]
fn wrong_pin_and_the_last_error() {
    let dir = TempDir::new().unwrap();
    let s = open(&standard_card(&dir), 0).unwrap();
    assert_eq!(
        s.store("x", b"data", ENCRYPTED, b"000000"),
        YUBIBLOB_ERR_WRONG_PIN
    );
    assert_eq!(yubiblob_last_error_pin_tries(), 2);
    assert!(s.list().is_empty(), "nothing written");
    let message = last_error();
    assert!(!message.is_empty());
    assert_eq!(s.store("x", b"data", ENCRYPTED, PIN), YUBIBLOB_OK);
    assert_eq!(last_error(), message);
    assert_eq!(yubiblob_last_error_pin_tries(), 2);
    assert_eq!(s.fetch("missing", PIN), Err(YUBIBLOB_ERR_NOT_FOUND));
    assert_ne!(last_error(), message);
    assert_eq!(yubiblob_last_error_pin_tries(), -1);
}

/// The room told is the room there is; too much is refused before anything
/// is written.
#[test]
fn room() {
    let dir = TempDir::new().unwrap();
    let s = open(&card(&dir, fixtures::WITH_KEY, "654321", 4, |_| {}), 0).unwrap();
    // Before any compression: none asked.
    for flags in [0, YUBIBLOB_STORE_ENCRYPT] {
        let room = s.room_for("big", flags) as usize;
        assert!(room > 0);
        let big = vec![0x5A; room + 1];
        assert_eq!(s.store("big", &big, flags, PIN), YUBIBLOB_ERR_STORE_FULL);
        assert!(s.list().is_empty());
        assert_eq!(s.store("big", &big[..room], flags, PIN), YUBIBLOB_OK);
        assert_eq!(s.remove("big", 0), YUBIBLOB_OK);
    }
}

/// A tampered blob is CORRUPTED, and its content is not returned.
#[test]
fn corrupted_blob_is_not_fetched() {
    let dir = TempDir::new().unwrap();
    let path = card(&dir, fixtures::WITH_KEY, "654321", 16, |piv| {
        let reader = piv.reader_name();
        let mut store = Store::from_device(&reader, piv).unwrap();
        // Unencrypted, so that the stored bytes hold the payload as is.
        let printed = yb_core::auxiliaries::read_printed_keys(&reader, piv, "654321").unwrap();
        let key = printed.current.unwrap();
        let options = yb_core::StoreOptions {
            encryption: yb_core::Encryption::None,
            compression: yb_core::Compression::None,
        };
        assert!(yb_core::store_blob(
            &mut store,
            piv,
            "x",
            b"payload",
            options,
            &key,
            Some("654321")
        )
        .unwrap());
        let head = store.find_head("x").unwrap().index();
        let id = 0x5F_0000 + u32::from(head);
        let mut raw = piv.read_object(&reader, id).unwrap();
        let at = raw.windows(7).position(|w| w == b"payload").unwrap();
        raw[at] ^= 0x01;
        piv.write_object(&reader, id, &raw, &key).unwrap();
    });
    let s = open(&path, 0).unwrap();
    assert_eq!(s.list()[0].verdict, YUBIBLOB_VERDICT_CORRUPTED);
    assert_eq!(s.fetch("x", PIN), Err(YUBIBLOB_ERR_CORRUPTED));
    assert_eq!(s.fetch_unencrypted("x"), Err(YUBIBLOB_ERR_CORRUPTED));
}

/// Factory PIN: writes refused (spec 0024).
#[test]
fn default_credentials() {
    let dir = TempDir::new().unwrap();
    let path = card(&dir, fixtures::DEFAULT, "123456", 16, |_| {});
    let s = open(&path, 0).unwrap();
    assert_eq!(
        s.store("x", b"data", ENCRYPTED, b"123456"),
        YUBIBLOB_ERR_DEFAULT_CREDENTIALS
    );
}

/// A YubiKey without a store is reported as such.
#[test]
fn no_store() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("card.yaml");
    VirtualPiv::from_fixture_yaml(fixtures::WITH_KEY)
        .unwrap()
        .save_fixture(&path)
        .unwrap();
    assert_eq!(open(&path, 0).unwrap_err(), YUBIBLOB_ERR_NO_STORE);
}

/// `pin_len` 0 is no PIN, whatever `pin` is; the other bad PINs are bad
/// arguments, and none reaches the card.
#[test]
fn pins() {
    let dir = TempDir::new().unwrap();
    let s = open(&standard_card(&dir), 0).unwrap();
    assert_eq!(s.store("s", b"x", ENCRYPTED, PIN), YUBIBLOB_OK);
    let fetch = |pin: *const u8, len| {
        let mut b = ptr::null_mut();
        unsafe { yubiblob_session_fetch(s.0, c"s".as_ptr(), pin, len, ptr::null(), &mut b) }
    };
    assert_eq!(fetch(PIN.as_ptr(), 0), YUBIBLOB_ERR_PIN_REQUIRED);
    assert_eq!(fetch(ptr::null(), 0), YUBIBLOB_ERR_PIN_REQUIRED);
    assert_eq!(fetch(ptr::null(), 6), YUBIBLOB_ERR_INVALID_ARGUMENT);
    for bad in [&b"6543\x0021"[..], b"\xff\xfe\xfd\xfc\xfb\xfa"] {
        assert_eq!(s.fetch("s", bad), Err(YUBIBLOB_ERR_INVALID_ARGUMENT));
    }
    assert_eq!(s.fetch("s", b"000000"), Err(YUBIBLOB_ERR_WRONG_PIN));
    assert_eq!(yubiblob_last_error_pin_tries(), 2, "none was tried before");
}

#[test]
fn bad_arguments() {
    let dir = TempDir::new().unwrap();
    let path = standard_card(&dir);
    let invalid = YUBIBLOB_ERR_INVALID_ARGUMENT;
    // ABI 3's open flags are gone.
    for flags in [0x1, 0x2, 0x4, 0x10] {
        assert_eq!(open(&path, flags).unwrap_err(), invalid, "{flags:#x}");
    }
    let s = open(&path, 0).unwrap();
    assert_eq!(s.store("x", b"data", 0x8, PIN), invalid);
    assert_eq!(s.remove("x", 0x2), invalid);
    let (pin, len) = (PIN.as_ptr(), PIN.len());
    let none = ptr::null();
    unsafe {
        let name = c"x".as_ptr();
        let latin1 = c"\xe9".as_ptr();
        for name in [none, latin1] {
            let status = yubiblob_session_store(s.0, name, pin, 1, 0, pin, len, ptr::null());
            assert_eq!(status, invalid);
        }
        let status = yubiblob_session_store(s.0, name, ptr::null(), 1, 0, pin, len, ptr::null());
        assert_eq!(status, invalid, "content NULL with a length");
        // Result pointers and sessions.
        let no_out = ptr::null_mut();
        assert_eq!(
            yubiblob_session_fetch(s.0, name, pin, len, ptr::null(), no_out),
            invalid
        );
        assert_eq!(yubiblob_session_list(s.0, ptr::null_mut()), invalid);
        assert_eq!(
            yubiblob_session_room_for(s.0, name, 0, ptr::null_mut()),
            invalid
        );
        let mut room = 77;
        assert_eq!(
            yubiblob_session_room_for(s.0, name, 0x8, &mut room),
            invalid
        );
        assert_eq!(room, 77, "written on failure");
        assert_eq!(
            yubiblob_session_open(none, 0, ptr::null(), ptr::null_mut()),
            invalid
        );
        assert_eq!(yubiblob_devices_list(ptr::null(), ptr::null_mut()), invalid);
        assert_eq!(yubiblob_cancel_token_new(ptr::null_mut()), invalid);
        let mut blobs = ptr::null_mut();
        assert_eq!(yubiblob_session_list(ptr::null(), &mut blobs), invalid);
        assert_eq!(
            yubiblob_session_refresh(ptr::null_mut(), ptr::null()),
            invalid
        );
        let observer =
            yubiblob_session_set_touch_observer(ptr::null_mut(), None, None, ptr::null_mut());
        assert_eq!(observer, invalid);
    }
}

/// Every getter on NULL, and every free.
#[test]
fn null_objects() {
    unsafe {
        let d = ptr::null();
        assert!(yubiblob_device_id(d).is_null());
        assert!(yubiblob_device_serial(d).is_null());
        assert!(yubiblob_device_label(d).is_null());
        assert!(yubiblob_device_firmware(d).is_null());
        assert_eq!(yubiblob_device_family(d), YUBIBLOB_INVALID);
        assert!(!yubiblob_device_has_store(d));
        assert_eq!(yubiblob_devices_count(ptr::null()), 0);
        assert!(yubiblob_devices_get(ptr::null(), 0).is_null());

        let b = ptr::null();
        assert!(yubiblob_blob_name(b).is_null());
        assert_eq!(yubiblob_blob_size(b), 0);
        assert_eq!(yubiblob_blob_mtime(b), 0);
        assert_eq!(yubiblob_blob_generation(b), 0);
        assert!(!yubiblob_blob_encrypted(b));
        assert_eq!(yubiblob_blob_verdict(b), YUBIBLOB_INVALID);
        assert_eq!(yubiblob_blobs_count(ptr::null()), 0);
        assert!(yubiblob_blobs_get(ptr::null(), 0).is_null());

        assert!(yubiblob_session_device(ptr::null()).is_null());
        assert_eq!(yubiblob_session_store_kind(ptr::null()), YUBIBLOB_INVALID);
        assert_eq!(yubiblob_session_pin_kind(ptr::null()), YUBIBLOB_INVALID);
        assert!(yubiblob_buffer_data(ptr::null()).is_null());
        assert_eq!(yubiblob_buffer_len(ptr::null()), 0);
        assert!(!yubiblob_cancel_token_is_canceled(ptr::null()));

        yubiblob_cancel_token_cancel(ptr::null());
        yubiblob_session_forget_management_key(ptr::null_mut());
        yubiblob_session_close(ptr::null_mut());
        yubiblob_devices_free(ptr::null_mut());
        yubiblob_blobs_free(ptr::null_mut());
        yubiblob_buffer_free(ptr::null_mut());
        yubiblob_cancel_token_free(ptr::null_mut());
    }
}

/// A canceled token ends the call it is given to, and no other.
#[test]
fn cancel_tokens() {
    let dir = TempDir::new().unwrap();
    let s = open(&standard_card(&dir), 0).unwrap();
    unsafe {
        let (mut used, mut other) = (ptr::null_mut(), ptr::null_mut());
        assert_eq!(yubiblob_cancel_token_new(&mut used), YUBIBLOB_OK);
        assert_eq!(yubiblob_cancel_token_new(&mut other), YUBIBLOB_OK);
        assert!(!yubiblob_cancel_token_is_canceled(used));
        yubiblob_cancel_token_cancel(used);
        assert!(yubiblob_cancel_token_is_canceled(used));
        assert_eq!(yubiblob_session_refresh(s.0, used), YUBIBLOB_ERR_CANCELED);
        let mut list: *mut CDevices = ptr::null_mut();
        assert_eq!(
            yubiblob_devices_list(used, &mut list),
            YUBIBLOB_ERR_CANCELED
        );
        assert!(list.is_null(), "written on failure");
        assert_eq!(yubiblob_session_refresh(s.0, other), YUBIBLOB_OK);
        yubiblob_cancel_token_free(used);
        yubiblob_cancel_token_free(other);
    }
}

/// Spec 0064 S4: an eToken found locked up, which yb may not reset, is
/// `YUBIBLOB_ERR_REPLUG`, with what to do in the last error.
#[test]
fn a_locked_up_etoken_is_replug() {
    use yb_core::piv::hardware::HardwarePiv;
    use yb_core::piv::virtual_etoken::{SimLockUp, SimPcsc, VirtualETokenState};
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("card.yaml");
    let lock_up = SimLockUp {
        access: false,
        pcsc: SimPcsc::Unavailable,
        connected_ms: 60_000,
        ..SimLockUp::default()
    };
    HardwarePiv::virtual_etoken_with_lock_up(VirtualETokenState::default(), lock_up)
        .save_fixture(&path)
        .unwrap();
    assert_eq!(open(&path, 0).unwrap_err(), YUBIBLOB_ERR_REPLUG);
    assert!(
        last_error().contains("the eToken stopped answering"),
        "{}",
        last_error()
    );
}
