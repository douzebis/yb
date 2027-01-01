// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! The C interface, ABI 4 (spec 0066 S3.7), over the Rust API.  cbindgen
//! makes `yubiblob.h` from this file: its comments are for C programmers.

use crate::{
    BlobInfo, CancelToken, Device, Error, ErrorKind, Family, OpenOptions, Pin, PinKind,
    RemoveOptions, Result, Secret, Session, StoreKind, StoreOptions, TouchObserver, TouchReason,
    Verdict,
};
use std::cell::{Cell, RefCell};
use std::ffi::{c_char, c_void, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use yb_core::Zeroizing;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// The interface's version.  At startup, check that
/// `yubiblob_abi_version() == YUBIBLOB_ABI_VERSION`, and that
/// `(int)yubiblob_abi_minor() >= YUBIBLOB_ABI_MINOR` (signed: compilers
/// warn of an unsigned number compared with a minor of 0).
pub const YUBIBLOB_ABI_VERSION: u32 = 4;
/// Raised when functions, flags, statuses or values are added.  Accept a
/// status or a value that you don't know.
pub const YUBIBLOB_ABI_MINOR: u32 = 0;

/// What a function that can fail returns: `YUBIBLOB_OK`, or a
/// `YUBIBLOB_ERR_*`.  Out parameters are written only on success.
pub type Status = i32;

pub const YUBIBLOB_OK: Status = 0;
/// No blob of that name.
pub const YUBIBLOB_ERR_NOT_FOUND: Status = 1;
/// The content doesn't fit; nothing was written.
pub const YUBIBLOB_ERR_STORE_FULL: Status = 2;
/// The security key ran out of memory while writing; blobs keep their
/// previous content.
pub const YUBIBLOB_ERR_CARD_FULL: Status = 3;
/// The PIN is wrong; `yubiblob_last_error_pin_tries()` tells the attempts
/// left.
pub const YUBIBLOB_ERR_WRONG_PIN: Status = 4;
/// The PIN is blocked.
pub const YUBIBLOB_ERR_PIN_BLOCKED: Status = 5;
/// No security key, none with that id, or the session's is gone.
pub const YUBIBLOB_ERR_NO_DEVICE: Status = 6;
/// Several security keys, and none named.
pub const YUBIBLOB_ERR_SEVERAL_DEVICES: Status = 7;
/// The security key isn't set up for yb (`yb format`), or its store can't
/// be read.
pub const YUBIBLOB_ERR_NO_STORE: Status = 8;
/// The security key was removed during the call.
pub const YUBIBLOB_ERR_CARD_REMOVED: Status = 9;
/// The blob is damaged.
pub const YUBIBLOB_ERR_CORRUPTED: Status = 10;
/// A write to a legacy store behind a factory PIN or PUK.
pub const YUBIBLOB_ERR_DEFAULT_CREDENTIALS: Status = 11;
/// A bad argument, or a call made from inside a touch callback.
pub const YUBIBLOB_ERR_INVALID_ARGUMENT: Status = 12;
/// Anything else; see `yubiblob_last_error_message()`.
pub const YUBIBLOB_ERR_INTERNAL: Status = 13;
/// A blob's seal doesn't verify, or the management key doesn't match;
/// nothing was returned or written.
pub const YUBIBLOB_ERR_TAMPERED: Status = 14;
/// The security key wasn't touched in time, or the touch was refused.
pub const YUBIBLOB_ERR_NO_TOUCH: Status = 15;
/// 3 PIN attempts or fewer are left: the PIN was not tried.
pub const YUBIBLOB_ERR_FEW_PIN_ATTEMPTS: Status = 16;
/// The security key must be unplugged and plugged back.
pub const YUBIBLOB_ERR_REPLUG: Status = 17;
/// The credential that protects the store is gone.
pub const YUBIBLOB_ERR_NO_CREDENTIAL: Status = 18;
/// The security key's FIDO2 side can't be found or opened.
pub const YUBIBLOB_ERR_NO_FIDO2_ACCESS: Status = 19;
/// `yubiblob_session_fetch_unencrypted` on an encrypted blob.
pub const YUBIBLOB_ERR_ENCRYPTED: Status = 20;
/// An `IF_UNCHANGED` flag, and the blob changed; nothing was written, and
/// the session has read the store again.
pub const YUBIBLOB_ERR_CHANGED: Status = 21;
/// This machine lacks what yb needs; the message says what.
pub const YUBIBLOB_ERR_UNAVAILABLE: Status = 22;
/// The PIN is needed and none was given; nothing was sent to the key.
pub const YUBIBLOB_ERR_PIN_REQUIRED: Status = 23;
/// The call's cancel token was canceled; nothing was written.
pub const YUBIBLOB_ERR_CANCELED: Status = 24;
/// A store of this kind isn't supported on this platform.
pub const YUBIBLOB_ERR_UNSUPPORTED: Status = 25;
/// Another program is in the way; nothing was written.
pub const YUBIBLOB_ERR_BUSY: Status = 26;

/// What a getter of a `YUBIBLOB_FAMILY_*`, `_KIND_*`, `_PIN_*` or
/// `_VERDICT_*` returns for NULL.
pub const YUBIBLOB_INVALID: u32 = u32::MAX;

/// `yubiblob_session_open`: keep the store's management key from the first
/// touch on.  Unencrypted blobs are then written and removed without PIN
/// or touch, until `yubiblob_session_forget_management_key`.
pub const YUBIBLOB_OPEN_CACHE_MANAGEMENT_KEY: u32 = 0x8;

/// `yubiblob_session_store`: encrypt the blob; reading it takes the PIN.
pub const YUBIBLOB_STORE_ENCRYPT: u32 = 0x1;
/// `yubiblob_session_store`: compress the blob if that makes it smaller.
pub const YUBIBLOB_STORE_COMPRESS: u32 = 0x2;
/// `yubiblob_session_store`: fail with `YUBIBLOB_ERR_CHANGED` if the blob
/// changed on the security key since the session last read it.
pub const YUBIBLOB_STORE_IF_UNCHANGED: u32 = 0x4;
/// `yubiblob_session_remove`: as `YUBIBLOB_STORE_IF_UNCHANGED`.
pub const YUBIBLOB_REMOVE_IF_UNCHANGED: u32 = 0x1;

pub const YUBIBLOB_FAMILY_YUBIKEY: u32 = 0;
/// A Thales SafeNet eToken Fusion.
pub const YUBIBLOB_FAMILY_ETOKEN_FUSION: u32 = 1;

/// A legacy store, protected by the PIV PIN, made by older versions of yb.
pub const YUBIBLOB_KIND_LEGACY: u32 = 0;
/// A store, protected by the FIDO2 PIN and touches: what `yb format` makes.
pub const YUBIBLOB_KIND_STORE: u32 = 1;

/// The store asks for the PIV PIN.
pub const YUBIBLOB_PIN_PIV: u32 = 0;
/// The store asks for the FIDO2 PIN.
pub const YUBIBLOB_PIN_FIDO2: u32 = 1;

/// The blob's signature verifies (a legacy store).
pub const YUBIBLOB_VERDICT_VERIFIED: u32 = 0;
/// Written before yb signed blobs.
pub const YUBIBLOB_VERDICT_UNSIGNED: u32 = 1;
/// The blob can't be checked here.
pub const YUBIBLOB_VERDICT_UNVERIFIABLE: u32 = 2;
/// The blob is damaged or was tampered with.
pub const YUBIBLOB_VERDICT_CORRUPTED: u32 = 3;
/// The blob's checksum is right: not damaged, but a forgery would not show.
pub const YUBIBLOB_VERDICT_CHECKSUM_OK: u32 = 4;

/// The touch tells the session's key from the others connected.
pub const YUBIBLOB_TOUCH_SELECT: u32 = 0;
/// The touch confirms a read or a write of the store.
pub const YUBIBLOB_TOUCH_CONFIRM: u32 = 1;

fn status(kind: ErrorKind) -> Status {
    match kind {
        ErrorKind::NotFound => YUBIBLOB_ERR_NOT_FOUND,
        ErrorKind::StoreFull => YUBIBLOB_ERR_STORE_FULL,
        ErrorKind::CardFull => YUBIBLOB_ERR_CARD_FULL,
        ErrorKind::WrongPin => YUBIBLOB_ERR_WRONG_PIN,
        ErrorKind::PinBlocked => YUBIBLOB_ERR_PIN_BLOCKED,
        ErrorKind::NoDevice => YUBIBLOB_ERR_NO_DEVICE,
        ErrorKind::SeveralDevices => YUBIBLOB_ERR_SEVERAL_DEVICES,
        ErrorKind::NoStore => YUBIBLOB_ERR_NO_STORE,
        ErrorKind::CardRemoved => YUBIBLOB_ERR_CARD_REMOVED,
        ErrorKind::Corrupted => YUBIBLOB_ERR_CORRUPTED,
        ErrorKind::DefaultCredentials => YUBIBLOB_ERR_DEFAULT_CREDENTIALS,
        ErrorKind::InvalidArgument => YUBIBLOB_ERR_INVALID_ARGUMENT,
        ErrorKind::Internal => YUBIBLOB_ERR_INTERNAL,
        ErrorKind::Tampered => YUBIBLOB_ERR_TAMPERED,
        ErrorKind::NoTouch => YUBIBLOB_ERR_NO_TOUCH,
        ErrorKind::FewPinAttempts => YUBIBLOB_ERR_FEW_PIN_ATTEMPTS,
        ErrorKind::Replug => YUBIBLOB_ERR_REPLUG,
        ErrorKind::NoCredential => YUBIBLOB_ERR_NO_CREDENTIAL,
        ErrorKind::NoFido2Access => YUBIBLOB_ERR_NO_FIDO2_ACCESS,
        ErrorKind::Encrypted => YUBIBLOB_ERR_ENCRYPTED,
        ErrorKind::Changed => YUBIBLOB_ERR_CHANGED,
        ErrorKind::Unavailable => YUBIBLOB_ERR_UNAVAILABLE,
        ErrorKind::PinRequired => YUBIBLOB_ERR_PIN_REQUIRED,
        ErrorKind::Canceled => YUBIBLOB_ERR_CANCELED,
        ErrorKind::Unsupported => YUBIBLOB_ERR_UNSUPPORTED,
        ErrorKind::Busy => YUBIBLOB_ERR_BUSY,
    }
}

fn verdict_value(v: Verdict) -> u32 {
    match v {
        Verdict::Verified => YUBIBLOB_VERDICT_VERIFIED,
        Verdict::Unsigned => YUBIBLOB_VERDICT_UNSIGNED,
        Verdict::Unverifiable => YUBIBLOB_VERDICT_UNVERIFIABLE,
        Verdict::Corrupted => YUBIBLOB_VERDICT_CORRUPTED,
        Verdict::ChecksumOk => YUBIBLOB_VERDICT_CHECKSUM_OK,
    }
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// A connected security key.  Borrowed: it lives as long as the list or the
/// session it came from, like the strings it gives.
pub struct CDevice {
    id: CString,
    serial: CString,
    family: u32,
    label: Option<CString>,
    firmware: CString,
    has_store: bool,
}

/// The security keys connected.  Owned: `yubiblob_devices_free`.
pub struct CDevices(Vec<CDevice>);

/// A blob, as listed.  Borrowed: it lives as long as its list, like its
/// name.
pub struct CBlob {
    name: CString,
    info: BlobInfo,
}

/// The blobs of a store, sorted by name.  Owned: `yubiblob_blobs_free`.
pub struct CBlobs(Vec<CBlob>);

/// A blob's content.  Owned: `yubiblob_buffer_free`.
pub struct CBuffer(Secret);

/// Ends one call from another thread.  Owned: `yubiblob_cancel_token_free`,
/// once the call it was given to has returned.
pub struct CCancelToken(CancelToken);

/// A session on one security key's store: the store as last read.  Owned:
/// `yubiblob_session_close`.  Any thread may use it, one at a time.
///
/// Until it is closed, `yb format` and yb's key commands refuse to run on
/// that security key.
pub struct CSession {
    session: Session,
    device: CDevice,
}

/// Called when the security key waits for a touch: show a prompt.  `reason`
/// is a `YUBIBLOB_TOUCH_*`.
///
/// It runs on the thread of the call, during the call.  It may cancel the
/// call's token and read `yubiblob_session_device`; any other call on a
/// security key or on the session fails.  It must not let a C++ exception
/// or a `longjmp` out.
pub type TouchWaiting = Option<unsafe extern "C" fn(reason: u32, user: *mut c_void)>;

/// Called when the security key no longer waits for the touch, whatever the
/// outcome: remove the prompt.  Same rules as `yubiblob_touch_waiting_t`.
pub type TouchDone = Option<unsafe extern "C" fn(user: *mut c_void)>;

/// `s` for C: cut at a NUL, which no name or serial of yb's has.
fn c_string(s: &str) -> CString {
    CString::new(s.split('\0').next().unwrap_or_default()).unwrap_or_default()
}

impl From<&Device> for CDevice {
    fn from(d: &Device) -> Self {
        Self {
            id: c_string(d.id()),
            serial: c_string(d.serial()),
            family: match d.family() {
                Family::YubiKey => YUBIBLOB_FAMILY_YUBIKEY,
                Family::ETokenFusion => YUBIBLOB_FAMILY_ETOKEN_FUSION,
            },
            label: d.label().map(c_string),
            firmware: c_string(d.firmware()),
            has_store: d.has_store(),
        }
    }
}

// ---------------------------------------------------------------------------
// Calls: errors, panics, arguments
// ---------------------------------------------------------------------------

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::default());
    static LAST_PIN_TRIES: Cell<i32> = const { Cell::new(-1) };
    /// The session whose device call runs on this thread: a callback of
    /// that call may not use it.
    static CALLING: Cell<*const CSession> = const { Cell::new(ptr::null()) };
}

/// Run a function that can fail: its failure becomes the thread's last
/// error, and a panic a failure.
fn run(f: impl FnOnce() -> Result<()>) -> Status {
    let error = match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => return YUBIBLOB_OK,
        Ok(Err(e)) => e,
        Err(_) => Error {
            kind: ErrorKind::Internal,
            message: "internal error: the library panicked".to_owned(),
            pin_tries: None,
        },
    };
    LAST_ERROR.with(|m| *m.borrow_mut() = c_string(error.message()));
    LAST_PIN_TRIES.with(|t| t.set(error.pin_tries().map_or(-1, i32::from)));
    status(error.kind())
}

/// What a getter gives: `none` for NULL or after a panic.
unsafe fn get<T, R: Copy>(object: *const T, none: R, f: impl FnOnce(&T) -> R) -> R {
    match object.as_ref() {
        Some(o) => catch_unwind(AssertUnwindSafe(|| f(o))).unwrap_or(none),
        None => none,
    }
}

/// Free what `new` gave; NULL is nothing.
unsafe fn free<T>(object: *mut T) {
    if !object.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| drop(Box::from_raw(object))));
    }
}

/// Where a result goes.
unsafe fn out<'a, T>(out: *mut T) -> Result<&'a mut T> {
    out.as_mut()
        .ok_or_else(|| Error::invalid("a result pointer is NULL"))
}

fn new<T>(object: T) -> *mut T {
    Box::into_raw(Box::new(object))
}

unsafe fn text<'a>(s: *const c_char, what: &str) -> Result<&'a str> {
    if s.is_null() {
        return Err(Error::invalid(&format!("the {what} is NULL")));
    }
    CStr::from_ptr(s)
        .to_str()
        .map_err(|_| Error::invalid(&format!("the {what} isn't UTF-8")))
}

unsafe fn bytes<'a>(data: *const u8, len: usize, what: &str) -> Result<&'a [u8]> {
    if len == 0 {
        return Ok(&[]);
    }
    if data.is_null() || len > isize::MAX as usize {
        return Err(Error::invalid(&format!("the {what} is NULL or too long")));
    }
    Ok(std::slice::from_raw_parts(data, len))
}

/// The PIN; a length of 0 is none.
unsafe fn pin_of(pin: *const u8, len: usize) -> Result<Option<Pin>> {
    let pin = bytes(pin, len, "PIN")?;
    if pin.is_empty() {
        return Ok(None);
    }
    std::str::from_utf8(pin)
        .map(|p| Some(Pin::new(p)))
        .map_err(|_| Error::invalid("the PIN isn't UTF-8"))
}

fn known_flags(flags: u32, known: u32) -> Result<()> {
    if flags & !known != 0 {
        return Err(Error::invalid(&format!(
            "unknown flags {:#x}",
            flags & !known
        )));
    }
    Ok(())
}

fn store_options(flags: u32) -> Result<StoreOptions> {
    known_flags(
        flags,
        YUBIBLOB_STORE_ENCRYPT | YUBIBLOB_STORE_COMPRESS | YUBIBLOB_STORE_IF_UNCHANGED,
    )?;
    Ok(StoreOptions::new()
        .encrypt(flags & YUBIBLOB_STORE_ENCRYPT != 0)
        .compress(flags & YUBIBLOB_STORE_COMPRESS != 0)
        .if_unchanged(flags & YUBIBLOB_STORE_IF_UNCHANGED != 0))
}

unsafe fn token<'a>(cancel: *const CCancelToken) -> Option<&'a CancelToken> {
    cancel.as_ref().map(|c| &c.0)
}

/// Whether a callback of this very session's call is running: nothing may
/// then refer to its `Session`, which the call has exclusively.
fn in_its_callback(session: *const CSession) -> bool {
    CALLING.with(Cell::get) == session
}

unsafe fn session_ref<'a>(session: *const CSession) -> Result<&'a Session> {
    if session.is_null() {
        return Err(Error::invalid("the session is NULL"));
    }
    if in_its_callback(session) {
        return Err(Error::invalid(
            "a call on the session from inside its touch callback",
        ));
    }
    Ok(&(*session).session)
}

/// Run `f`, a call that uses or changes the session.
unsafe fn with_session(
    session: *mut CSession,
    f: impl FnOnce(&mut Session) -> Result<()>,
) -> Result<()> {
    struct Restore(*const CSession);
    impl Drop for Restore {
        fn drop(&mut self) {
            CALLING.with(|c| c.set(self.0));
        }
    }
    session_ref(session)?;
    let _restore = Restore(CALLING.with(|c| c.replace(session)));
    f(&mut (*session).session)
}

// ---------------------------------------------------------------------------
// The library
// ---------------------------------------------------------------------------

/// The library's `YUBIBLOB_ABI_VERSION`.
#[no_mangle]
pub extern "C" fn yubiblob_abi_version() -> u32 {
    YUBIBLOB_ABI_VERSION
}

/// The library's `YUBIBLOB_ABI_MINOR`.
#[no_mangle]
pub extern "C" fn yubiblob_abi_minor() -> u32 {
    YUBIBLOB_ABI_MINOR
}

/// The library's release, e.g. "0.8.0", for people.  Static.
#[no_mangle]
pub extern "C" fn yubiblob_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

/// What the calling thread's last failure was, for people, in English;
/// empty before any.  It names no serial number and no secret.  Valid until
/// that thread's next failing call; a success doesn't clear it.
#[no_mangle]
pub extern "C" fn yubiblob_last_error_message() -> *const c_char {
    LAST_ERROR.with(|m| m.borrow().as_ptr())
}

/// The PIN attempts left after the calling thread's last failure, if it was
/// `YUBIBLOB_ERR_WRONG_PIN`; -1 if unknown.
#[no_mangle]
pub extern "C" fn yubiblob_last_error_pin_tries() -> i32 {
    LAST_PIN_TRIES.with(Cell::get)
}

/// Whether canceling ends a pending touch at once (Linux).  Elsewhere, the
/// call ends with `YUBIBLOB_ERR_CANCELED` once the touch is given or times
/// out.
#[no_mangle]
pub extern "C" fn yubiblob_touch_cancel_supported() -> bool {
    crate::touch_cancel_supported()
}

// ---------------------------------------------------------------------------
// Devices
// ---------------------------------------------------------------------------

/// The security keys connected; none is not a failure.  Uses them: waits at
/// most 90 s for other programs, then `YUBIBLOB_ERR_BUSY`.
///
/// # Safety
/// `cancel` is NULL or a token; `out` can be written.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_devices_list(
    cancel: *const CCancelToken,
    out: *mut *mut CDevices,
) -> Status {
    run(|| {
        let out = self::out(out)?;
        let found = crate::devices(token(cancel))?;
        *out = new(CDevices(found.iter().map(CDevice::from).collect()));
        Ok(())
    })
}

/// # Safety
/// `devices` is NULL or a list.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_devices_count(devices: *const CDevices) -> usize {
    get(devices, 0, |d| d.0.len())
}

/// The `i`th security key; NULL out of range.
///
/// # Safety
/// `devices` is NULL or a list.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_devices_get(
    devices: *const CDevices,
    i: usize,
) -> *const CDevice {
    get(devices, ptr::null(), |d| {
        d.0.get(i).map_or(ptr::null(), ptr::from_ref)
    })
}

/// # Safety
/// `devices` is NULL or a list, freed once.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_devices_free(devices: *mut CDevices) {
    free(devices);
}

/// Its name for `yubiblob_session_open`, e.g. "yubikey/32283437".
///
/// # Safety
/// `device` is NULL or a device.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_device_id(device: *const CDevice) -> *const c_char {
    get(device, ptr::null(), |d| d.id.as_ptr())
}

/// The serial number printed on it.
///
/// # Safety
/// `device` is NULL or a device.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_device_serial(device: *const CDevice) -> *const c_char {
    get(device, ptr::null(), |d| d.serial.as_ptr())
}

/// A `YUBIBLOB_FAMILY_*`.
///
/// # Safety
/// `device` is NULL or a device.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_device_family(device: *const CDevice) -> u32 {
    get(device, YUBIBLOB_INVALID, |d| d.family)
}

/// Its product name; NULL when it tells none.
///
/// # Safety
/// `device` is NULL or a device.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_device_label(device: *const CDevice) -> *const c_char {
    get(device, ptr::null(), |d| {
        d.label.as_ref().map_or(ptr::null(), |l| l.as_ptr())
    })
}

/// # Safety
/// `device` is NULL or a device.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_device_firmware(device: *const CDevice) -> *const c_char {
    get(device, ptr::null(), |d| d.firmware.as_ptr())
}

/// Whether it is set up for yb.
///
/// # Safety
/// `device` is NULL or a device.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_device_has_store(device: *const CDevice) -> bool {
    get(device, false, |d| d.has_store)
}

// ---------------------------------------------------------------------------
// Cancel tokens
// ---------------------------------------------------------------------------

/// A token for one call.  A canceled token stays canceled: make a new one
/// for each call.
///
/// # Safety
/// `out` can be written.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_cancel_token_new(out: *mut *mut CCancelToken) -> Status {
    run(|| {
        *self::out(out)? = new(CCancelToken(CancelToken::new()));
        Ok(())
    })
}

/// End the call this token was given to, with `YUBIBLOB_ERR_CANCELED`:
/// before its turn, or at a touch.  A call past its touch completes.  From
/// any thread.
///
/// # Safety
/// `token` is NULL or a token that isn't freed meanwhile.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_cancel_token_cancel(token: *const CCancelToken) {
    get(token, (), |t| t.0.cancel());
}

/// # Safety
/// `token` is NULL or a token that isn't freed meanwhile.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_cancel_token_is_canceled(token: *const CCancelToken) -> bool {
    get(token, false, |t| t.0.is_canceled())
}

/// # Safety
/// `token` is NULL or a token that no call and no thread uses, freed once.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_cancel_token_free(token: *mut CCancelToken) {
    free(token);
}

// ---------------------------------------------------------------------------
// Sessions: calls that use the security key, and settings
// ---------------------------------------------------------------------------

/// Open a session on `device` (a `yubiblob_device_id`, or a serial number;
/// NULL: the only one connected), reading its store.  `flags`:
/// `YUBIBLOB_OPEN_*`.
///
/// Every call that takes `cancel` uses the security key: it blocks, waits
/// at most 90 s for other programs (then `YUBIBLOB_ERR_BUSY`), and may ask
/// for a touch.  `cancel` is a token that ends it, or NULL.
///
/// # Safety
/// `device` is NULL or a string; `cancel` is NULL or a token; `out` can be
/// written.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_session_open(
    device: *const c_char,
    flags: u32,
    cancel: *const CCancelToken,
    out: *mut *mut CSession,
) -> Status {
    run(|| {
        let out = self::out(out)?;
        known_flags(flags, YUBIBLOB_OPEN_CACHE_MANAGEMENT_KEY)?;
        let device = match device.is_null() {
            true => None,
            false => Some(text(device, "device")?),
        };
        let options = OpenOptions::new()
            .cache_management_key(flags & YUBIBLOB_OPEN_CACHE_MANAGEMENT_KEY != 0);
        let session = Session::open(device, &options, token(cancel))?;
        let device = CDevice::from(session.device());
        *out = new(CSession { session, device });
        Ok(())
    })
}

/// Close a session.  Not from one of its touch callbacks, where this does
/// nothing.
///
/// # Safety
/// `session` is NULL or a session, closed once.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_session_close(session: *mut CSession) {
    if !session.is_null() && !in_its_callback(session) {
        free(session);
    }
}

/// Read the store again.
///
/// # Safety
/// `session` is a session; `cancel` is NULL or a token.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_session_refresh(
    session: *mut CSession,
    cancel: *const CCancelToken,
) -> Status {
    run(|| with_session(session, |s| s.refresh(token(cancel))))
}

/// Forget the management key that `YUBIBLOB_OPEN_CACHE_MANAGEMENT_KEY`
/// keeps.
///
/// # Safety
/// `session` is NULL or a session.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_session_forget_management_key(session: *mut CSession) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        with_session(session, |s| {
            s.forget_management_key();
            Ok(())
        })
    }));
}

struct Observer {
    waiting: TouchWaiting,
    done: TouchDone,
    user: *mut c_void,
}

// SAFETY: `user` is only handed back to the callbacks, on the thread that
// uses the session; the caller of `yubiblob_session_set_touch_observer`
// guarantees that they accept it there.
unsafe impl Send for Observer {}

impl TouchObserver for Observer {
    fn waiting(&mut self, reason: TouchReason) {
        let reason = match reason {
            TouchReason::Select => YUBIBLOB_TOUCH_SELECT,
            TouchReason::Confirm => YUBIBLOB_TOUCH_CONFIRM,
        };
        if let Some(f) = self.waiting {
            // SAFETY: as above.
            unsafe { f(reason, self.user) };
        }
    }

    fn done(&mut self) {
        if let Some(f) = self.done {
            // SAFETY: as above.
            unsafe { f(self.user) };
        }
    }
}

/// Who is told of this session's touches; each `waiting` is followed by a
/// `done`.  One may be NULL; both: nobody is told.
///
/// # Safety
/// `session` is a session; until it is closed or this is called again, the
/// callbacks can be called with `user`, on any thread that uses the session.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_session_set_touch_observer(
    session: *mut CSession,
    waiting: TouchWaiting,
    done: TouchDone,
    user: *mut c_void,
) -> Status {
    run(|| {
        with_session(session, |s| {
            s.set_touch_observer(match (waiting, done) {
                (None, None) => None,
                _ => Some(Box::new(Observer {
                    waiting,
                    done,
                    user,
                })),
            });
            Ok(())
        })
    })
}

// ---------------------------------------------------------------------------
// Sessions: answers from the store as last read, at once
// ---------------------------------------------------------------------------

/// The session's security key.  Lives as long as the session.
///
/// # Safety
/// `session` is NULL or a session.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_session_device(session: *const CSession) -> *const CDevice {
    if session.is_null() {
        return ptr::null();
    }
    // Also from a touch callback: only the other field is then in use.
    ptr::addr_of!((*session).device)
}

/// A `YUBIBLOB_KIND_*`.
///
/// # Safety
/// `session` is NULL or a session.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_session_store_kind(session: *const CSession) -> u32 {
    session_ref(session).map_or(YUBIBLOB_INVALID, |s| {
        get(s, YUBIBLOB_INVALID, |s| match s.store_kind() {
            StoreKind::Legacy => YUBIBLOB_KIND_LEGACY,
            StoreKind::Store => YUBIBLOB_KIND_STORE,
        })
    })
}

/// Which PIN to ask the user for: a `YUBIBLOB_PIN_*`.
///
/// # Safety
/// `session` is NULL or a session.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_session_pin_kind(session: *const CSession) -> u32 {
    session_ref(session).map_or(YUBIBLOB_INVALID, |s| {
        get(s, YUBIBLOB_INVALID, |s| match s.pin_kind() {
            PinKind::Piv => YUBIBLOB_PIN_PIV,
            PinKind::Fido2 => YUBIBLOB_PIN_FIDO2,
        })
    })
}

/// The largest content, in bytes, that `yubiblob_session_store` with these
/// `flags` would fit under `name` now, before any compression.  Replacing a
/// blob needs room for the new copy beside the old one.
///
/// # Safety
/// `session` is a session; `name` is a string; `out` can be written.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_session_room_for(
    session: *const CSession,
    name: *const c_char,
    flags: u32,
    out: *mut u64,
) -> Status {
    run(|| {
        let out = self::out(out)?;
        let options = store_options(flags)?;
        *out = session_ref(session)?.room_for(text(name, "name")?, &options);
        Ok(())
    })
}

/// The blobs, sorted by name.
///
/// # Safety
/// `session` is a session; `out` can be written.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_session_list(
    session: *const CSession,
    out: *mut *mut CBlobs,
) -> Status {
    run(|| {
        let out = self::out(out)?;
        let blobs = session_ref(session)?.list().into_iter().map(|info| CBlob {
            name: c_string(info.name()),
            info,
        });
        *out = new(CBlobs(blobs.collect()));
        Ok(())
    })
}

/// # Safety
/// `blobs` is NULL or a list.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_blobs_count(blobs: *const CBlobs) -> usize {
    get(blobs, 0, |b| b.0.len())
}

/// The `i`th blob; NULL out of range.
///
/// # Safety
/// `blobs` is NULL or a list.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_blobs_get(blobs: *const CBlobs, i: usize) -> *const CBlob {
    get(blobs, ptr::null(), |b| {
        b.0.get(i).map_or(ptr::null(), ptr::from_ref)
    })
}

/// # Safety
/// `blobs` is NULL or a list, freed once.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_blobs_free(blobs: *mut CBlobs) {
    free(blobs);
}

/// # Safety
/// `blob` is NULL or a blob.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_blob_name(blob: *const CBlob) -> *const c_char {
    get(blob, ptr::null(), |b| b.name.as_ptr())
}

/// The size of its content, in bytes.
///
/// # Safety
/// `blob` is NULL or a blob.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_blob_size(blob: *const CBlob) -> u64 {
    get(blob, 0, |b| b.info.size())
}

/// When it was stored, in Unix seconds.
///
/// # Safety
/// `blob` is NULL or a blob.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_blob_mtime(blob: *const CBlob) -> i64 {
    get(blob, 0, |b| b.info.mtime.into())
}

/// Changes with every write of the blob.
///
/// # Safety
/// `blob` is NULL or a blob.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_blob_generation(blob: *const CBlob) -> u64 {
    get(blob, 0, |b| b.info.generation())
}

/// # Safety
/// `blob` is NULL or a blob.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_blob_encrypted(blob: *const CBlob) -> bool {
    get(blob, false, |b| b.info.encrypted())
}

/// What a check without the PIN says of it: a `YUBIBLOB_VERDICT_*`.
///
/// # Safety
/// `blob` is NULL or a blob.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_blob_verdict(blob: *const CBlob) -> u32 {
    get(blob, YUBIBLOB_INVALID, |b| verdict_value(b.info.verdict()))
}

/// An unencrypted blob, without PIN or touch: also when the PIN is blocked.
/// `verdict` (or NULL) says what was checked; `YUBIBLOB_VERDICT_CHECKSUM_OK`
/// doesn't exclude a forgery: use such content only if it has its own
/// integrity check.
///
/// # Safety
/// `session` is a session; `name` is a string; `verdict` is NULL or can be
/// written; `out` can be written.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_session_fetch_unencrypted(
    session: *const CSession,
    name: *const c_char,
    verdict: *mut u32,
    out: *mut *mut CBuffer,
) -> Status {
    run(|| {
        let out = self::out(out)?;
        let found = session_ref(session)?.fetch_unencrypted(text(name, "name")?)?;
        if let Some(verdict) = verdict.as_mut() {
            *verdict = verdict_value(found.verdict());
        }
        *out = new(CBuffer(Secret(Zeroizing::new(found.into_data()))));
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// Sessions: content
// ---------------------------------------------------------------------------

/// A blob's content.
///
/// The PIN, here and below, is UTF-8, `pin_len` bytes long, without a NUL;
/// a length of 0 is no PIN.  Where one is needed and none is given:
/// `YUBIBLOB_ERR_PIN_REQUIRED`, at once.
///
/// # Safety
/// `session` is a session; `name` is a string; `pin` has `pin_len` bytes;
/// `cancel` is NULL or a token; `out` can be written.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_session_fetch(
    session: *mut CSession,
    name: *const c_char,
    pin: *const u8,
    pin_len: usize,
    cancel: *const CCancelToken,
    out: *mut *mut CBuffer,
) -> Status {
    run(|| {
        let out = self::out(out)?;
        let (name, pin) = (text(name, "name")?, pin_of(pin, pin_len)?);
        with_session(session, |s| {
            *out = new(CBuffer(s.fetch(name, pin.as_ref(), token(cancel))?));
            Ok(())
        })
    })
}

/// Store a blob, replacing one of that name once the new one is written.
/// `flags`: `YUBIBLOB_STORE_*`.
///
/// # Safety
/// `session` is a session; `name` is a string; `data` has `len` bytes;
/// `pin` has `pin_len` bytes; `cancel` is NULL or a token.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_session_store(
    session: *mut CSession,
    name: *const c_char,
    data: *const u8,
    len: usize,
    flags: u32,
    pin: *const u8,
    pin_len: usize,
    cancel: *const CCancelToken,
) -> Status {
    run(|| {
        let options = store_options(flags)?;
        let (name, data) = (text(name, "name")?, bytes(data, len, "content")?);
        let pin = pin_of(pin, pin_len)?;
        with_session(session, |s| {
            s.store(name, data, pin.as_ref(), &options, token(cancel))
        })
    })
}

/// Remove a blob.  `flags`: `YUBIBLOB_REMOVE_*`.
///
/// # Safety
/// `session` is a session; `name` is a string; `pin` has `pin_len` bytes;
/// `cancel` is NULL or a token.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_session_remove(
    session: *mut CSession,
    name: *const c_char,
    flags: u32,
    pin: *const u8,
    pin_len: usize,
    cancel: *const CCancelToken,
) -> Status {
    run(|| {
        known_flags(flags, YUBIBLOB_REMOVE_IF_UNCHANGED)?;
        let options = RemoveOptions::new().if_unchanged(flags & YUBIBLOB_REMOVE_IF_UNCHANGED != 0);
        let (name, pin) = (text(name, "name")?, pin_of(pin, pin_len)?);
        with_session(session, |s| {
            s.remove(name, pin.as_ref(), &options, token(cancel))
        })
    })
}

/// A buffer's bytes: never NULL for a buffer, even an empty one.
///
/// # Safety
/// `buffer` is NULL or a buffer.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_buffer_data(buffer: *const CBuffer) -> *const u8 {
    get(buffer, ptr::null(), |b| b.0.as_ptr())
}

/// # Safety
/// `buffer` is NULL or a buffer.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_buffer_len(buffer: *const CBuffer) -> usize {
    get(buffer, 0, |b| b.0.len())
}

/// Overwrite a buffer's bytes, and free it.
///
/// # Safety
/// `buffer` is NULL or a buffer, freed once.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_buffer_free(buffer: *mut CBuffer) {
    free(buffer);
}

#[cfg(test)]
mod tests {
    use super::*;
    use yb_core::session::Kind;

    /// Every kind has its status, the number of yb-core's table; none is
    /// missing and no number is used twice.
    #[test]
    fn every_kind_has_its_status() {
        let kinds = [
            Kind::NotFound,
            Kind::StoreFull,
            Kind::CardFull,
            Kind::WrongPin,
            Kind::PinBlocked,
            Kind::NoDevice,
            Kind::SeveralDevices,
            Kind::NoStore,
            Kind::CardRemoved,
            Kind::Corrupted,
            Kind::DefaultCredentials,
            Kind::InvalidArgument,
            Kind::Internal,
            Kind::Tampered,
            Kind::NoTouch,
            Kind::FewPinAttempts,
            Kind::Replug,
            Kind::NoCredential,
            Kind::NoFido2Access,
            Kind::Encrypted,
            Kind::Changed,
            Kind::Unavailable,
            Kind::PinRequired,
            Kind::Canceled,
            Kind::Unsupported,
            Kind::Busy,
        ];
        for (kind, number) in kinds.into_iter().zip(1..) {
            assert_eq!(status(kind.into()), number, "{kind:?}");
            assert_eq!(kind.status(), number, "{kind:?}");
        }
        assert_eq!(kinds.len(), YUBIBLOB_ERR_BUSY as usize);
    }

    /// A panic never crosses the interface; a success doesn't clear the
    /// last error.
    #[test]
    fn a_panic_becomes_an_internal_error() {
        let message = || unsafe { CStr::from_ptr(yubiblob_last_error_message()) };
        assert!(message().is_empty());
        assert_eq!(run(|| panic!("boom")), YUBIBLOB_ERR_INTERNAL);
        assert!(message().to_str().unwrap().contains("internal error"));
        assert_eq!(run(|| Ok(())), YUBIBLOB_OK);
        assert!(!message().is_empty());
        let none = unsafe { get(&0, -1, |_| panic!("boom")) };
        assert_eq!(none, -1);
    }
}
