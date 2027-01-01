// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! libyubiblob: a blob store on a security key, for C and C++ programs (spec
//! 0039).
//!
//! The C interface over `yb-core`: list, fetch, store and remove named
//! blobs on a security key set up with `yb format`, with yb's guarantees
//! (`docs/invariants/`).
//!
//! Stores come in two kinds (`yubiblob_store_info`): the store, protected
//! by the FIDO2 application (`YUBIBLOB_KIND_POST_QUANTUM`, a historical
//! name kept for the ABI: yb uses no post-quantum algorithm), and the
//! legacy store, which used ECDH, less secure: it relies on public-key
//! cryptography that a future quantum computer could break
//! (`YUBIBLOB_KIND_LEGACY`).  `yb format` makes the store (on Windows, for
//! now, the legacy store; spec 0058).  The library reads and writes both, and prints nothing.
//!
//! Conventions, for every function:
//! - it returns a `yubiblob_status_t`; results come through out
//!   parameters, written only on success;
//! - memory it returns is freed with the matching `yubiblob_*_free`;
//! - strings are UTF-8 and NUL-terminated;
//! - `yubiblob_last_error()` describes the calling thread's last failure;
//! - a panic never crosses the interface: it becomes
//!   `YUBIBLOB_ERR_INTERNAL`.

/// The Rust API; it becomes the crate's root with C ABI 4 (spec 0066 S3.6).
pub mod api;

use std::cell::{Cell, RefCell};
use std::ffi::{c_char, c_void, CStr, CString};
use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

use p256::ecdsa::VerifyingKey;
use yb_core::errors::{render, CardError, PcscCode, RenderEnv};
use yb_core::orchestrator::{check_blob_signature, fetch_unencrypted, NoPinFetchError, SigVerdict};
use yb_core::report::StorePresence;
use yb_core::store::Store;
use yb_core::{
    context::OutputOptions, fetch_blob, list_blobs, remove_blobs_checked, store_blob_checked,
    unchanged_since, BeforeWrite, BlobChanged, Compression, Context, ContextOptions, DevicePicker,
    Encryption, SecretOp, SlotKeyCheck, StoreOptions, Zeroizing,
};
use zeroize::Zeroize;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// The interface's version: 0 until 1.0, where changes may break callers
/// between minor versions (spec 0039 G7); 1 since `yubiblob_remove` took
/// `flags` (0.4.0, spec 0049), so that a program built for the old call
/// refuses the new library rather than call it wrongly; 2 since `Device`
/// gained `serial_text` (0.6.0, spec 0054 S10), which changes its size; 3
/// since `Device` gained `family` and `label` (0.7.0, spec 0056 S7).
pub const YUBIBLOB_ABI_VERSION: u32 = 3;

/// What a function returned.
pub type Status = i32;

pub const YUBIBLOB_OK: Status = 0;
/// No blob of that name.
pub const YUBIBLOB_ERR_NOT_FOUND: Status = 1;
/// Not enough free objects, found before writing anything.
pub const YUBIBLOB_ERR_STORE_FULL: Status = 2;
/// The card ran out of memory while writing; blobs keep their previous
/// content (invariant 0001).
pub const YUBIBLOB_ERR_CARD_FULL: Status = 3;
/// Wrong PIN; `yubiblob_last_pin_tries()` gives the tries left.
pub const YUBIBLOB_ERR_WRONG_PIN: Status = 4;
pub const YUBIBLOB_ERR_PIN_BLOCKED: Status = 5;
/// No security key connected, or none with that serial number.
pub const YUBIBLOB_ERR_NO_DEVICE: Status = 6;
/// Several security keys connected, and no serial number given.
pub const YUBIBLOB_ERR_SEVERAL_DEVICES: Status = 7;
/// The security key is not set up for yb (`yb format`).
pub const YUBIBLOB_ERR_NO_STORE: Status = 8;
/// The security key was removed during the call.
pub const YUBIBLOB_ERR_CARD_REMOVED: Status = 9;
/// The blob's signature does not verify (invariant 0006).
pub const YUBIBLOB_ERR_CORRUPTED: Status = 10;
/// Refused: factory PIN or PUK (spec 0024), unless allowed at open.
pub const YUBIBLOB_ERR_DEFAULT_CREDENTIALS: Status = 11;
/// A bad name, a NULL pointer, bad flags.
pub const YUBIBLOB_ERR_INVALID_ARGUMENT: Status = 12;
/// Anything else; see `yubiblob_last_error()`.
pub const YUBIBLOB_ERR_INTERNAL: Status = 13;
/// A store of the current kind: a blob's seal does not verify, or the management
/// key does not match (the PIV application may have been reset); nothing
/// was returned or written (spec 0028).
pub const YUBIBLOB_ERR_TAMPERED: Status = 14;
/// The security key was not touched in time.
pub const YUBIBLOB_ERR_NO_TOUCH: Status = 15;
/// 3 FIDO2 PIN attempts or fewer left: not tried, unless the session was
/// opened with `YUBIBLOB_OPEN_ALLOW_LOW_PIN_ATTEMPTS`.
pub const YUBIBLOB_ERR_FEW_PIN_ATTEMPTS: Status = 16;
/// The security key must be unplugged and replugged: 3 wrong FIDO2 PINs in
/// a row, or an eToken that stopped answering (spec 0064).
pub const YUBIBLOB_ERR_REPLUG: Status = 17;
/// The store's FIDO2 credential is gone (FIDO2 reset).
pub const YUBIBLOB_ERR_NO_CREDENTIAL: Status = 18;
/// The FIDO2 side of the security key cannot be found or opened (FIDO
/// application disabled, or no permission on the device).
pub const YUBIBLOB_ERR_NO_FIDO2_ACCESS: Status = 19;
/// `yubiblob_fetch_unencrypted`: the blob is encrypted, so it needs the
/// PIN (`yubiblob_fetch`); nothing was returned (spec 0044).
pub const YUBIBLOB_ERR_ENCRYPTED: Status = 20;
/// `YUBIBLOB_STORE_IF_UNCHANGED`, `YUBIBLOB_REMOVE_IF_UNCHANGED`: the blob
/// changed on the security key since the session's snapshot (rewritten,
/// removed, or created); nothing was written, and the snapshot is
/// refreshed (spec 0049).
pub const YUBIBLOB_ERR_CHANGED: Status = 21;

/// A blob's signature, as checked with the store's certificate.
pub type SignatureVerdict = i32;

pub const YUBIBLOB_SIGNATURE_VERIFIED: SignatureVerdict = 0;
/// Stored by a yb version before signatures.
pub const YUBIBLOB_SIGNATURE_UNSIGNED: SignatureVerdict = 1;
/// Not checkable here: no certificate to check it with, or a signature
/// version newer than this library knows.
pub const YUBIBLOB_SIGNATURE_UNVERIFIABLE: SignatureVerdict = 2;
pub const YUBIBLOB_SIGNATURE_CORRUPTED: SignatureVerdict = 3;
/// A blob of a store of the current kind whose checksum matches (spec 0028, D5):
/// not corrupted; its authenticity is checked when it is fetched.
pub const YUBIBLOB_SIGNATURE_CHECKSUM_OK: SignatureVerdict = 4;

/// `yubiblob_open` flag: allow writes with the factory PIN or PUK.
pub const YUBIBLOB_OPEN_ALLOW_DEFAULT_CREDENTIALS: u32 = 0x1;
/// `yubiblob_open` flag: try the FIDO2 PIN even with 3 attempts or fewer
/// left (stores of the current kind; a blocked FIDO2 PIN cannot be
/// unblocked).
pub const YUBIBLOB_OPEN_ALLOW_LOW_PIN_ATTEMPTS: u32 = 0x2;
/// `yubiblob_open` flag: keep a snapshot of the store (spec 0049).  The
/// store is read once, at open; questions (`yubiblob_list`,
/// `yubiblob_stat`, `yubiblob_store_info`, `yubiblob_fetch_unencrypted`,
/// and the stored bytes of `yubiblob_fetch`) are answered from the
/// snapshot, as of its last refresh, without reading the security key
/// again.
/// `yubiblob_refresh` reads it again; a store or a removal reads it again
/// anyway, under the card lock, and leaves the snapshot up to date.
pub const YUBIBLOB_OPEN_SNAPSHOT: u32 = 0x4;
/// Keep the management key of a store of the current kind, unwrapped at the
/// session's first assertion, for the session (spec 0056 S5): writes and
/// reads of unencrypted blobs then need no touch.  It is still checked
/// against the card before each use; `yubiblob_forget_management_key`
/// drops it, as closing the session does.
pub const YUBIBLOB_OPEN_CACHE_MANAGEMENT_KEY: u32 = 0x8;

/// `Device.family`: a YubiKey.
pub const YUBIBLOB_FAMILY_YUBIKEY: u32 = 0;
/// `Device.family`: a Thales eToken Fusion (spec 0054).
pub const YUBIBLOB_FAMILY_ETOKEN_FUSION: u32 = 1;

/// `StoreInfo.kind`: a legacy store, protected by the PIV application (the
/// PIV PIN), which used ECDH: less secure, it relies on public-key
/// cryptography that a future quantum computer could break.  `yb format` no longer makes it, except on Windows
/// for now (spec 0058).
pub const YUBIBLOB_KIND_LEGACY: u32 = 0;
/// `StoreInfo.kind`: a store (not a legacy one), protected by the FIDO2
/// application (the PIN and a touch per blob; spec 0028).  The name is
/// historical, kept for the ABI: yb uses no post-quantum algorithm.
pub const YUBIBLOB_KIND_POST_QUANTUM: u32 = 1;
/// `yubiblob_store` flag: encrypt to the store's key (recommended).
pub const YUBIBLOB_STORE_ENCRYPT: u32 = 0x1;
/// `yubiblob_store` flag: compress if it makes the blob smaller.
pub const YUBIBLOB_STORE_COMPRESS: u32 = 0x2;
/// `yubiblob_store` flag, in a snapshot session: fail with
/// `YUBIBLOB_ERR_CHANGED`, writing nothing, if the blob changed on the
/// security key since the snapshot (spec 0049).
pub const YUBIBLOB_STORE_IF_UNCHANGED: u32 = 0x4;
/// `yubiblob_remove` flag, in a snapshot session: as
/// `YUBIBLOB_STORE_IF_UNCHANGED`.
pub const YUBIBLOB_REMOVE_IF_UNCHANGED: u32 = 0x1;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// A connected security key (YubiKey or eToken Fusion).
#[repr(C)]
pub struct Device {
    /// A YubiKey's serial; 0 for other families (use `serial_text`).
    pub serial: u32,
    /// The serial as text, for every family: a YubiKey's number
    /// ("32283437"), an eToken's printed serial ("433RFL61").  Freed with
    /// the list.
    pub serial_text: *mut c_char,
    /// `YUBIBLOB_FAMILY_YUBIKEY` or `YUBIBLOB_FAMILY_ETOKEN_FUSION`.
    pub family: u32,
    /// The device's label (an eToken's product name and part number), or
    /// NULL.  Freed with the list.
    pub label: *mut c_char,
    /// Firmware or applet version, e.g. "5.7.1", "v4.00".
    pub firmware: *mut c_char,
    /// Set up for yb (`yb format`).
    pub has_store: bool,
}

/// A blob, as listed without the PIN.
#[repr(C)]
pub struct BlobInfo {
    pub name: *mut c_char,
    /// Size of the content.
    pub size: u32,
    /// Size on the card (after compression and encryption).
    pub stored_size: u32,
    /// Modification time, Unix seconds.
    pub mtime: u32,
    /// Changes with every write of the blob: tells a changed blob exactly.
    pub generation: u32,
    pub encrypted: bool,
    pub signature: SignatureVerdict,
}

/// The store's room, in objects, and its kind, which tells which PIN to
/// ask for: `YUBIBLOB_KIND_LEGACY` (PIV PIN) or `YUBIBLOB_KIND_POST_QUANTUM`
/// (FIDO2 PIN).
#[repr(C)]
pub struct StoreInfo {
    pub object_count: u32,
    pub free_objects: u32,
    pub kind: u32,
}

/// A session on one security key (opaque).
pub struct Session {
    ctx: Context,
    /// With `YUBIBLOB_OPEN_SNAPSHOT`: the store as the session last read
    /// it under the card lock, or as its own writes left it (spec 0049).
    snapshot: Option<RefCell<Store>>,
    /// With `YUBIBLOB_OPEN_CACHE_MANAGEMENT_KEY`: the management key kept
    /// for the session (spec 0056 S5).
    #[cfg(not(windows))]
    cache: Option<yb_core::orchestrator::post_quantum::ManagementKeyCache>,
}

impl Session {
    /// The session's management key cache, if it keeps one.
    #[cfg(not(windows))]
    fn cache(&self) -> Option<&yb_core::orchestrator::post_quantum::ManagementKeyCache> {
        self.cache.as_ref()
    }

    #[cfg(windows)]
    fn cache(&self) -> Option<&()> {
        None
    }

    /// The store a question is answered from: the snapshot, or a read.
    fn store(&self) -> Outcome<Store> {
        match &self.snapshot {
            Some(snapshot) => Ok(snapshot.borrow().clone()),
            None => load_store(&self.ctx),
        }
    }

    /// Before a refresh or a write in a snapshot session: the device is
    /// still the session's (another one may sit in the same reader now).
    fn check_yubikey(&self) -> Outcome<()> {
        if self.snapshot.is_none() {
            return Ok(());
        }
        let devices = self
            .ctx
            .piv
            .list_devices()
            .map_err(|e| from_error(e, YUBIBLOB_ERR_NO_DEVICE))?;
        match devices.iter().find(|d| d.reader == self.ctx.reader) {
            Some(d) if d.serial == self.ctx.serial() => Ok(()),
            _ => Err(fail(
                YUBIBLOB_ERR_NO_DEVICE,
                format!("the session's {} is no longer connected", self.ctx.family()),
            )),
        }
    }

    /// After a write from `working` (a copy of the snapshot): keep what it
    /// left, which the write read under the card lock, unless the write
    /// failed in the middle: then read the store again.
    fn after_write(&self, working: Store, outcome: &Outcome<()>) {
        let Some(snapshot) = &self.snapshot else {
            return;
        };
        let nothing_written = |status| {
            matches!(
                status,
                YUBIBLOB_ERR_NOT_FOUND
                    | YUBIBLOB_ERR_STORE_FULL
                    | YUBIBLOB_ERR_WRONG_PIN
                    | YUBIBLOB_ERR_PIN_BLOCKED
                    | YUBIBLOB_ERR_DEFAULT_CREDENTIALS
                    | YUBIBLOB_ERR_INVALID_ARGUMENT
                    | YUBIBLOB_ERR_NO_TOUCH
                    | YUBIBLOB_ERR_FEW_PIN_ATTEMPTS
                    | YUBIBLOB_ERR_REPLUG
                    | YUBIBLOB_ERR_NO_CREDENTIAL
                    | YUBIBLOB_ERR_NO_FIDO2_ACCESS
                    | YUBIBLOB_ERR_CHANGED
            )
        };
        match outcome {
            Ok(()) => *snapshot.borrow_mut() = working,
            Err(f) if nothing_written(f.status) => *snapshot.borrow_mut() = working,
            Err(_) => {
                if let Ok(fresh) = load_store(&self.ctx) {
                    *snapshot.borrow_mut() = fresh;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::default());
    static LAST_PIN_TRIES: Cell<i32> = const { Cell::new(-1) };
}

/// A failure, with its status and a message for people.
struct Failure {
    status: Status,
    message: String,
    pin_tries: Option<u8>,
}

type Outcome<T> = Result<T, Failure>;

fn fail(status: Status, message: impl Into<String>) -> Failure {
    Failure {
        status,
        message: message.into(),
        pin_tries: None,
    }
}

/// Raised by the device picker: several security keys and no serial number.
#[derive(Debug)]
struct SeveralDevices;

impl fmt::Display for SeveralDevices {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("several security keys are connected: give a serial number")
    }
}

impl std::error::Error for SeveralDevices {}

/// The status of a `yb-core` error: the card's answer when it tells one,
/// otherwise `default`.  The message is yb's, which names no serial
/// number, reader or secret (invariant 0011).
fn from_error(e: anyhow::Error, default: Status) -> Failure {
    let mut status = default;
    let mut pin_tries = None;
    for cause in e.chain() {
        if cause.downcast_ref::<SeveralDevices>().is_some() {
            status = YUBIBLOB_ERR_SEVERAL_DEVICES;
            break;
        }
        if cause.downcast_ref::<BlobChanged>().is_some() {
            status = YUBIBLOB_ERR_CHANGED;
            break;
        }
        // An eToken discovery found locked up (spec 0064 S4).
        if cause
            .downcast_ref::<yb_core::piv::EtokenUnavailable>()
            .is_some()
        {
            status = YUBIBLOB_ERR_REPLUG;
            break;
        }
        match cause.downcast_ref::<NoPinFetchError>() {
            Some(NoPinFetchError::Encrypted(_)) => {
                status = YUBIBLOB_ERR_ENCRYPTED;
                break;
            }
            Some(NoPinFetchError::Corrupted(_)) => {
                status = YUBIBLOB_ERR_CORRUPTED;
                break;
            }
            None => {}
        }
        #[cfg(not(windows))]
        if let Some(s) = post_quantum_status(cause) {
            status = s;
            break;
        }
        match cause.downcast_ref::<CardError>() {
            Some(CardError::Status { sw, .. }) if sw & 0xFFF0 == 0x63C0 => {
                status = YUBIBLOB_ERR_WRONG_PIN;
                pin_tries = Some((sw & 0x000F) as u8);
                break;
            }
            Some(CardError::Status { sw: 0x6983, .. }) => {
                status = YUBIBLOB_ERR_PIN_BLOCKED;
                break;
            }
            Some(CardError::Status { sw: 0x6A84, .. }) => {
                status = YUBIBLOB_ERR_CARD_FULL;
                break;
            }
            Some(CardError::Pcsc {
                code: PcscCode::RemovedCard | PcscCode::ResetCard,
                ..
            }) => {
                status = YUBIBLOB_ERR_CARD_REMOVED;
                break;
            }
            Some(CardError::Pcsc {
                code: PcscCode::NoReaders,
                ..
            }) => {
                status = YUBIBLOB_ERR_NO_DEVICE;
                break;
            }
            _ => {}
        }
    }
    let env = RenderEnv {
        firmware: None,
        yb_version: None,
    };
    Failure {
        status,
        message: render(&e, &env),
        pin_tries,
    }
}

/// The status of a post-quantum failure (spec 0028).
#[cfg(not(windows))]
fn post_quantum_status(cause: &(dyn std::error::Error + 'static)) -> Option<Status> {
    use yb_core::fido2::{Fido2Error, TouchInterrupted};
    use yb_core::orchestrator::post_quantum::IntegrityError;
    // Only possible once the cancel is exposed (spec 0063 S2).
    if cause.downcast_ref::<TouchInterrupted>().is_some() {
        return Some(YUBIBLOB_ERR_NO_TOUCH);
    }
    if let Some(e) = cause.downcast_ref::<IntegrityError>() {
        return Some(match e {
            IntegrityError::Corrupted(_) => YUBIBLOB_ERR_CORRUPTED,
            IntegrityError::SealFailed(_) | IntegrityError::ManagementKeyMismatch => {
                YUBIBLOB_ERR_TAMPERED
            }
        });
    }
    cause.downcast_ref::<Fido2Error>().map(|e| match e {
        Fido2Error::NoTouch => YUBIBLOB_ERR_NO_TOUCH,
        Fido2Error::PinInvalid => YUBIBLOB_ERR_WRONG_PIN,
        Fido2Error::PinAuthBlocked => YUBIBLOB_ERR_REPLUG,
        Fido2Error::PinBlocked => YUBIBLOB_ERR_PIN_BLOCKED,
        // A post-quantum store's YubiKey had a FIDO2 PIN: none means a
        // FIDO2 reset, which destroyed the credential too.
        Fido2Error::PinNotSet | Fido2Error::NoCredential => YUBIBLOB_ERR_NO_CREDENTIAL,
        Fido2Error::FewAttempts(_) => YUBIBLOB_ERR_FEW_PIN_ATTEMPTS,
        Fido2Error::NoDevice => YUBIBLOB_ERR_NO_FIDO2_ACCESS,
        Fido2Error::Other(_) => YUBIBLOB_ERR_INTERNAL,
    })
}

/// Run a function's body: record its failure for `yubiblob_last_error()`,
/// and turn a panic into `YUBIBLOB_ERR_INTERNAL`.
fn run(body: impl FnOnce() -> Outcome<()>) -> Status {
    let result = catch_unwind(AssertUnwindSafe(body)).unwrap_or_else(|_| {
        Err(fail(
            YUBIBLOB_ERR_INTERNAL,
            "internal error in libyubiblob (please report it)",
        ))
    });
    let (status, message, tries) = match result {
        Ok(()) => (YUBIBLOB_OK, String::new(), None),
        Err(f) => (f.status, f.message, f.pin_tries),
    };
    LAST_ERROR.with(|last| {
        *last.borrow_mut() = CString::new(message.replace('\0', " ")).unwrap_or_default();
    });
    LAST_PIN_TRIES.with(|last| last.set(tries.map_or(-1, i32::from)));
    status
}

// ---------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------

/// # Safety
/// `p` is NULL or a NUL-terminated string.
unsafe fn text<'a>(p: *const c_char, what: &str) -> Outcome<&'a str> {
    if p.is_null() {
        return Err(fail(
            YUBIBLOB_ERR_INVALID_ARGUMENT,
            format!("{what} is NULL"),
        ));
    }
    CStr::from_ptr(p).to_str().map_err(|_| {
        fail(
            YUBIBLOB_ERR_INVALID_ARGUMENT,
            format!("{what} is not UTF-8"),
        )
    })
}

/// # Safety
/// `p` is NULL with `len` 0, or points to `len` readable bytes.
unsafe fn bytes<'a>(p: *const u8, len: usize, what: &str) -> Outcome<&'a [u8]> {
    if len == 0 {
        return Ok(&[]);
    }
    if p.is_null() {
        return Err(fail(
            YUBIBLOB_ERR_INVALID_ARGUMENT,
            format!("{what} is NULL"),
        ));
    }
    Ok(std::slice::from_raw_parts(p, len))
}

/// The PIN, copied into zeroizing memory.
///
/// # Safety
/// As [`bytes`].
unsafe fn pin_text(p: *const u8, len: usize) -> Outcome<Zeroizing<String>> {
    let raw = bytes(p, len, "the PIN")?;
    if raw.is_empty() {
        return Err(fail(YUBIBLOB_ERR_INVALID_ARGUMENT, "the PIN is empty"));
    }
    let pin = Zeroizing::new(raw.to_vec());
    std::str::from_utf8(&pin)
        .map(|s| Zeroizing::new(s.to_owned()))
        .map_err(|_| fail(YUBIBLOB_ERR_INVALID_ARGUMENT, "the PIN is not UTF-8"))
}

/// # Safety
/// `p` is NULL or a valid pointer to a session from `yubiblob_open`.
unsafe fn session_ref<'a>(p: *mut Session) -> Outcome<&'a Session> {
    p.as_ref()
        .ok_or_else(|| fail(YUBIBLOB_ERR_INVALID_ARGUMENT, "the session is NULL"))
}

/// # Safety
/// `p` is NULL or a valid pointer to a session from `yubiblob_open`, not
/// used elsewhere during the call.
unsafe fn session_mut<'a>(p: *mut Session) -> Outcome<&'a mut Session> {
    p.as_mut()
        .ok_or_else(|| fail(YUBIBLOB_ERR_INVALID_ARGUMENT, "the session is NULL"))
}

fn not_null<T>(p: *mut T, what: &str) -> Outcome<()> {
    if p.is_null() {
        Err(fail(
            YUBIBLOB_ERR_INVALID_ARGUMENT,
            format!("{what} is NULL"),
        ))
    } else {
        Ok(())
    }
}

fn owned_text(s: &str) -> *mut c_char {
    CString::new(s.replace('\0', " "))
        .unwrap_or_default()
        .into_raw()
}

/// # Safety
/// `p` is NULL or came from [`owned_text`], and is freed once.
unsafe fn free_text(p: *mut c_char) {
    if !p.is_null() {
        drop(CString::from_raw(p));
    }
}

/// An array handed to the caller: (pointer, count); NULL when empty.
fn owned_array<T>(items: Vec<T>) -> (*mut T, usize) {
    if items.is_empty() {
        return (ptr::null_mut(), 0);
    }
    let count = items.len();
    (Box::into_raw(items.into_boxed_slice()).cast::<T>(), count)
}

/// # Safety
/// `p` and `count` came from [`owned_array`], and are freed once.
unsafe fn take_array<T>(p: *mut T, count: usize) -> Vec<T> {
    if p.is_null() || count == 0 {
        return Vec::new();
    }
    Box::from_raw(ptr::slice_from_raw_parts_mut(p, count)).into_vec()
}

// ---------------------------------------------------------------------------
// Session helpers
// ---------------------------------------------------------------------------

/// Holds the PIN in the session's context for one call, and forgets it,
/// with the management key read with it, when the call ends (G5).
struct PinScope<'a>(&'a Context);

impl<'a> PinScope<'a> {
    /// `pin` is the PIN of the store's kind: the FIDO2 PIN for a
    /// post-quantum store, never held as the PIV PIN (spec 0028, D10).
    fn new(ctx: &'a Context, pin: &str, post_quantum: bool) -> Self {
        if post_quantum {
            ctx.set_fido2_pin(pin);
        } else {
            ctx.set_pin(pin);
        }
        Self(ctx)
    }
}

impl Drop for PinScope<'_> {
    fn drop(&mut self) {
        self.0.clear_secrets();
    }
}

fn load_store(ctx: &Context) -> Outcome<Store> {
    Store::from_device(&ctx.reader, ctx.piv.as_ref())
        .map_err(|e| from_error(e, YUBIBLOB_ERR_NO_STORE))
}

fn verifying_key(ctx: &Context, store: &Store) -> Option<VerifyingKey> {
    let pk = ctx
        .piv
        .read_public_key(&ctx.reader, store.store_key_slot)
        .ok()?;
    Some(VerifyingKey::from(&pk))
}

/// The check without PIN: the signature (legacy stores) or the checksum
/// (post-quantum stores).
fn quick_check(
    head: &yb_core::store::Object,
    store: &Store,
    key: Option<&VerifyingKey>,
) -> SigVerdict {
    #[cfg(not(windows))]
    if store.kind.is_post_quantum() {
        return yb_core::orchestrator::post_quantum::quick_check(head, store);
    }
    check_blob_signature(head, store, key)
}

fn verdict(v: SigVerdict) -> SignatureVerdict {
    match v {
        SigVerdict::Verified => YUBIBLOB_SIGNATURE_VERIFIED,
        SigVerdict::Unsigned => YUBIBLOB_SIGNATURE_UNSIGNED,
        SigVerdict::Unverifiable | SigVerdict::NewerVersion => YUBIBLOB_SIGNATURE_UNVERIFIABLE,
        SigVerdict::Corrupted => YUBIBLOB_SIGNATURE_CORRUPTED,
        SigVerdict::ChecksumOk => YUBIBLOB_SIGNATURE_CHECKSUM_OK,
    }
}

/// Every blob of the store, as `BlobInfo` (names allocated).
fn blob_infos(ctx: &Context, store: &Store) -> Vec<BlobInfo> {
    let key = verifying_key(ctx, store);
    list_blobs(store)
        .into_iter()
        .filter_map(|b| {
            let head = store.find_head(&b.name)?;
            Some(BlobInfo {
                name: owned_text(&b.name),
                size: b.plain_size,
                stored_size: b.encrypted_size,
                mtime: b.mtime,
                generation: head.age(),
                encrypted: b.is_encrypted,
                signature: verdict(quick_check(head, store, key.as_ref())),
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Post-quantum stores (spec 0028): the FIDO2 PIN and one touch per blob
// ---------------------------------------------------------------------------

#[cfg(not(windows))]
mod post_quantum {
    use super::*;
    use yb_core::context::PostQuantumSession;
    use yb_core::orchestrator::{fetch_blob_with, store_blob_with_checked};

    /// The FIDO2 side of the session's YubiKey, with the PIN (refused when
    /// few attempts are left, D10).
    fn session(ctx: &Context) -> Outcome<PostQuantumSession> {
        ctx.post_quantum_session()
            .map_err(|e| from_error(e, YUBIBLOB_ERR_INTERNAL))
    }

    /// A failure through `session`: a wrong FIDO2 PIN tells the attempts
    /// left, as a wrong PIV PIN does.
    fn failure(ctx: &Context, session: &PostQuantumSession, e: anyhow::Error) -> Failure {
        let mut f = from_error(e, YUBIBLOB_ERR_INTERNAL);
        // The eToken's wording for a missed touch (spec 0063 S1).
        if f.status == YUBIBLOB_ERR_NO_TOUCH
            && ctx.family() == yb_core::piv::DeviceFamily::ETokenFusion
        {
            f.message = "no touch on the eToken in time: nothing was changed".to_owned();
        }
        if f.status == YUBIBLOB_ERR_WRONG_PIN {
            f.pin_tries = session
                .device
                .pin_retries()
                .ok()
                .map(|n| n.min(u32::from(u8::MAX)) as u8);
        }
        f
    }

    fn descriptor(store: &Store) -> Outcome<&yb_core::store::Descriptor> {
        store
            .descriptor()
            .ok_or_else(|| fail(YUBIBLOB_ERR_INTERNAL, "a legacy store"))
    }

    type Cache = yb_core::orchestrator::post_quantum::ManagementKeyCache;

    /// The protection, with the session's cache when it keeps one.
    fn protection<'a>(
        session: &'a PostQuantumSession,
        ctx: &'a Context,
        cache: Option<&'a Cache>,
        descriptor: &'a yb_core::store::Descriptor,
    ) -> yb_core::orchestrator::post_quantum::PostQuantumProtection<'a> {
        match cache {
            Some(cache) => session.protection_with_cache(ctx, descriptor, cache),
            None => session.protection(ctx, descriptor),
        }
    }

    pub(super) fn fetch(
        ctx: &Context,
        cache: Option<&Cache>,
        store: &Store,
        name: &str,
    ) -> Outcome<Vec<u8>> {
        let session = session(ctx)?;
        let protection = protection(&session, ctx, cache, descriptor(store)?);
        fetch_blob_with(store, &protection, name)
            .map_err(|e| failure(ctx, &session, e))?
            .ok_or_else(|| fail(YUBIBLOB_ERR_NOT_FOUND, format!("no blob named {name}")))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn store(
        ctx: &Context,
        cache: Option<&Cache>,
        store: &mut Store,
        name: &str,
        content: &[u8],
        encrypt: bool,
        compression: Compression,
        check: Option<BeforeWrite<'_>>,
    ) -> Outcome<bool> {
        let session = session(ctx)?;
        let descriptor = descriptor(store)?.clone();
        let protection = protection(&session, ctx, cache, &descriptor);
        store_blob_with_checked(
            store,
            ctx.piv.as_ref(),
            &protection,
            name,
            content,
            encrypt,
            compression,
            None,
            check,
        )
        .map_err(|e| failure(ctx, &session, e))
    }

    /// The management key, checked against the card (D7, D11).
    pub(super) fn management_key(
        ctx: &Context,
        cache: Option<&Cache>,
        store: &Store,
    ) -> Outcome<Zeroizing<String>> {
        let session = session(ctx)?;
        protection(&session, ctx, cache, descriptor(store)?)
            .management_key()
            .map_err(|e| failure(ctx, &session, e))
    }
}

#[cfg(windows)]
mod post_quantum {
    use super::*;

    fn unsupported<T>() -> Outcome<T> {
        Err(fail(
            YUBIBLOB_ERR_INTERNAL,
            "this store is not supported on Windows yet (only legacy stores are)",
        ))
    }

    pub(super) fn fetch(_: &Context, _: Option<&()>, _: &Store, _: &str) -> Outcome<Vec<u8>> {
        unsupported()
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn store(
        _: &Context,
        _: Option<&()>,
        _: &mut Store,
        _: &str,
        _: &[u8],
        _: bool,
        _: Compression,
        _: Option<BeforeWrite<'_>>,
    ) -> Outcome<bool> {
        unsupported()
    }

    pub(super) fn management_key(
        _: &Context,
        _: Option<&()>,
        _: &Store,
    ) -> Outcome<Zeroizing<String>> {
        unsupported()
    }
}

// ---------------------------------------------------------------------------
// Version and errors
// ---------------------------------------------------------------------------

/// The interface's version (`YUBIBLOB_ABI_VERSION` of the library loaded).
#[no_mangle]
pub extern "C" fn yubiblob_abi_version() -> u32 {
    YUBIBLOB_ABI_VERSION
}

/// The library's version, e.g. "0.1.0" (static; not to be freed).
#[no_mangle]
pub extern "C" fn yubiblob_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

/// The calling thread's last failure, for people (English); empty after a
/// success.  Valid until the thread's next call into the library.
#[no_mangle]
pub extern "C" fn yubiblob_last_error() -> *const c_char {
    LAST_ERROR.with(|last| last.borrow().as_ptr())
}

/// After `YUBIBLOB_ERR_WRONG_PIN`: the PIN tries left; otherwise -1.
#[no_mangle]
pub extern "C" fn yubiblob_last_pin_tries() -> i32 {
    LAST_PIN_TRIES.with(Cell::get)
}

// ---------------------------------------------------------------------------
// Devices
// ---------------------------------------------------------------------------

/// The security keys connected (none is not a failure).  No PIN.
///
/// # Safety
/// `devices` and `count` point to writable storage.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_list_devices(
    devices: *mut *mut Device,
    count: *mut usize,
) -> Status {
    run(|| {
        not_null(devices, "devices")?;
        not_null(count, "count")?;
        let piv = yb_core::open_backend().map_err(|e| from_error(e, YUBIBLOB_ERR_INTERNAL))?;
        let found = match piv.list_devices() {
            Ok(found) => found,
            Err(e) => match from_error(e, YUBIBLOB_ERR_INTERNAL) {
                f if f.status == YUBIBLOB_ERR_NO_DEVICE => Vec::new(),
                f => return Err(f),
            },
        };
        let list: Vec<Device> = found
            .iter()
            .map(|d| Device {
                serial: d.yubikey_serial().unwrap_or(0),
                serial_text: owned_text(&d.serial),
                family: match d.family {
                    yb_core::piv::DeviceFamily::YubiKey => YUBIBLOB_FAMILY_YUBIKEY,
                    yb_core::piv::DeviceFamily::ETokenFusion => YUBIBLOB_FAMILY_ETOKEN_FUSION,
                },
                label: d.label.as_deref().map_or(std::ptr::null_mut(), owned_text),
                firmware: owned_text(&d.version),
                has_store: matches!(
                    StorePresence::probe(&d.reader, piv.as_ref()),
                    StorePresence::Present(_)
                ),
            })
            .collect();
        let (p, n) = owned_array(list);
        *devices = p;
        *count = n;
        Ok(())
    })
}

/// Free a list from `yubiblob_list_devices`.
///
/// # Safety
/// `devices` and `count` came from `yubiblob_list_devices`, freed once.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_devices_free(devices: *mut Device, count: usize) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        for d in take_array(devices, count) {
            free_text(d.serial_text);
            if !d.label.is_null() {
                free_text(d.label);
            }
            free_text(d.firmware);
        }
    }));
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

/// Open a session on the YubiKey `serial` (0: the only device connected).
/// No PIN.  Fails with `YUBIBLOB_ERR_NO_STORE` on a device not set up for
/// yb.  For other families, use `yubiblob_open_serial`.
///
/// # Safety
/// `session` points to writable storage.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_open(
    serial: u32,
    flags: u32,
    session: *mut *mut Session,
) -> Status {
    run(|| open_session((serial != 0).then(|| serial.to_string()), flags, session))
}

/// Open a session on the device whose serial is `serial`, as text (a
/// YubiKey's number or an eToken's printed serial; NULL: the only device
/// connected).  Otherwise as `yubiblob_open`.
///
/// # Safety
/// `serial` is NULL or a NUL-terminated string; `session` points to
/// writable storage.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_open_serial(
    serial: *const c_char,
    flags: u32,
    session: *mut *mut Session,
) -> Status {
    run(|| {
        let serial = if serial.is_null() {
            None
        } else {
            Some(text(serial, "serial")?.to_owned())
        };
        open_session(serial, flags, session)
    })
}

/// The body of `yubiblob_open` and `yubiblob_open_serial`.
///
/// # Safety
/// `session` points to writable storage.
unsafe fn open_session(
    serial: Option<String>,
    flags: u32,
    session: *mut *mut Session,
) -> Outcome<()> {
    {
        not_null(session, "session")?;
        if flags
            & !(YUBIBLOB_OPEN_ALLOW_DEFAULT_CREDENTIALS
                | YUBIBLOB_OPEN_ALLOW_LOW_PIN_ATTEMPTS
                | YUBIBLOB_OPEN_SNAPSHOT
                | YUBIBLOB_OPEN_CACHE_MANAGEMENT_KEY)
            != 0
        {
            return Err(fail(YUBIBLOB_ERR_INVALID_ARGUMENT, "unknown flags"));
        }
        let picker: DevicePicker = Box::new(|_, _| Err(SeveralDevices.into()));
        let mut ctx = Context::new(
            ContextOptions {
                serial,
                allow_defaults: flags & YUBIBLOB_OPEN_ALLOW_DEFAULT_CREDENTIALS != 0,
                ..ContextOptions::default()
            },
            Box::new(|| Ok(None)),
            picker,
            OutputOptions {
                debug: false,
                quiet: true,
            },
        )
        .map_err(|e| from_error(e, YUBIBLOB_ERR_NO_DEVICE))?;
        ctx.allow_low_pin_attempts = flags & YUBIBLOB_OPEN_ALLOW_LOW_PIN_ATTEMPTS != 0;
        // Count this session's writes in the device's change counter, which
        // a running `yb mount` reads (spec 0062 S4b); not on a simulated
        // device.
        #[cfg(unix)]
        if yb_core::fixture_path().is_none() {
            yb_core::runtime::register_device(&ctx.reader, ctx.family(), &ctx.device.serial);
        }
        // A snapshot session reads the store once, here; the probe below
        // runs only to say why it could not.
        let snapshot = if flags & YUBIBLOB_OPEN_SNAPSHOT != 0 {
            Store::from_device(&ctx.reader, ctx.piv.as_ref()).ok()
        } else {
            None
        };
        let present = match snapshot {
            Some(_) => None,
            None => Some(StorePresence::probe(&ctx.reader, ctx.piv.as_ref())),
        };
        match present {
            None | Some(StorePresence::Present(_)) => {}
            Some(StorePresence::None) => {
                return Err(fail(
                    YUBIBLOB_ERR_NO_STORE,
                    format!("this {} is not set up for yb (yb format)", ctx.family()),
                ))
            }
            Some(StorePresence::Unreadable(reason)) => {
                return Err(fail(
                    YUBIBLOB_ERR_NO_STORE,
                    format!("the store is unreadable: {reason}"),
                ))
            }
        }
        if flags & YUBIBLOB_OPEN_SNAPSHOT != 0 && snapshot.is_none() {
            // The probe found a store that the whole read could not use.
            let reason = load_store(&ctx)
                .err()
                .map(|f| f.message)
                .unwrap_or_default();
            return Err(fail(
                YUBIBLOB_ERR_NO_STORE,
                format!("the store is unreadable: {reason}"),
            ));
        }
        *session = Box::into_raw(Box::new(Session {
            ctx,
            snapshot: snapshot.map(RefCell::new),
            #[cfg(not(windows))]
            cache: (flags & YUBIBLOB_OPEN_CACHE_MANAGEMENT_KEY != 0)
                .then(yb_core::orchestrator::post_quantum::ManagementKeyCache::new),
        }));
        Ok(())
    }
}

/// Drop the session's cached management key (spec 0056 S5), zeroized:
/// the next write needs a touch again.  KeePassYB calls it when a vault is
/// locked.  Nothing to do for a session without a cache.
///
/// # Safety
/// `session` came from `yubiblob_open`.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_forget_management_key(session: *mut Session) -> Status {
    run(|| {
        let _s = session_ref(session)?;
        #[cfg(not(windows))]
        if let Some(cache) = _s.cache.as_ref() {
            cache.clear();
        }
        Ok(())
    })
}

/// Close a session (NULL: nothing).
///
/// # Safety
/// `session` came from `yubiblob_open`, and is closed once.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_close(session: *mut Session) {
    if !session.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| drop(Box::from_raw(session))));
    }
}

/// What `yubiblob_set_touch_callback` takes: called with `user` just
/// before the security key waits for a touch.
pub type TouchCallback = Option<unsafe extern "C" fn(user: *mut c_void)>;

/// Be told when the security key waits for a touch (stores of the current kind: one
/// touch per blob fetched or stored, and one per removal), e.g. to show
/// "Touch your security key".  NULL removes the callback.  The callback runs on
/// the calling thread, during the call that needs the touch.
///
/// # Safety
/// `session` came from `yubiblob_open`; `callback`, if not NULL, is safe
/// to call with `user` while the session is open.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_set_touch_callback(
    session: *mut Session,
    callback: TouchCallback,
    user: *mut c_void,
) -> Status {
    run(|| {
        let ctx = &mut session_mut(session)?.ctx;
        ctx.on_touch = match callback {
            Some(f) => {
                let user = user as usize;
                // SAFETY: the caller guarantees `f` may be called with `user`.
                Box::new(move || unsafe { f(user as *mut c_void) })
            }
            None => Box::new(|| {}),
        };
        Ok(())
    })
}

/// Be told when the security key is no longer waiting for a touch: touched, or
/// the touch refused or timed out (since 0.5.0, spec 0051 S5), e.g. to take
/// "Touch your security key" down at once.  Called after each touch the callback
/// of `yubiblob_set_touch_callback` announced.  NULL removes the callback.
///
/// # Safety
/// As `yubiblob_set_touch_callback`.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_set_touched_callback(
    session: *mut Session,
    callback: TouchCallback,
    user: *mut c_void,
) -> Status {
    run(|| {
        let ctx = &mut session_mut(session)?.ctx;
        ctx.on_touched = match callback {
            Some(f) => {
                let user = user as usize;
                // SAFETY: the caller guarantees `f` may be called with `user`.
                Box::new(move || unsafe { f(user as *mut c_void) })
            }
            None => Box::new(|| {}),
        };
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// Listing (no PIN; reads never write, invariant 0002)
// ---------------------------------------------------------------------------

/// Every blob of the store.  No PIN.
///
/// # Safety
/// `session` came from `yubiblob_open`; `blobs` and `count` point to
/// writable storage.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_list(
    session: *mut Session,
    blobs: *mut *mut BlobInfo,
    count: *mut usize,
) -> Status {
    run(|| {
        let s = session_ref(session)?;
        let ctx = &s.ctx;
        not_null(blobs, "blobs")?;
        not_null(count, "count")?;
        let store = s.store()?;
        let (p, n) = owned_array(blob_infos(ctx, &store));
        *blobs = p;
        *count = n;
        Ok(())
    })
}

/// Free a list from `yubiblob_list`.
///
/// # Safety
/// `blobs` and `count` came from `yubiblob_list`, freed once.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_blobs_free(blobs: *mut BlobInfo, count: usize) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        for b in take_array(blobs, count) {
            free_text(b.name);
        }
    }));
}

/// One blob, by name.  No PIN.  Free with `yubiblob_blob_info_clear`.
///
/// # Safety
/// `session` came from `yubiblob_open`; `name` is a string; `info` points
/// to writable storage.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_stat(
    session: *mut Session,
    name: *const c_char,
    info: *mut BlobInfo,
) -> Status {
    run(|| {
        let s = session_ref(session)?;
        let ctx = &s.ctx;
        let name = text(name, "the name")?;
        not_null(info, "info")?;
        let store = s.store()?;
        let mut found = None;
        for b in blob_infos(ctx, &store) {
            if found.is_none() && CStr::from_ptr(b.name).to_str() == Ok(name) {
                found = Some(b);
            } else {
                free_text(b.name);
            }
        }
        let found =
            found.ok_or_else(|| fail(YUBIBLOB_ERR_NOT_FOUND, format!("no blob named {name}")))?;
        info.write(found);
        Ok(())
    })
}

/// Free the name in a `yubiblob_blob_info_t` from `yubiblob_stat`.
///
/// # Safety
/// `info` is NULL or was filled by `yubiblob_stat`, cleared once.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_blob_info_clear(info: *mut BlobInfo) {
    if let Some(info) = info.as_mut() {
        free_text(info.name);
        info.name = ptr::null_mut();
    }
}

/// The store's room, in objects.  No PIN.
///
/// # Safety
/// `session` came from `yubiblob_open`; `info` points to writable storage.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_store_info(
    session: *mut Session,
    info: *mut StoreInfo,
) -> Status {
    run(|| {
        let s = session_ref(session)?;
        not_null(info, "info")?;
        let store = s.store()?;
        info.write(StoreInfo {
            object_count: u32::from(store.object_count),
            free_objects: store.free_count() as u32,
            kind: if store.kind.is_post_quantum() {
                YUBIBLOB_KIND_POST_QUANTUM
            } else {
                YUBIBLOB_KIND_LEGACY
            },
        });
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// Content (with the PIN)
// ---------------------------------------------------------------------------

/// A blob's content, after its signature is checked (spec 0033): a
/// corrupted blob returns nothing.  Free with `yubiblob_buffer_free`.
///
/// # Safety
/// `session` came from `yubiblob_open`; `name` is a string; `pin` points
/// to `pin_len` bytes; `data` and `len` point to writable storage.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_fetch(
    session: *mut Session,
    name: *const c_char,
    pin: *const u8,
    pin_len: usize,
    data: *mut *mut u8,
    len: *mut usize,
) -> Status {
    run(|| {
        let s = session_ref(session)?;
        let ctx = &s.ctx;
        let name = text(name, "the name")?;
        let pin = pin_text(pin, pin_len)?;
        not_null(data, "data")?;
        not_null(len, "len")?;
        let store = s.store()?;
        let post_quantum = store.kind.is_post_quantum();
        let _scope = PinScope::new(ctx, &pin, post_quantum);
        let head = store
            .find_head(name)
            .ok_or_else(|| fail(YUBIBLOB_ERR_NOT_FOUND, format!("no blob named {name}")))?;
        let key = verifying_key(ctx, &store);
        if quick_check(head, &store, key.as_ref()) == SigVerdict::Corrupted {
            let why = if post_quantum {
                "its checksum does not match"
            } else {
                "its signature does not verify"
            };
            return Err(fail(
                YUBIBLOB_ERR_CORRUPTED,
                format!("{name} is corrupted or was tampered with: {why}"),
            ));
        }
        let content = if post_quantum {
            post_quantum::fetch(ctx, s.cache(), &store, name)?
        } else {
            fetch_blob(
                &store,
                ctx.piv.as_ref(),
                &ctx.reader,
                name,
                Some(&pin),
                false,
            )
            .map_err(|e| from_error(e, YUBIBLOB_ERR_INTERNAL))?
            .ok_or_else(|| fail(YUBIBLOB_ERR_NOT_FOUND, format!("no blob named {name}")))?
        };
        let content = content.into_boxed_slice();
        *len = content.len();
        *data = Box::into_raw(content).cast::<u8>();
        Ok(())
    })
}

/// An unencrypted blob's content, without any PIN or touch (spec 0044):
/// for a security key whose PIN is blocked, or whose FIDO2 application was reset.
/// - Legacy stores: the signature is checked, as by `yubiblob_fetch`.
/// - Stores of the current kind: only the checksum is checked, not the seal nor
///   the management key.  Corruption is detected, forgery is not: use it
///   only for content with its own integrity check (e.g. a KDBX 4
///   database), or with the user's consent.
///
/// `*verdict` tells which check passed (`YUBIBLOB_SIGNATURE_VERIFIED`,
/// `..._UNSIGNED`, `..._UNVERIFIABLE` or `..._CHECKSUM_OK`).  An encrypted
/// blob fails with `YUBIBLOB_ERR_ENCRYPTED`, returning nothing.  Free
/// `*data` with `yubiblob_buffer_free`.
///
/// # Safety
/// `session` came from `yubiblob_open`; `name` is a string; `data`, `len`
/// and `verdict` point to writable storage.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_fetch_unencrypted(
    session: *mut Session,
    name: *const c_char,
    data: *mut *mut u8,
    len: *mut usize,
    verdict: *mut SignatureVerdict,
) -> Status {
    run(|| {
        let s = session_ref(session)?;
        let ctx = &s.ctx;
        let name = text(name, "the name")?;
        not_null(data, "data")?;
        not_null(len, "len")?;
        not_null(verdict, "verdict")?;
        let store = s.store()?;
        let (content, v) = fetch_unencrypted(&store, ctx.piv.as_ref(), &ctx.reader, name)
            .map_err(|e| from_error(e, YUBIBLOB_ERR_INTERNAL))?
            .ok_or_else(|| fail(YUBIBLOB_ERR_NOT_FOUND, format!("no blob named {name}")))?;
        let content = content.into_boxed_slice();
        *len = content.len();
        *data = Box::into_raw(content).cast::<u8>();
        *verdict = self::verdict(v);
        Ok(())
    })
}

/// Free (and overwrite) content from `yubiblob_fetch` or
/// `yubiblob_fetch_unencrypted`.
///
/// # Safety
/// `data` and `len` came from one of them, freed once.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_buffer_free(data: *mut u8, len: usize) {
    if data.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let mut content = Box::from_raw(ptr::slice_from_raw_parts_mut(data, len));
        content.zeroize();
    }));
}

/// Store a blob: the new copy is written before the old one is freed
/// (invariant 0001).  Fails, writing nothing, with
/// `YUBIBLOB_ERR_STORE_FULL` if the store lacks free objects.
///
/// # Safety
/// `session` came from `yubiblob_open`; `name` is a string; `data`
/// points to `len` bytes; `pin` points to `pin_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_store(
    session: *mut Session,
    name: *const c_char,
    data: *const u8,
    len: usize,
    flags: u32,
    pin: *const u8,
    pin_len: usize,
) -> Status {
    run(|| {
        let s = session_ref(session)?;
        let ctx = &s.ctx;
        let name = text(name, "the name")?;
        let content = bytes(data, len, "the data")?;
        let pin = pin_text(pin, pin_len)?;
        if flags & !(YUBIBLOB_STORE_ENCRYPT | YUBIBLOB_STORE_COMPRESS | YUBIBLOB_STORE_IF_UNCHANGED)
            != 0
        {
            return Err(fail(YUBIBLOB_ERR_INVALID_ARGUMENT, "unknown flags"));
        }
        let if_unchanged = if_unchanged(s, flags & YUBIBLOB_STORE_IF_UNCHANGED != 0)?;
        let compression = if flags & YUBIBLOB_STORE_COMPRESS != 0 {
            Compression::Auto
        } else {
            Compression::None
        };
        s.check_yubikey()?;
        // A snapshot session starts from its snapshot, and leaves the store
        // as the write read it under the card lock (spec 0049).
        let mut store = s.store()?;
        let check = if_unchanged.then(|| unchanged_since(&store, name));
        let check = check.as_ref().map(|c| c as BeforeWrite<'_>);
        let outcome = (|| {
            let post_quantum = store.kind.is_post_quantum();
            let _scope = PinScope::new(ctx, &pin, post_quantum);
            let stored = if post_quantum {
                post_quantum::store(
                    ctx,
                    s.cache(),
                    &mut store,
                    name,
                    content,
                    flags & YUBIBLOB_STORE_ENCRYPT != 0,
                    compression,
                    check,
                )?
            } else {
                store_legacy(
                    ctx,
                    &mut store,
                    name,
                    content,
                    flags,
                    compression,
                    &pin,
                    check,
                )?
            };
            if !stored {
                return Err(fail(
                    YUBIBLOB_ERR_STORE_FULL,
                    format!("not enough free objects to store {name}; nothing was written"),
                ));
            }
            if !post_quantum {
                ctx.complete_pending_repairs();
            }
            Ok(())
        })();
        s.after_write(store, &outcome);
        outcome
    })
}

/// Store into a legacy store: the PIV credentials' policy (spec 0024), the
/// slot's key checked (invariant 0008).
#[allow(clippy::too_many_arguments)]
fn store_legacy(
    ctx: &Context,
    store: &mut Store,
    name: &str,
    content: &[u8],
    flags: u32,
    compression: Compression,
    pin: &str,
    check: Option<BeforeWrite<'_>>,
) -> Outcome<bool> {
    ctx.enforce_default_policy(SecretOp::Store)
        .map_err(|e| from_error(e, YUBIBLOB_ERR_DEFAULT_CREDENTIALS))?;
    let slot = store.store_key_slot;
    // New blobs are always decryptable (invariant 0008).
    if ctx
        .check_slot_key(slot)
        .map_err(|e| from_error(e, YUBIBLOB_ERR_INTERNAL))?
        == SlotKeyCheck::Mismatch
    {
        return Err(fail(
            YUBIBLOB_ERR_INTERNAL,
            format!(
                "the key in slot 0x{slot:02x} does not match its certificate; nothing was stored"
            ),
        ));
    }
    let peer = if flags & YUBIBLOB_STORE_ENCRYPT != 0 {
        Some(
            ctx.get_public_key(slot)
                .map_err(|e| from_error(e, YUBIBLOB_ERR_INTERNAL))?,
        )
    } else {
        None
    };
    let management_key = ctx
        .management_key_for_write()
        .map_err(|e| from_error(e, YUBIBLOB_ERR_INTERNAL))?;
    let options = StoreOptions {
        encryption: match peer.as_ref() {
            Some(pk) => Encryption::Encrypted(pk),
            None => Encryption::None,
        },
        compression,
    };
    store_blob_checked(
        store,
        ctx.piv.as_ref(),
        name,
        content,
        options,
        &management_key,
        Some(pin),
        check,
    )
    .map_err(|e| from_error(e, YUBIBLOB_ERR_INTERNAL))
}

/// Remove a blob.  `flags`: 0, or `YUBIBLOB_REMOVE_IF_UNCHANGED` in a
/// snapshot session.  `YUBIBLOB_ERR_NOT_FOUND` if the blob is not in the
/// store (in a snapshot session: not in the snapshot, or no longer on the
/// security key).
///
/// # Safety
/// `session` came from `yubiblob_open`; `name` is a string; `pin` points
/// to `pin_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_remove(
    session: *mut Session,
    name: *const c_char,
    flags: u32,
    pin: *const u8,
    pin_len: usize,
) -> Status {
    run(|| {
        let s = session_ref(session)?;
        let ctx = &s.ctx;
        let name = text(name, "the name")?;
        let pin = pin_text(pin, pin_len)?;
        if flags & !YUBIBLOB_REMOVE_IF_UNCHANGED != 0 {
            return Err(fail(YUBIBLOB_ERR_INVALID_ARGUMENT, "unknown flags"));
        }
        let if_unchanged = if_unchanged(s, flags & YUBIBLOB_REMOVE_IF_UNCHANGED != 0)?;
        s.check_yubikey()?;
        let mut store = s.store()?;
        let check = if_unchanged.then(|| unchanged_since(&store, name));
        let check = check.as_ref().map(|c| c as BeforeWrite<'_>);
        let outcome = (|| {
            let post_quantum = store.kind.is_post_quantum();
            let _scope = PinScope::new(ctx, &pin, post_quantum);
            let not_found = || fail(YUBIBLOB_ERR_NOT_FOUND, format!("no blob named {name}"));
            if store.find_head(name).is_none() {
                return Err(not_found());
            }
            let management_key = if post_quantum {
                post_quantum::management_key(ctx, s.cache(), &store)?
            } else {
                ctx.management_key_for_write()
                    .map_err(|e| from_error(e, YUBIBLOB_ERR_INTERNAL))?
            };
            let removed = remove_blobs_checked(
                &mut store,
                ctx.piv.as_ref(),
                &[name],
                &management_key,
                check,
            )
            .map_err(|e| from_error(e, YUBIBLOB_ERR_INTERNAL))?;
            if !post_quantum {
                ctx.complete_pending_repairs();
            }
            // Removed by another program meanwhile.
            if removed == 0 {
                return Err(not_found());
            }
            Ok(())
        })();
        s.after_write(store, &outcome);
        outcome
    })
}

/// Read the store again, under the card lock, into the session's snapshot
/// (spec 0049).  Without `YUBIBLOB_OPEN_SNAPSHOT`: nothing to do.
///
/// # Safety
/// `session` came from `yubiblob_open`.
#[no_mangle]
pub unsafe extern "C" fn yubiblob_refresh(session: *mut Session) -> Status {
    run(|| {
        let s = session_ref(session)?;
        if let Some(snapshot) = &s.snapshot {
            s.check_yubikey()?;
            *snapshot.borrow_mut() = load_store(&s.ctx)?;
        }
        Ok(())
    })
}

/// `IF_UNCHANGED`, which needs a snapshot to compare with (spec 0049).
fn if_unchanged(s: &Session, asked: bool) -> Outcome<bool> {
    if asked && s.snapshot.is_none() {
        return Err(fail(
            YUBIBLOB_ERR_INVALID_ARGUMENT,
            "IF_UNCHANGED needs a session opened with YUBIBLOB_OPEN_SNAPSHOT",
        ));
    }
    Ok(asked)
}

#[cfg(test)]
mod tests {
    use super::*;
    use yb_core::errors::{CardOp, PcscOp};

    fn status_of(e: anyhow::Error) -> (Status, Option<u8>) {
        let f = from_error(e, YUBIBLOB_ERR_INTERNAL);
        (f.status, f.pin_tries)
    }

    /// The card's answers become status codes (spec 0039 G3), whatever
    /// context wraps them.
    #[test]
    fn card_answers_become_status_codes() {
        let card = |sw1, sw2| anyhow::Error::from(CardError::status(CardOp::VerifyPin, sw1, sw2));
        assert_eq!(
            status_of(card(0x63, 0xC2)),
            (YUBIBLOB_ERR_WRONG_PIN, Some(2))
        );
        assert_eq!(
            status_of(card(0x69, 0x83)),
            (YUBIBLOB_ERR_PIN_BLOCKED, None)
        );
        let full = CardError::status(CardOp::WriteObject(0x5F_0003), 0x6A, 0x84);
        let wrapped = anyhow::Error::from(full).context("the store may be partially updated");
        assert_eq!(status_of(wrapped), (YUBIBLOB_ERR_CARD_FULL, None));
        let pcsc = |code| {
            anyhow::Error::from(CardError::Pcsc {
                op: PcscOp::Transmit,
                code,
            })
        };
        assert_eq!(
            status_of(pcsc(PcscCode::RemovedCard)).0,
            YUBIBLOB_ERR_CARD_REMOVED
        );
        assert_eq!(
            status_of(pcsc(PcscCode::NoReaders)).0,
            YUBIBLOB_ERR_NO_DEVICE
        );
        assert_eq!(
            status_of(SeveralDevices.into()).0,
            YUBIBLOB_ERR_SEVERAL_DEVICES
        );
        assert_eq!(
            status_of(BlobChanged("vault".into()).into()).0,
            YUBIBLOB_ERR_CHANGED
        );
        assert_eq!(status_of(anyhow::anyhow!("other")).0, YUBIBLOB_ERR_INTERNAL);
    }

    /// A panic never crosses the interface (spec 0039).
    #[test]
    fn a_panic_becomes_an_internal_error() {
        let status = run(|| panic!("boom"));
        assert_eq!(status, YUBIBLOB_ERR_INTERNAL);
        let message = unsafe { CStr::from_ptr(yubiblob_last_error()) };
        assert!(message.to_str().unwrap().contains("internal error"));
        assert_eq!(run(|| Ok(())), YUBIBLOB_OK);
        assert!(unsafe { CStr::from_ptr(yubiblob_last_error()) }.is_empty());
    }
}
