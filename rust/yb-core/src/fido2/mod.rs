// SPDX-FileCopyrightText: 2026, 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! FIDO2 through libfido2, for post-quantum stores (spec 0028).
//!
//! A small safe layer over the hand-written FFI ([`ffi`]): list devices,
//! read a YubiKey's serial ([`hid`]), create the store's credential, and
//! get `hmac-secret` outputs.  Tests plug an emulator under libfido2 with
//! its custom I/O functions, so this code is exercised by every test.

pub mod ffi;
pub mod hid;
pub mod pairing;
pub(crate) mod probe;
mod touch;
// The emulator's socket, for the command-line tests (invariant 0012).
#[cfg(all(unix, feature = "test-fixture"))]
pub mod socket;

use anyhow::{bail, Result};
use std::ffi::{c_int, CStr, CString};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::sync::Once;
#[cfg(target_os = "linux")]
pub(crate) use touch::SignalBlock;
use touch::TouchTiming;
pub use touch::{
    cancel_touch, cancel_touch_by_signal, cancel_touch_on_signals, touch_pending,
    with_touch_cancel, TouchInterrupted,
};
use zeroize::Zeroizing;

/// The relying party ID of yb's credentials (spec 0028, "Store descriptor").
pub const RP_ID: &str = "yb";
/// Yubico's USB vendor ID.
pub const YUBICO_VENDOR_ID: u16 = 0x1050;
/// The length of one `hmac-secret` salt and output.
pub const SALT_LEN: usize = 32;

/// A FIDO2 failure yb reports to the user (spec 0028, "Card operations").
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Fido2Error {
    #[error("the security key was not touched in time")]
    NoTouch,
    #[error("wrong FIDO2 PIN")]
    PinInvalid,
    #[error("3 wrong FIDO2 PINs in a row: unplug and replug the security key")]
    PinAuthBlocked,
    #[error(
        "the FIDO2 PIN is blocked: only a FIDO2 reset clears it, which destroys the \
         store"
    )]
    PinBlocked,
    #[error("no FIDO2 PIN is set on this security key")]
    PinNotSet,
    #[error("the FIDO2 credential is not on this security key (FIDO2 reset?)")]
    NoCredential,
    #[error(
        "only {0} FIDO2 PIN attempts left; a blocked FIDO2 PIN cannot be unblocked, and \
         would destroy the store.  Make sure of your PIN, then retry with \
         --allow-low-pin-attempts"
    )]
    FewAttempts(u32),
    #[error(
        "the FIDO2 side of the security key was not found (is the FIDO application enabled, \
         and /dev/hidraw accessible? see the documentation on udev rules)"
    )]
    NoDevice,
    #[error("FIDO2 error: {0}")]
    Other(String),
}

impl Fido2Error {
    fn from_code(code: c_int) -> Self {
        match code {
            ffi::FIDO_ERR_OPERATION_DENIED
            | ffi::FIDO_ERR_USER_ACTION_TIMEOUT
            | ffi::FIDO_ERR_UP_REQUIRED
            | ffi::FIDO_ERR_UNSUPPORTED_OPTION => Self::NoTouch,
            ffi::FIDO_ERR_PIN_INVALID => Self::PinInvalid,
            ffi::FIDO_ERR_PIN_AUTH_BLOCKED => Self::PinAuthBlocked,
            ffi::FIDO_ERR_PIN_BLOCKED => Self::PinBlocked,
            ffi::FIDO_ERR_PIN_NOT_SET => Self::PinNotSet,
            ffi::FIDO_ERR_NO_CREDENTIALS => Self::NoCredential,
            _ => Self::Other(strerr(code)),
        }
    }
}

fn strerr(code: c_int) -> String {
    // SAFETY: fido_strerr returns a static string for any code.
    let s = unsafe { CStr::from_ptr(ffi::fido_strerr(code)) };
    if code < 0 {
        format!("{} ({code})", s.to_string_lossy())
    } else {
        format!("{} (0x{code:02x})", s.to_string_lossy())
    }
}

/// A touch request's libfido2 code, before it is mapped to a
/// [`Fido2Error`]: the cycles look at it (spec 0063 S1).
#[derive(Debug)]
struct Code(c_int);

impl std::fmt::Display for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&strerr(self.0))
    }
}

impl std::error::Error for Code {}

fn check(code: c_int) -> Result<()> {
    if code == ffi::FIDO_OK {
        Ok(())
    } else {
        Err(Fido2Error::from_code(code).into())
    }
}

/// `pin` as a NUL-terminated C string in zeroizing memory (allocated at
/// its final size, so no reallocation leaves a copy behind).
fn c_pin(pin: &str) -> Result<Zeroizing<Vec<u8>>> {
    if pin.as_bytes().contains(&0) {
        bail!("a PIN cannot contain a NUL byte");
    }
    let mut c = Zeroizing::new(Vec::with_capacity(pin.len() + 1));
    c.extend_from_slice(pin.as_bytes());
    c.push(0);
    Ok(c)
}

/// Load libfido2 (spec 0066 S2.1) and initialize it, once.  Every entry
/// point calls this before any other libfido2 function.
fn init() -> Result<()> {
    ffi::load().map_err(|missing| anyhow::Error::new(missing.clone()))?;
    static INIT: Once = Once::new();
    // SAFETY: fido_init is called once, before any other libfido2 call.
    INIT.call_once(|| unsafe { ffi::fido_init(0) });
    Ok(())
}

/// A FIDO device as libfido2 lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    /// The OS path (`/dev/hidrawN` on Linux).
    pub path: String,
    pub vendor_id: u16,
    pub product_id: u16,
}

/// The FIDO devices connected.
pub fn list_devices() -> Result<Vec<DeviceInfo>> {
    init()?;
    const MAX: usize = 64;
    let mut devices = Vec::new();
    // SAFETY: the list is allocated for MAX entries, read for the `n`
    // libfido2 filled, and freed once.
    unsafe {
        let mut list = ffi::fido_dev_info_new(MAX);
        if list.is_null() {
            bail!("libfido2: out of memory");
        }
        let mut n = 0usize;
        let r = ffi::fido_dev_info_manifest(list, MAX, &mut n);
        if r == ffi::FIDO_OK {
            for i in 0..n {
                let di = ffi::fido_dev_info_ptr(list, i);
                devices.push(DeviceInfo {
                    path: CStr::from_ptr(ffi::fido_dev_info_path(di))
                        .to_string_lossy()
                        .into_owned(),
                    vendor_id: ffi::fido_dev_info_vendor(di) as u16,
                    product_id: ffi::fido_dev_info_product(di) as u16,
                });
            }
        }
        ffi::fido_dev_info_free(&mut list, MAX);
        check(r)?;
    }
    Ok(devices)
}

/// A credential created by [`Device::make_credential`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    /// The credential ID (opaque; 64 bytes on a YubiKey 5.7).
    pub id: Vec<u8>,
}

/// An open FIDO device.
pub struct Device {
    dev: *mut ffi::FidoDev,
    /// An eToken: its touch requests run as cycles (spec 0063).  Atomic
    /// and a mutex, not `Cell`s, so that `Device` stays `RefUnwindSafe`.
    etoken: AtomicBool,
    timing: Mutex<TouchTiming>,
    /// The turn, held while a real device is open (spec 0066 S3.9.2 rule
    /// 1); the tests' emulator takes none.  Dropped after the device
    /// closes.
    turn: Option<crate::runtime::turn::Ticket>,
    /// The PIV reader of an eToken, named in the turn's record of a touch
    /// in progress (spec 0066 S3.9.2).
    piv_reader: Mutex<Option<String>>,
    /// Where it was opened: its node, or the emulator's socket.
    path: String,
}

impl Device {
    /// Open the device at `path` (from [`list_devices`]).
    pub fn open(path: &str) -> Result<Self> {
        Self::open_with(path, None)
    }

    /// Open a device through custom I/O functions: the test emulator
    /// (spec 0028, "Tests").  Test builds only (invariant 0012).
    #[cfg(any(test, feature = "test-utils", feature = "test-fixture"))]
    pub fn open_with_io(io: &ffi::FidoDevIo) -> Result<Self> {
        Self::open_with("emulator", Some(io))
    }

    /// Open the device at `path` through custom I/O functions (the
    /// emulator's socket).  Test builds only (invariant 0012).
    #[cfg(feature = "test-fixture")]
    pub fn open_with_io_path(path: &str, io: &ffi::FidoDevIo) -> Result<Self> {
        Self::open_with(path, Some(io))
    }

    fn open_with(path: &str, io: Option<&ffi::FidoDevIo>) -> Result<Self> {
        init()?;
        // A device is opened inside the turn (spec 0066 S3.9.2); the tests'
        // emulator, when they ask for the locks.
        let turn = match io {
            None => Some(crate::runtime::turn::door()?),
            Some(_) => crate::runtime::turn::fixture_door()?,
        };
        // Another program holding the node: Busy, not libfido2's 21 s wait
        // (spec 0066 S3.9.2 rule 3).
        let real = io.is_none();
        if real && probe::held_elsewhere(path) {
            return Err(crate::runtime::Busy::Fido2Held.into());
        }
        let node = path.to_owned();
        let path = CString::new(path)?;
        // SAFETY: the device is allocated, configured before it is opened,
        // and freed on failure (or by Drop).
        unsafe {
            let mut dev = ffi::fido_dev_new();
            if dev.is_null() {
                bail!("libfido2: out of memory");
            }
            let mut r = ffi::FIDO_OK;
            if let Some(io) = io {
                r = ffi::fido_dev_set_io_functions(dev, io);
            }
            if r == ffi::FIDO_OK {
                r = ffi::fido_dev_open(dev, path.as_ptr());
            }
            if r != ffi::FIDO_OK {
                ffi::fido_dev_free(&mut dev);
                // An open that lost the race after the probe: libfido2's
                // catch-all, after its retries; probed again.
                if real && r == ffi::FIDO_ERR_INTERNAL && probe::held_elsewhere(&node) {
                    return Err(crate::runtime::Busy::Fido2Held.into());
                }
                return Err(Fido2Error::from_code(r).into());
            }
            if real {
                probe::opened(&node);
            }
            crate::trace::event(crate::trace::Event::Fido2Open);
            Ok(Self {
                dev,
                etoken: AtomicBool::new(false),
                timing: Mutex::new(TouchTiming::default()),
                turn,
                piv_reader: Mutex::new(None),
                path: path.to_string_lossy().into_owned(),
            })
        }
    }

    /// Mark the device as an eToken (spec 0063): its touch requests run as
    /// cycles, and libfido2's backstop timeout is set.
    /// Where the device was opened: its node (`/dev/hidraw3`), or the
    /// tests' emulator.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The PIV reader of this eToken, for the turn's record of a touch.
    pub(crate) fn set_piv_reader(&self, reader: &str) {
        *self
            .piv_reader
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(reader.to_owned());
    }

    /// Record a touch in progress on this eToken in the turn (`true`), or
    /// clear it.
    pub(crate) fn record_touch(&self, pending: bool) {
        let Some(turn) = &self.turn else { return };
        let reader = self
            .piv_reader
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(reader) = reader {
            turn.record_touch(pending.then_some(reader.as_str()));
        }
    }

    pub(crate) fn mark_etoken(&self) {
        self.etoken.store(true, Ordering::Relaxed);
        let ms = self.timing().backstop.as_millis();
        // SAFETY: `dev` is open.
        unsafe { ffi::fido_dev_set_timeout(self.dev, ms.min(i32::MAX as u128) as c_int) };
    }

    #[cfg(target_os = "linux")]
    fn is_etoken(&self) -> bool {
        self.etoken.load(Ordering::Relaxed)
    }

    fn timing(&self) -> TouchTiming {
        *self
            .timing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Mark the device as an eToken, with short touch durations: the
    /// cycle, the hold before a cancel, the limit, libfido2's backstop
    /// (spec 0063 S4).  Test builds only (invariant 0012).
    #[cfg(any(test, feature = "test-utils", feature = "test-fixture"))]
    pub fn as_etoken_for_tests(
        &self,
        cycle: std::time::Duration,
        hold: std::time::Duration,
        limit: std::time::Duration,
        backstop: std::time::Duration,
    ) {
        *self
            .timing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = TouchTiming {
            cycle,
            hold,
            limit,
            backstop,
        };
        self.mark_etoken();
    }

    /// Start waiting for a touch, without PIN (CTAP 2.1
    /// `authenticatorSelection`): the key blinks.  See [`Self::touched`].
    pub fn touch_begin(&self) -> Result<()> {
        // SAFETY: `dev` is open.
        check(unsafe { ffi::fido_dev_get_touch_begin(self.dev) })
    }

    /// Whether the key was touched since [`Self::touch_begin`], waiting at
    /// most `ms` milliseconds.
    pub fn touched(&self, ms: i32) -> Result<bool> {
        let mut touched: c_int = 0;
        // SAFETY: `dev` is open; `touched` is writable.
        check(unsafe { ffi::fido_dev_get_touch_status(self.dev, &mut touched, ms) })?;
        Ok(touched != 0)
    }

    /// Stop waiting for a touch (the key stops blinking).
    pub fn cancel(&self) {
        // SAFETY: `dev` is open.  A failure only means nothing to cancel.
        unsafe { ffi::fido_dev_cancel(self.dev) };
    }

    /// Whether a FIDO2 PIN is set (from the device info: no attempt used).
    pub fn has_pin(&self) -> bool {
        // SAFETY: `dev` is open.
        unsafe { ffi::fido_dev_has_pin(self.dev) }
    }

    /// The FIDO2 PIN attempts left (no attempt used).
    pub fn pin_retries(&self) -> Result<u32> {
        let mut n: c_int = -1;
        // SAFETY: `dev` is open; `n` is writable.
        check(unsafe { ffi::fido_dev_get_retry_count(self.dev, &mut n) })?;
        Ok(n.max(0) as u32)
    }

    /// Set the FIDO2 PIN of a device that has none.
    pub fn set_pin(&self, pin: &str) -> Result<()> {
        let pin = c_pin(pin)?;
        // SAFETY: `dev` is open; `pin` is a C string.
        check(unsafe { ffi::fido_dev_set_pin(self.dev, pin.as_ptr().cast(), std::ptr::null()) })
    }

    /// Change the FIDO2 PIN from `old` to `new` (CTAP changePIN).
    pub fn change_pin(&self, old: &str, new: &str) -> Result<()> {
        let old = c_pin(old)?;
        let new = c_pin(new)?;
        // SAFETY: `dev` is open; both PINs are C strings.
        check(unsafe { ffi::fido_dev_set_pin(self.dev, new.as_ptr().cast(), old.as_ptr().cast()) })
    }

    /// Check the FIDO2 PIN, changing nothing (spec 0059 S1): an assertion
    /// with the PIN, for a credential ID no device has, without a touch.
    /// The PIN is checked first (getPinToken): a wrong one spends one
    /// attempt, as any use of it; a right one restores the count.
    pub fn verify_pin(&self, pin: &str) -> Result<()> {
        let unknown: [u8; 32] = rand::random();
        self.find_credential(&[&unknown], pin).map(|_| ())
    }

    /// Create the store's credential (spec 0028, D4): ES256, not resident,
    /// `hmac-secret`, `credProtect` 3.  Needs the PIN and a touch (a touch
    /// request, spec 0063).
    pub fn make_credential(&self, pin: &str) -> Result<Credential> {
        self.touch_request(|| self.make_credential_once(pin))
    }

    fn make_credential_once(&self, pin: &str) -> Result<Credential> {
        let rp = CString::new(RP_ID)?;
        let user = CString::new("yb store")?;
        let pin = c_pin(pin)?;
        let user_id: [u8; 16] = rand::random();
        let cdh: [u8; 32] = rand::random();
        // SAFETY: the credential is allocated, filled, used and freed here;
        // its ID is copied out before it is freed.
        unsafe {
            let mut cred = ffi::fido_cred_new();
            if cred.is_null() {
                bail!("libfido2: out of memory");
            }
            let mut r = ffi::fido_cred_set_type(cred, ffi::COSE_ES256);
            for step in [
                ffi::fido_cred_set_clientdata_hash(cred, cdh.as_ptr(), cdh.len()),
                ffi::fido_cred_set_rp(cred, rp.as_ptr(), std::ptr::null()),
                ffi::fido_cred_set_user(
                    cred,
                    user_id.as_ptr(),
                    user_id.len(),
                    user.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                ),
                ffi::fido_cred_set_rk(cred, ffi::FIDO_OPT_FALSE),
                ffi::fido_cred_set_extensions(cred, ffi::FIDO_EXT_HMAC_SECRET),
                ffi::fido_cred_set_prot(cred, ffi::FIDO_CRED_PROT_UV_REQUIRED),
            ] {
                if r == ffi::FIDO_OK {
                    r = step;
                }
            }
            if r == ffi::FIDO_OK {
                r = ffi::fido_dev_make_cred(self.dev, cred, pin.as_ptr().cast());
            }
            let result = if r == ffi::FIDO_OK {
                let id = std::slice::from_raw_parts(
                    ffi::fido_cred_id_ptr(cred),
                    ffi::fido_cred_id_len(cred),
                )
                .to_vec();
                Ok(Credential { id })
            } else {
                Err(Code(r).into())
            };
            ffi::fido_cred_free(&mut cred);
            result
        }
    }

    /// Which of `candidates` (credential IDs, e.g. read from several
    /// stores) is on this device: one assertion with the PIN, without a
    /// touch and without extension.  The device only recognizes the IDs it
    /// created, and answers with the one it used.  `None`: none of them.
    pub fn find_credential(&self, candidates: &[&[u8]], pin: &str) -> Result<Option<Vec<u8>>> {
        if candidates.is_empty() {
            return Ok(None);
        }
        let rp = CString::new(RP_ID)?;
        let pin = c_pin(pin)?;
        let cdh: [u8; 32] = rand::random();
        // SAFETY: the assertion is allocated, filled, used and freed here;
        // the ID it returns is copied out before.
        unsafe {
            let mut a = ffi::fido_assert_new();
            if a.is_null() {
                bail!("libfido2: out of memory");
            }
            let mut r = ffi::fido_assert_set_rp(a, rp.as_ptr());
            if r == ffi::FIDO_OK {
                r = ffi::fido_assert_set_clientdata_hash(a, cdh.as_ptr(), cdh.len());
            }
            for id in candidates {
                if r == ffi::FIDO_OK {
                    r = ffi::fido_assert_allow_cred(a, id.as_ptr(), id.len());
                }
            }
            if r == ffi::FIDO_OK {
                r = ffi::fido_assert_set_up(a, ffi::FIDO_OPT_FALSE);
            }
            if r == ffi::FIDO_OK {
                r = ffi::fido_dev_get_assert(self.dev, a, pin.as_ptr().cast());
            }
            let result = match r {
                ffi::FIDO_OK if ffi::fido_assert_count(a) == 1 => Ok(Some(
                    std::slice::from_raw_parts(
                        ffi::fido_assert_id_ptr(a, 0),
                        ffi::fido_assert_id_len(a, 0),
                    )
                    .to_vec(),
                )),
                ffi::FIDO_OK => Err(anyhow::anyhow!("libfido2: unexpected number of assertions")),
                ffi::FIDO_ERR_NO_CREDENTIALS => Ok(None),
                r => Err(Fido2Error::from_code(r).into()),
            };
            ffi::fido_assert_free(&mut a);
            result
        }
    }

    /// One assertion of `credential_id` with the PIN and a touch: the
    /// `hmac-secret` outputs for one or two salts (spec 0028, D2, D7).
    /// `clientDataHash` is random: nothing is signed (D5).
    pub fn hmac_secret(
        &self,
        credential_id: &[u8],
        salts: &[[u8; SALT_LEN]],
        pin: &str,
    ) -> Result<Vec<Zeroizing<[u8; SALT_LEN]>>> {
        if salts.is_empty() || salts.len() > 2 {
            bail!("hmac-secret takes one or two salts");
        }
        // A touch request (spec 0063).
        self.touch_request(|| self.hmac_secret_once(credential_id, salts, pin))
    }

    fn hmac_secret_once(
        &self,
        credential_id: &[u8],
        salts: &[[u8; SALT_LEN]],
        pin: &str,
    ) -> Result<Vec<Zeroizing<[u8; SALT_LEN]>>> {
        let rp = CString::new(RP_ID)?;
        let pin = c_pin(pin)?;
        let joined: Vec<u8> = salts.concat();
        let cdh: [u8; 32] = rand::random();
        // SAFETY: the assertion is allocated, filled, used and freed here;
        // its outputs are copied out (into zeroizing memory) before.
        unsafe {
            let mut a = ffi::fido_assert_new();
            if a.is_null() {
                bail!("libfido2: out of memory");
            }
            let mut r = ffi::fido_assert_set_rp(a, rp.as_ptr());
            for step in [
                ffi::fido_assert_set_clientdata_hash(a, cdh.as_ptr(), cdh.len()),
                ffi::fido_assert_allow_cred(a, credential_id.as_ptr(), credential_id.len()),
                ffi::fido_assert_set_extensions(a, ffi::FIDO_EXT_HMAC_SECRET),
                ffi::fido_assert_set_hmac_salt(a, joined.as_ptr(), joined.len()),
                ffi::fido_assert_set_up(a, ffi::FIDO_OPT_TRUE),
                ffi::fido_assert_set_uv(a, ffi::FIDO_OPT_TRUE),
            ] {
                if r == ffi::FIDO_OK {
                    r = step;
                }
            }
            if r == ffi::FIDO_OK {
                r = ffi::fido_dev_get_assert(self.dev, a, pin.as_ptr().cast());
            }
            let result = if r != ffi::FIDO_OK {
                Err(Code(r).into())
            } else if ffi::fido_assert_count(a) != 1 {
                Err(anyhow::anyhow!("libfido2: unexpected number of assertions"))
            } else {
                let len = ffi::fido_assert_hmac_secret_len(a, 0);
                if len != SALT_LEN * salts.len() {
                    Err(anyhow::anyhow!(
                        "hmac-secret: unexpected output length {len}"
                    ))
                } else {
                    let out =
                        std::slice::from_raw_parts(ffi::fido_assert_hmac_secret_ptr(a, 0), len);
                    Ok(out
                        .chunks(SALT_LEN)
                        .map(|c| {
                            let mut k = Zeroizing::new([0u8; SALT_LEN]);
                            k.copy_from_slice(c);
                            k
                        })
                        .collect())
                }
            };
            // libfido2 zeroes the outputs when it frees the assertion.
            ffi::fido_assert_free(&mut a);
            result
        }
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        // SAFETY: `dev` is open, and closed and freed once.
        unsafe {
            ffi::fido_dev_close(self.dev);
            ffi::fido_dev_free(&mut self.dev);
        }
        if self.turn.is_some() {
            probe::closed(&self.path);
        }
        crate::trace::event(crate::trace::Event::Fido2Close);
    }
}
