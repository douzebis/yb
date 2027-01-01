// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Named blobs on a security key (a YubiKey or a Thales eToken Fusion),
//! for applications: a small file, such as a password database, kept in
//! the key's memory, encrypted and sealed by it.  The key is first set up
//! with `yb format` (the `yb` crate).
//!
//! A [`Session`] is its device's store as last read: what takes `&self`
//! answers from that copy, at once; what takes `&mut self` uses the
//! device.  A device call blocks, waits at most 90 s for other programs
//! using a security key ([`ErrorKind::Busy`]), and may ask for a touch.
//! Nothing here prints, asks for a PIN, or keeps one.
//!
//! ```no_run
//! use yubiblob::{OpenOptions, Pin, Session, StoreOptions};
//!
//! # fn main() -> yubiblob::Result<()> {
//! let mut session = Session::open(None, &OpenOptions::new(), None)?;
//! let pin = Pin::new("the FIDO2 PIN");
//! let options = StoreOptions::new().encrypt(true);
//! session.store("greeting", b"Hello!", Some(&pin), &options, None)?;
//! let hello = session.fetch("greeting", Some(&pin), None)?;
//! assert_eq!(&*hello, b"Hello!");
//! # Ok(())
//! # }
//! ```
//!
//! The same library serves C and C++ programs (libyubiblob, built with
//! cargo-c): see `yubiblob.h`.

/// The C interface (spec 0066 S3.7).  Not part of the Rust API.
#[cfg(feature = "capi")]
#[doc(hidden)]
pub mod capi;

use std::fmt;
use std::ops::Deref;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use yb_core::errors::{render, RenderEnv};
use yb_core::orchestrator::SigVerdict;
use yb_core::session::{self, Kind, StoreSession};
use yb_core::{Cancel, Zeroizing};

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// What kind of failure an [`Error`] is.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    /// No blob of that name.
    NotFound,
    /// The content doesn't fit; nothing was written.
    StoreFull,
    /// The device ran out of memory while writing; blobs keep their
    /// previous content.
    CardFull,
    /// The PIN is wrong: see [`Error::pin_tries`].
    WrongPin,
    /// The PIN is blocked.
    PinBlocked,
    /// No security key, none with that id, or the session's is gone.
    NoDevice,
    /// Several security keys, and none named.
    SeveralDevices,
    /// The security key isn't set up for yb, or its store can't be read.
    NoStore,
    /// The security key was removed during the call.
    CardRemoved,
    /// The blob is damaged.
    Corrupted,
    /// A write to a legacy store behind a factory PIN or PUK.
    DefaultCredentials,
    /// A bad argument, or a device call from inside a touch observer.
    InvalidArgument,
    /// Anything else.
    Internal,
    /// A blob's seal doesn't verify, or the management key doesn't match.
    Tampered,
    /// Not touched in time, or refused.
    NoTouch,
    /// 3 PIN attempts or fewer are left: the PIN was not tried.
    FewPinAttempts,
    /// The security key must be unplugged and plugged back.
    Replug,
    /// The credential that protects the store is gone.
    NoCredential,
    /// The security key's FIDO2 side can't be found or opened.
    NoFido2Access,
    /// [`Session::fetch_unencrypted`] on an encrypted blob.
    Encrypted,
    /// `if_unchanged`, and the blob changed; nothing was written.
    Changed,
    /// This machine lacks what yb needs; the message says what.
    Unavailable,
    /// The PIN is needed and none was given; nothing was sent to the key.
    PinRequired,
    /// The call's [`CancelToken`]; nothing was written.
    Canceled,
    /// A store of this kind isn't supported on this platform.
    Unsupported,
    /// Another program is in the way; nothing was written.
    Busy,
}

impl From<Kind> for ErrorKind {
    fn from(kind: Kind) -> Self {
        match kind {
            Kind::NotFound => Self::NotFound,
            Kind::StoreFull => Self::StoreFull,
            Kind::CardFull => Self::CardFull,
            Kind::WrongPin => Self::WrongPin,
            Kind::PinBlocked => Self::PinBlocked,
            Kind::NoDevice => Self::NoDevice,
            Kind::SeveralDevices => Self::SeveralDevices,
            Kind::NoStore => Self::NoStore,
            Kind::CardRemoved => Self::CardRemoved,
            Kind::Corrupted => Self::Corrupted,
            Kind::DefaultCredentials => Self::DefaultCredentials,
            Kind::InvalidArgument => Self::InvalidArgument,
            Kind::Internal => Self::Internal,
            Kind::Tampered => Self::Tampered,
            Kind::NoTouch => Self::NoTouch,
            Kind::FewPinAttempts => Self::FewPinAttempts,
            Kind::Replug => Self::Replug,
            Kind::NoCredential => Self::NoCredential,
            Kind::NoFido2Access => Self::NoFido2Access,
            Kind::Encrypted => Self::Encrypted,
            Kind::Changed => Self::Changed,
            Kind::Unavailable => Self::Unavailable,
            Kind::PinRequired => Self::PinRequired,
            Kind::Canceled => Self::Canceled,
            Kind::Unsupported => Self::Unsupported,
            Kind::Busy => Self::Busy,
        }
    }
}

/// A failure.  Its message is for people, in English, and names no serial
/// number, reader or secret.
#[derive(Clone, Debug)]
pub struct Error {
    kind: ErrorKind,
    message: String,
    pin_tries: Option<u8>,
}

/// The result of a call.
pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    /// The PIN attempts left, after [`ErrorKind::WrongPin`], when the
    /// device tells them.
    pub fn pin_tries(&self) -> Option<u8> {
        self.pin_tries
    }

    fn invalid(message: &str) -> Self {
        Self {
            kind: ErrorKind::InvalidArgument,
            message: message.to_owned(),
            pin_tries: None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

/// yb-core's error, translated; no error of it is reachable from here.
fn translate(e: anyhow::Error) -> Error {
    let (kind, pin_tries) = session::kind_of(&e);
    let message = match kind {
        // yb's own message lists the serials, for its command line.
        Kind::SeveralDevices => "several security keys are connected: name one".to_owned(),
        _ => render(
            &e,
            &RenderEnv {
                firmware: None,
                yb_version: None,
            },
        ),
    };
    Error {
        kind: kind.into(),
        message,
        pin_tries,
    }
}

// ---------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------

/// A PIN, overwritten in memory when dropped.  It can't be printed:
///
/// ```compile_fail,E0277
/// println!("{}", yubiblob::Pin::new("123456"));
/// ```
pub struct Pin(Zeroizing<String>);

impl Pin {
    pub fn new(pin: impl Into<String>) -> Self {
        Self(Zeroizing::new(pin.into()))
    }
}

impl fmt::Debug for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pin(..)")
    }
}

/// A blob's content, overwritten in memory when dropped.  It can't be
/// printed:
///
/// ```compile_fail,E0277
/// fn print(secret: yubiblob::Secret) {
///     println!("{secret}");
/// }
/// ```
pub struct Secret(Zeroizing<Vec<u8>>);

impl Deref for Secret {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Secret {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// Ends one call from another thread: give the call a token, keep a clone.
/// A canceled token stays canceled; make a new one for each call.
#[derive(Clone, Debug, Default)]
pub struct CancelToken(Cancel);

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    /// End the call this token was given to, with [`ErrorKind::Canceled`]:
    /// before its turn, or at a touch.  A call past its touch completes.
    pub fn cancel(&self) {
        self.0.cancel();
    }

    pub fn is_canceled(&self) -> bool {
        self.0.is_canceled()
    }
}

fn token(cancel: Option<&CancelToken>) -> Option<&Cancel> {
    cancel.map(|c| &c.0)
}

/// Whether canceling ends a pending touch at once (Linux).  Elsewhere, the
/// call ends with [`ErrorKind::Canceled`] once the touch is given or times
/// out.
pub fn touch_cancel_supported() -> bool {
    cfg!(target_os = "linux")
}

/// A make of security key.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Family {
    YubiKey,
    /// Thales SafeNet eToken Fusion.
    ETokenFusion,
}

/// A kind of store.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StoreKind {
    /// Protected by the FIDO2 PIN and touches: what `yb format` makes.
    Store,
    /// Protected by the PIV PIN, made by older versions of yb.
    Legacy,
}

/// Which PIN a store asks for.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PinKind {
    Fido2,
    Piv,
}

/// What a check without the PIN says of a blob.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// Its signature verifies (a legacy store).
    Verified,
    /// Written before yb signed blobs.
    Unsigned,
    /// It can't be checked here.
    Unverifiable,
    /// It is damaged or was tampered with.
    Corrupted,
    /// Its checksum is right: not damaged, but a forgery would not show.
    ChecksumOk,
}

impl From<SigVerdict> for Verdict {
    fn from(v: SigVerdict) -> Self {
        match v {
            SigVerdict::Verified => Self::Verified,
            SigVerdict::Unsigned => Self::Unsigned,
            SigVerdict::Unverifiable | SigVerdict::NewerVersion => Self::Unverifiable,
            SigVerdict::Corrupted => Self::Corrupted,
            SigVerdict::ChecksumOk => Self::ChecksumOk,
        }
    }
}

/// What a touch is for.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TouchReason {
    /// To tell the session's key from the others connected.
    Select,
    /// To read or write the store.
    Confirm,
}

/// Told of a session's touches, on the thread of the call: show a prompt,
/// and remove it.  It may cancel the call's token, and nothing else of
/// this library.
pub trait TouchObserver {
    /// The security key waits for a touch.
    fn waiting(&mut self, reason: TouchReason);
    /// It no longer does, whatever the outcome.
    fn done(&mut self);
}

struct Adapter(Box<dyn TouchObserver + Send>);

impl session::TouchObserver for Adapter {
    fn waiting(&mut self, reason: session::TouchReason) {
        self.0.waiting(match reason {
            session::TouchReason::Select => TouchReason::Select,
            session::TouchReason::Confirm => TouchReason::Confirm,
        });
    }
    fn done(&mut self) {
        self.0.done();
    }
}

/// A connected security key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    id: String,
    serial: String,
    family: Family,
    label: Option<String>,
    firmware: String,
    has_store: bool,
}

impl Device {
    fn of(info: &yb_core::DeviceInfo, has_store: bool) -> Self {
        Self {
            id: info.qualified_serial(),
            serial: info.serial.clone(),
            family: match info.family {
                yb_core::piv::DeviceFamily::YubiKey => Family::YubiKey,
                yb_core::piv::DeviceFamily::ETokenFusion => Family::ETokenFusion,
            },
            label: info.label.clone(),
            firmware: info.version.clone(),
            has_store,
        }
    }

    /// Its name for [`Session::open`], e.g. `yubikey/32283437`.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The serial number printed on it.
    pub fn serial(&self) -> &str {
        &self.serial
    }

    pub fn family(&self) -> Family {
        self.family
    }

    /// Its product name, when it tells one.
    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }

    pub fn firmware(&self) -> &str {
        &self.firmware
    }

    /// Whether it is set up for yb.
    pub fn has_store(&self) -> bool {
        self.has_store
    }
}

/// A blob, as listed.
#[derive(Clone, Debug)]
pub struct BlobInfo {
    name: String,
    size: u64,
    mtime: u32,
    generation: u64,
    encrypted: bool,
    verdict: Verdict,
}

impl BlobInfo {
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The size of its content, in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// When it was stored.
    pub fn mtime(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(self.mtime.into())
    }

    /// Changes with every write of the blob.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn encrypted(&self) -> bool {
        self.encrypted
    }

    pub fn verdict(&self) -> Verdict {
        self.verdict
    }
}

/// An unencrypted blob read without the PIN.
pub struct Unencrypted {
    data: Vec<u8>,
    verdict: Verdict,
}

impl Unencrypted {
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    pub fn into_data(self) -> Vec<u8> {
        self.data
    }

    /// The check it passed.  [`Verdict::ChecksumOk`] doesn't exclude a
    /// forgery: use such content only if it has its own integrity check.
    pub fn verdict(&self) -> Verdict {
        self.verdict
    }
}

impl fmt::Debug for Unencrypted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Unencrypted")
            .field("len", &self.data.len())
            .field("verdict", &self.verdict)
            .finish()
    }
}

/// How a session is opened.
#[derive(Clone, Debug, Default)]
pub struct OpenOptions {
    cache_management_key: bool,
}

impl OpenOptions {
    pub fn new() -> Self {
        Self::default()
    }

    /// Keep the store's management key from the first touch on: unencrypted
    /// blobs are then written and removed without PIN or touch, until
    /// [`Session::forget_management_key`].
    pub fn cache_management_key(mut self, on: bool) -> Self {
        self.cache_management_key = on;
        self
    }
}

/// How a blob is stored.  The default: neither encrypted nor compressed.
#[derive(Clone, Debug, Default)]
pub struct StoreOptions {
    encrypt: bool,
    compress: bool,
    if_unchanged: bool,
}

impl StoreOptions {
    pub fn new() -> Self {
        Self::default()
    }

    /// Encrypt it: reading it then takes the PIN.
    pub fn encrypt(mut self, on: bool) -> Self {
        self.encrypt = on;
        self
    }

    /// Compress it when that makes it smaller.
    pub fn compress(mut self, on: bool) -> Self {
        self.compress = on;
        self
    }

    /// Fail with [`ErrorKind::Changed`] if the blob changed on the device
    /// since this session last read it.
    pub fn if_unchanged(mut self, on: bool) -> Self {
        self.if_unchanged = on;
        self
    }
}

/// How a blob is removed.
#[derive(Clone, Debug, Default)]
pub struct RemoveOptions {
    if_unchanged: bool,
}

impl RemoveOptions {
    pub fn new() -> Self {
        Self::default()
    }

    /// As [`StoreOptions::if_unchanged`].
    pub fn if_unchanged(mut self, on: bool) -> Self {
        self.if_unchanged = on;
        self
    }
}

// ---------------------------------------------------------------------------
// Calls
// ---------------------------------------------------------------------------

/// The security keys connected; none is not a failure.  A device call.
pub fn devices(cancel: Option<&CancelToken>) -> Result<Vec<Device>> {
    let found = session::devices(token(cancel)).map_err(translate)?;
    Ok(found
        .iter()
        .map(|d| Device::of(&d.info, d.has_store))
        .collect())
}

/// A session on one security key's store.  Until it is dropped, `yb format`
/// and yb's key commands refuse to run on that key.
pub struct Session {
    inner: StoreSession,
    device: Device,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Session").field(&self.device.id).finish()
    }
}

/// The PIN as the session layer takes it.
fn pin_text(pin: Option<&Pin>) -> Result<Option<&str>> {
    match pin {
        None => Ok(None),
        Some(p) if p.0.is_empty() => Err(Error::invalid("the PIN is empty")),
        Some(p) if p.0.contains('\0') => Err(Error::invalid("the PIN has a NUL character")),
        Some(p) => Ok(Some(&p.0)),
    }
}

impl Session {
    /// Open a session on `device` (a [`Device::id`], or a serial number;
    /// `None`: the only one connected), reading its store.
    pub fn open(
        device: Option<&str>,
        options: &OpenOptions,
        cancel: Option<&CancelToken>,
    ) -> Result<Self> {
        let options = session::SessionOptions {
            serial: device.map(str::to_owned),
            cache_management_key: options.cache_management_key,
            ..Default::default()
        };
        let inner = StoreSession::open(options, token(cancel)).map_err(translate)?;
        let device = Device::of(&inner.context().device, true);
        Ok(Self { inner, device })
    }

    /// Read the store again.
    pub fn refresh(&mut self, cancel: Option<&CancelToken>) -> Result<()> {
        self.inner.refresh(token(cancel)).map_err(translate)
    }

    /// A blob's content.  Without a PIN where one is needed:
    /// [`ErrorKind::PinRequired`], at once.
    pub fn fetch(
        &mut self,
        name: &str,
        pin: Option<&Pin>,
        cancel: Option<&CancelToken>,
    ) -> Result<Secret> {
        let pin = pin_text(pin)?;
        self.inner
            .fetch(name, pin, token(cancel))
            .map(Secret)
            .map_err(translate)
    }

    /// Store a blob, replacing one of that name once the new one is
    /// written.
    pub fn store(
        &mut self,
        name: &str,
        data: &[u8],
        pin: Option<&Pin>,
        options: &StoreOptions,
        cancel: Option<&CancelToken>,
    ) -> Result<()> {
        if name.contains('\0') {
            return Err(Error::invalid("the name has a NUL character"));
        }
        let pin = pin_text(pin)?;
        let options = session::PutOptions {
            encrypt: options.encrypt,
            compress: options.compress,
            if_unchanged: options.if_unchanged,
        };
        self.inner
            .put(name, data, pin, options, token(cancel))
            .map_err(translate)
    }

    /// Remove a blob.
    pub fn remove(
        &mut self,
        name: &str,
        pin: Option<&Pin>,
        options: &RemoveOptions,
        cancel: Option<&CancelToken>,
    ) -> Result<()> {
        let pin = pin_text(pin)?;
        let options = session::RemoveOptions {
            if_unchanged: options.if_unchanged,
            ..Default::default()
        };
        self.inner
            .remove(&[name], pin, options, token(cancel))
            .map(|_| ())
            .map_err(translate)
    }

    /// The security key.
    pub fn device(&self) -> &Device {
        &self.device
    }

    pub fn store_kind(&self) -> StoreKind {
        match self.inner.pin_kind() {
            session::PinKind::Fido2 => StoreKind::Store,
            session::PinKind::Piv => StoreKind::Legacy,
        }
    }

    /// Which PIN to ask the user for.
    pub fn pin_kind(&self) -> PinKind {
        match self.inner.pin_kind() {
            session::PinKind::Fido2 => PinKind::Fido2,
            session::PinKind::Piv => PinKind::Piv,
        }
    }

    /// The blobs, sorted by name.
    pub fn list(&self) -> Vec<BlobInfo> {
        let store = self.inner.store();
        let mut blobs: Vec<BlobInfo> = self
            .inner
            .list()
            .into_iter()
            .map(|b| BlobInfo {
                generation: store.find_head(&b.name).map_or(0, |h| h.age().into()),
                verdict: self
                    .inner
                    .quick_check(&b.name)
                    .map_or(Verdict::Unverifiable, Verdict::from),
                size: b.plain_size.into(),
                mtime: b.mtime,
                encrypted: b.is_encrypted,
                name: b.name,
            })
            .collect();
        blobs.sort_by(|a, b| a.name.cmp(&b.name));
        blobs
    }

    /// The largest content [`store`](Self::store) would fit under `name`
    /// now, before any compression.  Replacing a blob needs room for the
    /// new copy beside the old one.
    pub fn room_for(&self, name: &str, options: &StoreOptions) -> u64 {
        self.inner.room_for(name, options.encrypt)
    }

    /// An unencrypted blob, without PIN or touch: also when the PIN is
    /// blocked.  See [`Unencrypted::verdict`] for what was checked.
    pub fn fetch_unencrypted(&self, name: &str) -> Result<Unencrypted> {
        let (data, verdict) = self.inner.fetch_unencrypted(name).map_err(translate)?;
        Ok(Unencrypted {
            data,
            verdict: verdict.into(),
        })
    }

    /// Forget the management key kept by
    /// [`OpenOptions::cache_management_key`].
    pub fn forget_management_key(&mut self) {
        self.inner.forget_management_key();
    }

    /// Who is told of this session's touches; `None`: nobody.
    pub fn set_touch_observer(&mut self, observer: Option<Box<dyn TouchObserver + Send>>) {
        self.inner.set_touch_observer(
            observer.map(|o| Box::new(Adapter(o)) as Box<dyn session::TouchObserver + Send>),
        );
    }
}
