// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! The session layer (spec 0066 S3.3, S3.5, S3.11): the rules of a session
//! on one device's store, held once, for `yubiblob` (the Rust API and the
//! C ABI) and for yb's data commands.
//!
//! - **Every session is a snapshot:** `open` reads the device's whole
//!   store once; `list`, `room_for`, `fetch_unencrypted` and the stored
//!   bytes of `fetch` answer from that copy, as of the last `open`,
//!   `refresh` or write of this session, and send nothing.
//! - **The PIN comes with each call** (S3.5's table); where the table says
//!   PIN and none is given, [`Kind::PinRequired`] at once, with no PIN
//!   try, no touch and no device traffic.
//! - **Each device call** (`open`, `refresh`, `fetch`, `put`, `remove`)
//!   takes the turn for its device work, waiting as the session says (a
//!   library: 90 s at most; yb: without bound), checks first that its
//!   reader still holds its device, and honors its cancel token.
//! - **The use lock**, shared, from `open` to close: admin refuses while
//!   the session lives, and `open` refuses while admin runs.
//! - **After a failed call** the copy is unchanged when nothing was
//!   written, and read again after `Changed` or a write that failed
//!   midway.

mod kind;
mod touch;

pub use kind::{kind_of, Kind, PinTries, Refused, StoreUnreadable};
pub use touch::{TouchObserver, TouchReason};

use crate::cancel::{Cancel, Canceled};
use crate::context::{Context, ContextOptions, DevicePicker, OutputOptions};
use crate::orchestrator::{
    check_blob_signature, fetch_blob, list_blobs, remove_blobs_checked, store_blob_checked,
    unchanged_since, BeforeWrite, BlobInfo, Compression, Encryption, SigVerdict, StoreOptions,
};
use crate::policy::SecretOp;
use crate::report::StorePresence;
use crate::runtime::turn::BOUND;
use crate::runtime::{with_wait, Turn, Use, Wait};
use crate::store::Store;
use crate::{PivBackend, Zeroizing};
use anyhow::Result;
use p256::ecdsa::VerifyingKey;
use std::sync::Arc;

/// How a session is opened.
pub struct SessionOptions {
    /// The device's serial, as text (a YubiKey's number, an eToken's
    /// printed serial; `yubikey/…`, `etoken/…` qualify it).  `None`: the
    /// only device connected.
    pub serial: Option<String>,
    /// The PC/SC reader (yb's `--reader`).
    pub reader: Option<String>,
    /// A legacy store's management key (yb's `YB_MANAGEMENT_KEY`).
    pub management_key: Option<Zeroizing<String>>,
    /// Writes to a legacy store behind a factory PIN or PUK are allowed.
    pub allow_defaults: bool,
    /// The FIDO2 PIN is tried with 3 attempts or fewer left.
    pub allow_low_pin_attempts: bool,
    /// A store's management key is kept for the session, from its first
    /// assertion: writes and reads of unencrypted blobs then need no PIN.
    pub cache_management_key: bool,
    /// How the session's device calls wait for the turn and the card: a
    /// library's 90 s (the default), or yb's unbounded wait.
    pub wait: Wait,
    /// Several devices connected, none named: which one (yb's picker).
    /// `None`: [`Kind::SeveralDevices`].
    pub picker: Option<DevicePicker>,
    pub debug: bool,
    pub quiet: bool,
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            serial: None,
            reader: None,
            management_key: None,
            allow_defaults: false,
            allow_low_pin_attempts: false,
            cache_management_key: false,
            wait: Wait::Bounded(BOUND),
            picker: None,
            debug: false,
            quiet: true,
        }
    }
}

/// How a blob is stored.
#[derive(Clone, Copy, Debug, Default)]
pub struct PutOptions {
    /// Encrypt it (recommended).
    pub encrypt: bool,
    /// Compress it when that makes it smaller.
    pub compress: bool,
    /// Refuse with [`Kind::Changed`], writing nothing, when the blob
    /// changed on the device since the session's copy.
    pub if_unchanged: bool,
}

/// How blobs are removed.
#[derive(Clone, Copy, Debug, Default)]
pub struct RemoveOptions {
    /// As [`PutOptions::if_unchanged`], for each name.
    pub if_unchanged: bool,
    /// Names not in the copy are skipped rather than refused.
    pub ignore_missing: bool,
}

/// What the PIN is, for a store of this kind (S3.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinKind {
    /// A legacy store: the PIV PIN.
    Piv,
    /// A store: the FIDO2 PIN.
    Fido2,
}

/// A session on one device's store (spec 0066 S3.5).  `Send`: one thread
/// uses it at a time, any thread.
pub struct StoreSession {
    ctx: Context,
    /// The store as last read, or as this session's last write left it.
    copy: Store,
    /// A legacy store's slot key, read with the copy: signatures are
    /// checked without traffic.
    verifying_key: Option<VerifyingKey>,
    /// The token's free memory, read with the copy (an eToken).
    free_memory: Option<usize>,
    #[cfg(not(windows))]
    cache: Option<crate::orchestrator::post_quantum::ManagementKeyCache>,
    /// The FIDO2 node paired at the first assertion, opened again after a
    /// check of its serial: one selection touch at most per session.
    #[cfg(not(windows))]
    paired: Option<crate::fido2::pairing::Paired>,
    /// Told of this session's touches.
    observer: touch::Observer,
    /// There is no PIN to give (yb's [`go_without_pin`](Self::go_without_pin)).
    without_pin: bool,
    wait: Wait,
    /// Whether this session takes the turn (real devices; simulated ones
    /// only when a test asks).
    locks: bool,
    _use: Option<Use>,
}

fn refused(kind: Kind, message: impl Into<String>) -> anyhow::Error {
    Refused::new(kind, message).into()
}

/// A device call's frame: the token looked at first, then the turn taken
/// as `wait` says (when `locks`), then `work`.
fn call<T>(
    wait: Wait,
    locks: bool,
    cancel: Option<&Cancel>,
    work: impl FnOnce() -> Result<T>,
) -> Result<T> {
    touch::refuse_inside_an_observer()?;
    Cancel::check(cancel)?;
    with_wait(wait, cancel, || {
        let _turn = if locks || crate::runtime::turn::test_hook_installed() {
            Some(Turn::take_here()?)
        } else {
            None
        };
        // The token reaches the touch requests of this call.
        #[cfg(not(windows))]
        return crate::fido2::with_touch_cancel(cancel, work);
        #[cfg(windows)]
        work()
    })
}

/// A connected device, as [`devices`] lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceEntry {
    pub info: crate::DeviceInfo,
    /// Set up for yb (`yb format`).
    pub has_store: bool,
}

/// The devices connected, none included.  A library's device call: it
/// waits for its turn 90 s at most.
pub fn devices(cancel: Option<&Cancel>) -> Result<Vec<DeviceEntry>> {
    let locks = crate::runtime::real_locks();
    call(Wait::Bounded(BOUND), locks, cancel, || {
        list(crate::piv::open_backend()?.as_ref())
    })
}

/// [`devices`] of a given backend (tests).
pub fn devices_on(piv: &dyn PivBackend, cancel: Option<&Cancel>) -> Result<Vec<DeviceEntry>> {
    call(Wait::Bounded(BOUND), false, cancel, || list(piv))
}

fn list(piv: &dyn PivBackend) -> Result<Vec<DeviceEntry>> {
    let found = match piv.list_devices() {
        Ok(found) => found,
        // No reader at all: no device, not a failure.
        Err(e) if kind_of(&e).0 == Kind::NoDevice => Vec::new(),
        Err(e) => return Err(e),
    };
    Ok(found
        .into_iter()
        .map(|info| DeviceEntry {
            has_store: matches!(
                StorePresence::probe(&info.reader, piv),
                StorePresence::Present(_)
            ),
            info,
        })
        .collect())
}

/// The copy: the whole store, the slot's key (legacy), the free memory.
fn read(ctx: &Context) -> Result<(Store, Option<VerifyingKey>, Option<usize>)> {
    let piv = ctx.piv.as_ref();
    let store = Store::from_device(&ctx.reader, piv).map_err(|e| match kind_of(&e).0 {
        Kind::Internal => StoreUnreadable(e).into(),
        // No store, another program, a missing card: as they are.
        _ => e,
    })?;
    let verifying_key = if store.kind.is_post_quantum() {
        None
    } else {
        piv.read_public_key(&ctx.reader, store.store_key_slot)
            .ok()
            .map(|pk| VerifyingKey::from(&pk))
    };
    Ok((store, verifying_key, free_memory(ctx)))
}

/// The free memory of a token that reports it (an eToken).
fn free_memory(ctx: &Context) -> Option<usize> {
    let memory = ctx.piv.memory(&ctx.reader).ok().flatten();
    memory.map(|m| m.free)
}

/// The session's reader still holds its device (family and serial),
/// reading that reader only (invariant 0007); else `NoDevice`, and no PIN
/// is sent.
fn check_identity(ctx: &Context) -> Result<()> {
    match ctx.piv.device_at(&ctx.reader)? {
        Some(d) if d.serial == ctx.device.serial && d.family == ctx.device.family => Ok(()),
        _ => Err(refused(
            Kind::NoDevice,
            format!("the session's {} is no longer connected", ctx.family()),
        )),
    }
}

fn check_name(name: &str) -> Result<()> {
    const MAX: usize = crate::store::constants::MAX_NAME_LEN;
    if name.is_empty() {
        return Err(refused(
            Kind::InvalidArgument,
            "blob name must not be empty",
        ));
    }
    if name.len() > MAX {
        return Err(refused(
            Kind::InvalidArgument,
            format!("blob name too long ({} > {MAX} bytes)", name.len()),
        ));
    }
    Ok(())
}

/// The default-credential policy (spec 0024), its warnings left to yb,
/// which prints them once per command.
fn check_credentials(ctx: &Context, op: SecretOp) -> Result<()> {
    crate::policy::default_policy(op, &ctx.defaults, ctx.allow_defaults)
        .map(|_| ())
        .map_err(|e| refused(Kind::DefaultCredentials, format!("{e:#}")))
}

/// The kinds of failure after which nothing was written: the copy stays.
fn nothing_written(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::NotFound
            | Kind::StoreFull
            | Kind::WrongPin
            | Kind::PinBlocked
            | Kind::DefaultCredentials
            | Kind::InvalidArgument
            | Kind::NoTouch
            | Kind::FewPinAttempts
            | Kind::Replug
            | Kind::NoCredential
            | Kind::NoFido2Access
            | Kind::PinRequired
            | Kind::Canceled
            | Kind::Busy
            | Kind::Tampered
            | Kind::NoDevice
            | Kind::Unavailable
    )
}

/// The cancel rule (spec 0066 S3.8): under a canceled token, a touch
/// request's `WrongPin`, `PinBlocked` and `Replug` stand (the PIN's state
/// changed); anything else gives `Canceled`, nothing written.
fn under_token<T>(cancel: Option<&Cancel>, result: Result<T>) -> Result<T> {
    match result {
        Err(e) if cancel.is_some_and(Cancel::is_canceled) => match kind_of(&e).0 {
            Kind::WrongPin | Kind::PinBlocked | Kind::Replug => Err(e),
            _ => Err(Canceled.into()),
        },
        r => r,
    }
}

impl StoreSession {
    /// Open a session: find the device, take its use lock, read its whole
    /// store (`NoStore` if it has none).
    pub fn open(mut options: SessionOptions, cancel: Option<&Cancel>) -> Result<Self> {
        Cancel::check(cancel)?;
        let wait = options.wait;
        let picker = options.picker.take().unwrap_or_else(|| {
            Box::new(|_, _| {
                Err(refused(
                    Kind::SeveralDevices,
                    "several security keys are connected: give a serial number",
                ))
            })
        });
        let ctx = with_wait(wait, cancel, || {
            Context::new(
                ContextOptions {
                    serial: options.serial.clone(),
                    reader: options.reader.clone(),
                    management_key: options.management_key.clone(),
                    pin: None,
                    allow_defaults: options.allow_defaults,
                },
                Box::new(|| Ok(None)),
                picker,
                OutputOptions {
                    debug: options.debug,
                    quiet: options.quiet,
                },
            )
        })?;
        Self::start(ctx, &options, crate::runtime::real_locks(), cancel)
    }

    /// A session on the device that `ctx` has selected, for yb's commands:
    /// its backend, management key and options, none of its callbacks.
    pub fn on(ctx: &Context, wait: Wait) -> Result<Self> {
        let options = SessionOptions {
            allow_low_pin_attempts: ctx.allow_low_pin_attempts,
            wait,
            ..SessionOptions::default()
        };
        Self::start(ctx.beside(), &options, crate::runtime::real_locks(), None)
    }

    /// A session on `piv`'s only device (tests).  No locks, unless a test
    /// installs the scheduler's hook.
    pub fn with_backend(piv: Arc<dyn PivBackend>, options: SessionOptions) -> Result<Self> {
        // Finding the device reads it: inside the turn when a test's
        // scheduler orders it.
        let debug = options.debug;
        let mut ctx = call(options.wait, false, None, || {
            Context::with_backend(piv, None, debug)
        })?;
        ctx.management_key = options.management_key.clone();
        ctx.allow_defaults = options.allow_defaults;
        ctx.quiet = options.quiet;
        Self::start(ctx, &options, false, None)
    }

    fn start(
        mut ctx: Context,
        options: &SessionOptions,
        locks: bool,
        cancel: Option<&Cancel>,
    ) -> Result<Self> {
        ctx.allow_low_pin_attempts = options.allow_low_pin_attempts;
        // The use lock, shared, from now to close (spec 0066 S3.9.2).
        #[cfg(unix)]
        let use_lock = {
            let device = crate::runtime::device_name(ctx.family(), &ctx.device.serial);
            if locks || crate::runtime::turn::test_hook_installed() {
                Some(Use::shared(&device)?)
            } else {
                None
            }
        };
        #[cfg(not(unix))]
        let use_lock = None;
        // This session's writes count in the device's change counter.
        #[cfg(unix)]
        if locks {
            crate::runtime::register_device(&ctx.reader, ctx.family(), &ctx.device.serial);
        }
        let (copy, verifying_key, free_memory) = call(options.wait, locks, cancel, || read(&ctx))?;
        let mut session = Self {
            ctx,
            copy,
            verifying_key,
            free_memory,
            #[cfg(not(windows))]
            cache: options
                .cache_management_key
                .then(crate::orchestrator::post_quantum::ManagementKeyCache::new),
            #[cfg(not(windows))]
            paired: None,
            observer: touch::Observer::default(),
            without_pin: false,
            wait: options.wait,
            locks,
            _use: use_lock,
        };
        // Touches are counted, observed or not.
        session.set_touch_observer(None);
        Ok(session)
    }

    // --- Answers from the copy -----------------------------------------

    /// The store as last read.
    pub fn store(&self) -> &Store {
        &self.copy
    }

    /// The session's context (device, reader, backend).
    pub fn context(&self) -> &Context {
        &self.ctx
    }

    /// Which PIN this store asks for.
    pub fn pin_kind(&self) -> PinKind {
        if self.copy.kind.is_post_quantum() {
            PinKind::Fido2
        } else {
            PinKind::Piv
        }
    }

    /// The blobs, as last read.
    pub fn list(&self) -> Vec<BlobInfo> {
        list_blobs(&self.copy)
    }

    /// The check that needs no PIN: a legacy blob's signature, a store's
    /// blob's checksum.
    pub fn quick_check(&self, name: &str) -> Option<SigVerdict> {
        let head = self.copy.find_head(name)?;
        #[cfg(not(windows))]
        if self.copy.kind.is_post_quantum() {
            return Some(crate::orchestrator::post_quantum::quick_check(
                head, &self.copy,
            ));
        }
        Some(check_blob_signature(
            head,
            &self.copy,
            self.verifying_key.as_ref(),
        ))
    }

    /// The largest content `put(name, …, options)` would fit now, stored
    /// as is (`options.encrypt` counts; compression and `if_unchanged`
    /// don't): the free objects (a replaced blob's old copy stays until
    /// the new one is written, invariant 0001), and an eToken's free
    /// memory as last read.
    pub fn room_for(&self, name: &str, encrypt: bool) -> u64 {
        room_for(&self.copy, self.free_memory, name, encrypt) as u64
    }

    /// Whether storing `entries` (names and sizes) in order would fit, all
    /// of them, from the copy: else `StoreFull`, before anything is
    /// written (`yb store` of several files).
    pub fn check_room(&self, entries: &[(&str, usize)], encrypt: bool) -> Result<()> {
        check_room(&self.copy, self.free_memory, entries, encrypt)
    }

    /// An unencrypted blob's content without any PIN or touch (spec 0044),
    /// with the check that needs none, from the copy.
    pub fn fetch_unencrypted(&self, name: &str) -> Result<(Vec<u8>, SigVerdict)> {
        check_name(name)?;
        crate::orchestrator::fetch_unencrypted_with_key(
            &self.copy,
            self.ctx.piv.as_ref(),
            &self.ctx.reader,
            name,
            self.verifying_key.as_ref(),
        )?
        .ok_or_else(|| refused(Kind::NotFound, format!("no blob named {name}")))
    }

    /// Drop the cached management key, zeroized: the next write asks the
    /// PIN again.
    pub fn forget_management_key(&self) {
        #[cfg(not(windows))]
        if let Some(cache) = &self.cache {
            cache.clear();
        }
    }

    /// Tell `observer` of this session's touches from now on (`None`:
    /// nobody).
    pub fn set_touch_observer(&mut self, observer: Option<Box<dyn TouchObserver + Send>>) {
        self.observer.set(observer);
        let (before, after) = (self.observer.clone(), self.observer.clone());
        self.ctx.on_touch = Box::new(move || before.waiting(TouchReason::Confirm));
        self.ctx.on_touched = Box::new(move || after.done());
    }

    /// There is no PIN to give, and the user knows (yb): a legacy store's
    /// calls then go on without one, as far as the device allows, rather
    /// than fail with [`Kind::PinRequired`].
    pub fn go_without_pin(&mut self) {
        self.without_pin = !self.copy.kind.is_post_quantum();
    }

    /// How many touches this session has asked to read or write the store.
    pub fn touches_asked(&self) -> usize {
        self.observer.confirmations()
    }

    /// Whether the session holds this store's management key.
    fn holds_management_key(&self) -> bool {
        #[cfg(not(windows))]
        if let (Some(cache), Some(descriptor)) = (&self.cache, self.copy.descriptor()) {
            return cache.matches(descriptor);
        }
        false
    }

    /// S3.5's table, for a fetch of `head`'s blob.
    fn fetch_needs_pin(&self, head: &crate::store::Object) -> bool {
        if head.is_encrypted() {
            return true;
        }
        if !self.copy.kind.is_post_quantum() {
            return false;
        }
        #[cfg(not(windows))]
        if let Some(descriptor) = self.copy.descriptor() {
            return !(self.holds_management_key()
                && crate::orchestrator::post_quantum::sealed_with_management_salt(
                    head, &self.copy, descriptor,
                ));
        }
        true
    }

    fn write_needs_pin(&self, encrypt: bool) -> bool {
        !self.copy.kind.is_post_quantum() || encrypt || !self.holds_management_key()
    }

    fn check_supported(&self) -> Result<()> {
        #[cfg(windows)]
        if self.copy.kind.is_post_quantum() {
            return Err(refused(
                Kind::Unsupported,
                "this store is not supported on Windows yet (only legacy stores are)",
            ));
        }
        Ok(())
    }

    // --- Device calls --------------------------------------------------

    /// Read the store again, always.
    pub fn refresh(&mut self, cancel: Option<&Cancel>) -> Result<()> {
        let ctx = &self.ctx;
        let (copy, key, memory) = call(self.wait, self.locks, cancel, || {
            check_identity(ctx)?;
            read(ctx)
        })?;
        self.copy = copy;
        self.verifying_key = key;
        self.free_memory = memory;
        Ok(())
    }

    /// A blob's content.  `pin` where S3.5's table says PIN; else ignored.
    pub fn fetch(
        &mut self,
        name: &str,
        pin: Option<&str>,
        cancel: Option<&Cancel>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        check_name(name)?;
        Cancel::check(cancel)?;
        self.check_supported()?;
        let head = self
            .copy
            .find_head(name)
            .ok_or_else(|| refused(Kind::NotFound, format!("no blob named {name}")))?;
        if self.quick_check(name) == Some(SigVerdict::Corrupted) {
            let why = if self.copy.kind.is_post_quantum() {
                "its checksum does not match"
            } else {
                "its signature does not verify"
            };
            return Err(refused(
                Kind::Corrupted,
                format!("{name} is corrupted or was tampered with: {why}"),
            ));
        }
        let needs_pin = self.fetch_needs_pin(head);
        let pin = match (needs_pin, pin) {
            (true, None) if !self.without_pin => {
                return Err(refused(
                    Kind::PinRequired,
                    format!("the PIN is required to read {name}"),
                ))
            }
            (true, pin) => pin,
            // A PIN given where none is needed is not used, nor checked.
            (false, _) => None,
        };
        let (wait, locks) = (self.wait, self.locks);
        let result = call(wait, locks, cancel, || {
            check_identity(&self.ctx)?;
            self.open_blob(name, pin, needs_pin)
        });
        under_token(cancel, result).map(Zeroizing::new)
    }

    fn open_blob(&mut self, name: &str, pin: Option<&str>, needs_pin: bool) -> Result<Vec<u8>> {
        let not_found = || refused(Kind::NotFound, format!("no blob named {name}"));
        if !self.copy.kind.is_post_quantum() {
            let ctx = &self.ctx;
            return fetch_blob(
                &self.copy,
                ctx.piv.as_ref(),
                &ctx.reader,
                name,
                pin,
                ctx.debug,
            )?
            .ok_or_else(not_found);
        }
        #[cfg(not(windows))]
        {
            use crate::orchestrator::post_quantum::{CachedKeyProtection, PostQuantumProtection};
            let descriptor = self
                .copy
                .descriptor()
                .ok_or_else(|| refused(Kind::Internal, "a legacy store"))?
                .clone();
            if !needs_pin {
                let cache = self.cache.as_ref().expect("held");
                let protection = CachedKeyProtection {
                    piv: self.ctx.piv.as_ref(),
                    reader: &self.ctx.reader,
                    descriptor: &descriptor,
                    cache,
                };
                return crate::orchestrator::fetch_blob_with(&self.copy, &protection, name)?
                    .ok_or_else(not_found);
            }
            let dev = self.fido2_device()?;
            self.ctx.check_fido2_pin_attempts(&dev)?;
            let ctx = &self.ctx;
            let protection = PostQuantumProtection {
                piv: ctx.piv.as_ref(),
                reader: &ctx.reader,
                descriptor: &descriptor,
                fido2: &dev,
                pin: pin.expect("asked above"),
                on_touch: &*ctx.on_touch,
                on_touched: &*ctx.on_touched,
                cache: self.cache.as_ref(),
            };
            with_tries(
                &dev,
                crate::orchestrator::fetch_blob_with(&self.copy, &protection, name),
            )?
            .ok_or_else(not_found)
        }
        #[cfg(windows)]
        {
            let _ = (pin, needs_pin);
            Err(not_found())
        }
    }

    /// The FIDO2 device: the node paired before, its serial checked again;
    /// at the first assertion, paired (a selection touch when several keys
    /// can't be told apart).
    #[cfg(not(windows))]
    fn fido2_device(&mut self) -> Result<crate::fido2::Device> {
        use crate::fido2::pairing;
        if let Some(paired) = &self.paired {
            return pairing::open_again(paired);
        }
        let asked = std::cell::Cell::new(false);
        let select = || {
            asked.set(true);
            self.observer.waiting(TouchReason::Select);
        };
        let opened =
            pairing::open_paired_remembered(&self.ctx.device, self.ctx.piv_same_family(), &select);
        if asked.get() {
            self.observer.done();
        }
        let (dev, paired) = opened?;
        self.paired = Some(paired);
        Ok(dev)
    }

    /// Store a blob: the new copy is written before the old one is freed
    /// (invariant 0001).  `pin` where S3.5's table says PIN.
    pub fn put(
        &mut self,
        name: &str,
        data: &[u8],
        pin: Option<&str>,
        options: PutOptions,
        cancel: Option<&Cancel>,
    ) -> Result<()> {
        check_name(name)?;
        Cancel::check(cancel)?;
        self.check_supported()?;
        // From the copy, at once: the room (content stored as is), the
        // default credentials, the PIN.
        if !options.compress && (data.len() as u64) > self.room_for(name, options.encrypt) {
            return Err(refused(
                Kind::StoreFull,
                format!("not enough room to store {name}; nothing was written"),
            ));
        }
        let legacy = !self.copy.kind.is_post_quantum();
        if legacy {
            check_credentials(&self.ctx, SecretOp::Store)?;
        }
        let needs_pin = self.write_needs_pin(options.encrypt);
        let pin = match (needs_pin, pin) {
            (true, None) if !self.without_pin => {
                return Err(refused(
                    Kind::PinRequired,
                    format!("the PIN is required to store {name}"),
                ))
            }
            (true, pin) => pin,
            (false, _) => None,
        };
        let (wait, locks) = (self.wait, self.locks);
        let result = call(wait, locks, cancel, || {
            check_identity(&self.ctx)?;
            // The token's memory now, before the PIN and the touch; sizes
            // before compression, as an upper bound.
            check_memory(
                &self.copy,
                free_memory(&self.ctx),
                &[(name, data.len())],
                options.encrypt,
            )?;
            let mut working = self.copy.clone();
            let check = options
                .if_unchanged
                .then(|| unchanged_since(&self.copy, name));
            let check = check.as_ref().map(|c| c as BeforeWrite<'_>);
            let outcome = self.write(&mut working, name, data, pin, options, needs_pin, check);
            self.settle(working, outcome.as_ref().err().map(|e| kind_of(e).0));
            outcome
        });
        under_token(cancel, result)
    }

    #[allow(clippy::too_many_arguments)]
    fn write(
        &mut self,
        working: &mut Store,
        name: &str,
        data: &[u8],
        pin: Option<&str>,
        options: PutOptions,
        needs_pin: bool,
        check: Option<BeforeWrite<'_>>,
    ) -> Result<()> {
        let compression = if options.compress {
            Compression::Auto
        } else {
            Compression::None
        };
        let stored = if !working.kind.is_post_quantum() {
            let ctx = &self.ctx;
            let _scope = PinScope::new(ctx, pin);
            let slot = working.store_key_slot;
            let peer = if options.encrypt {
                Some(ctx.get_public_key(slot)?)
            } else {
                None
            };
            // First, so that a wrong PIN is reported as such.
            let management_key = ctx.management_key_for_write()?;
            // New blobs are always decryptable (invariant 0008).
            if ctx.check_slot_key(slot)? == crate::SlotKeyCheck::Mismatch {
                return Err(crate::errors::YbError::new(format!(
                    "the key in slot 0x{slot:02x} does not match its certificate"
                ))
                .why("new blobs would be undecryptable; nothing was stored")
                .fix("`yb format --generate` (this erases the store)")
                .into());
            }
            let stored = store_blob_checked(
                working,
                ctx.piv.as_ref(),
                name,
                data,
                StoreOptions {
                    encryption: match peer.as_ref() {
                        Some(pk) => Encryption::Encrypted(pk),
                        None => Encryption::None,
                    },
                    compression,
                },
                &management_key,
                pin,
                check,
            )?;
            ctx.complete_pending_repairs();
            stored
        } else {
            self.write_store(
                working,
                name,
                data,
                pin,
                options,
                needs_pin,
                compression,
                check,
            )?
        };
        if !stored {
            return Err(refused(
                Kind::StoreFull,
                format!("not enough room to store {name}; nothing was written"),
            ));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    #[cfg(not(windows))]
    fn write_store(
        &mut self,
        working: &mut Store,
        name: &str,
        data: &[u8],
        pin: Option<&str>,
        options: PutOptions,
        needs_pin: bool,
        compression: Compression,
        check: Option<BeforeWrite<'_>>,
    ) -> Result<bool> {
        use crate::orchestrator::post_quantum::{CachedKeyProtection, PostQuantumProtection};
        let descriptor = working
            .descriptor()
            .ok_or_else(|| refused(Kind::Internal, "a legacy store"))?
            .clone();
        if !needs_pin {
            let protection = CachedKeyProtection {
                piv: self.ctx.piv.as_ref(),
                reader: &self.ctx.reader,
                descriptor: &descriptor,
                cache: self.cache.as_ref().expect("held"),
            };
            return crate::orchestrator::store_blob_with_checked(
                working,
                self.ctx.piv.as_ref(),
                &protection,
                name,
                data,
                false,
                compression,
                None,
                check,
            );
        }
        let dev = self.fido2_device()?;
        self.ctx.check_fido2_pin_attempts(&dev)?;
        let ctx = &self.ctx;
        let protection = PostQuantumProtection {
            piv: ctx.piv.as_ref(),
            reader: &ctx.reader,
            descriptor: &descriptor,
            fido2: &dev,
            pin: pin.expect("asked above"),
            on_touch: &*ctx.on_touch,
            on_touched: &*ctx.on_touched,
            cache: self.cache.as_ref(),
        };
        let stored = crate::orchestrator::store_blob_with_checked(
            working,
            ctx.piv.as_ref(),
            &protection,
            name,
            data,
            options.encrypt,
            compression,
            None,
            check,
        );
        with_tries(&dev, stored)
    }

    #[allow(clippy::too_many_arguments)]
    #[cfg(windows)]
    fn write_store(
        &mut self,
        _: &mut Store,
        _: &str,
        _: &[u8],
        _: Option<&str>,
        _: PutOptions,
        _: bool,
        _: Compression,
        _: Option<BeforeWrite<'_>>,
    ) -> Result<bool> {
        Err(refused(Kind::Unsupported, "not on Windows"))
    }

    /// After a write from `working`, inside its turn: keep what it left
    /// (its read under the card lock, with the write); after a failure of
    /// kind `failed`, the old copy when nothing was written, else a fresh
    /// read (spec 0066 S3.5).
    fn settle(&mut self, working: Store, failed: Option<Kind>) {
        match failed {
            None => {
                self.copy = working;
                // The write took memory: read what an eToken has left.
                self.free_memory = free_memory(&self.ctx);
            }
            Some(kind) if kind == Kind::Changed || !nothing_written(kind) => {
                if let Ok((copy, key, memory)) = read(&self.ctx) {
                    self.copy = copy;
                    self.verifying_key = key;
                    self.free_memory = memory;
                }
            }
            Some(_) => {}
        }
    }

    /// Remove blobs in one write pass; how many were removed.  `pin` where
    /// S3.5's table says PIN.
    pub fn remove(
        &mut self,
        names: &[&str],
        pin: Option<&str>,
        options: RemoveOptions,
        cancel: Option<&Cancel>,
    ) -> Result<usize> {
        for name in names {
            check_name(name)?;
        }
        Cancel::check(cancel)?;
        self.check_supported()?;
        let present: Vec<&str> = names
            .iter()
            .copied()
            .filter(|n| self.copy.find_head(n).is_some())
            .collect();
        if !options.ignore_missing {
            if let Some(missing) = names.iter().find(|n| self.copy.find_head(n).is_none()) {
                return Err(refused(Kind::NotFound, format!("no blob named {missing}")));
            }
        }
        if present.is_empty() {
            return Ok(0);
        }
        let legacy = !self.copy.kind.is_post_quantum();
        if legacy {
            check_credentials(&self.ctx, SecretOp::Remove)?;
        }
        // A removal needs the management key only: no PIN to read it when it
        // was given (yb's YB_MANAGEMENT_KEY).
        let needs_pin = if legacy {
            self.ctx.management_key.is_none()
        } else {
            !self.holds_management_key()
        };
        let pin = match (needs_pin, pin) {
            (true, None) if !self.without_pin => {
                return Err(refused(Kind::PinRequired, "the PIN is required to remove"))
            }
            (true, pin) => pin,
            (false, _) => None,
        };
        let (wait, locks) = (self.wait, self.locks);
        let result = call(wait, locks, cancel, || {
            check_identity(&self.ctx)?;
            let mut working = self.copy.clone();
            let checks: Vec<_> = present
                .iter()
                .map(|n| unchanged_since(&self.copy, n))
                .collect();
            let all = |now: &Store| -> Result<()> {
                for c in &checks {
                    c(now)?;
                }
                Ok(())
            };
            let check = options.if_unchanged.then_some(&all as BeforeWrite<'_>);
            let outcome = self.erase(&mut working, &present, pin, needs_pin, check);
            self.settle(working, outcome.as_ref().err().map(|e| kind_of(e).0));
            outcome
        });
        under_token(cancel, result)
    }

    fn erase(
        &mut self,
        working: &mut Store,
        names: &[&str],
        pin: Option<&str>,
        needs_pin: bool,
        check: Option<BeforeWrite<'_>>,
    ) -> Result<usize> {
        let management_key = if !working.kind.is_post_quantum() {
            let _scope = PinScope::new(&self.ctx, pin);
            self.ctx.management_key_for_write()?
        } else {
            self.store_management_key(working, pin, needs_pin)?
        };
        let removed = remove_blobs_checked(
            working,
            self.ctx.piv.as_ref(),
            names,
            &management_key,
            check,
        )?;
        if !working.kind.is_post_quantum() {
            self.ctx.complete_pending_repairs();
        }
        if removed == 0 {
            return Err(refused(
                Kind::NotFound,
                "removed by another program meanwhile; nothing was written",
            ));
        }
        Ok(removed)
    }

    #[cfg(not(windows))]
    fn store_management_key(
        &mut self,
        working: &Store,
        pin: Option<&str>,
        needs_pin: bool,
    ) -> Result<Zeroizing<String>> {
        use crate::orchestrator::post_quantum::{CachedKeyProtection, PostQuantumProtection};
        let descriptor = working
            .descriptor()
            .ok_or_else(|| refused(Kind::Internal, "a legacy store"))?
            .clone();
        if !needs_pin {
            return CachedKeyProtection {
                piv: self.ctx.piv.as_ref(),
                reader: &self.ctx.reader,
                descriptor: &descriptor,
                cache: self.cache.as_ref().expect("held"),
            }
            .management_key();
        }
        let dev = self.fido2_device()?;
        self.ctx.check_fido2_pin_attempts(&dev)?;
        let ctx = &self.ctx;
        let key = PostQuantumProtection {
            piv: ctx.piv.as_ref(),
            reader: &ctx.reader,
            descriptor: &descriptor,
            fido2: &dev,
            pin: pin.expect("asked above"),
            on_touch: &*ctx.on_touch,
            on_touched: &*ctx.on_touched,
            cache: self.cache.as_ref(),
        }
        .management_key();
        with_tries(&dev, key)
    }

    #[cfg(windows)]
    fn store_management_key(
        &mut self,
        _: &Store,
        _: Option<&str>,
        _: bool,
    ) -> Result<Zeroizing<String>> {
        Err(refused(Kind::Unsupported, "not on Windows"))
    }
}

/// A wrong FIDO2 PIN with the attempts left, which the device tells.
#[cfg(not(windows))]
fn with_tries<T>(dev: &crate::fido2::Device, result: Result<T>) -> Result<T> {
    result.map_err(|e| match (kind_of(&e), dev.pin_retries()) {
        ((Kind::WrongPin, None), Ok(n)) => PinTries {
            error: e,
            left: n.min(255) as u8,
        }
        .into(),
        _ => e,
    })
}

/// Holds a legacy store's PIV PIN in the session's context for one call,
/// and forgets it, with the management key read with it, when the call
/// ends (spec 0039 G5, spec 0066 S3.5).
struct PinScope<'a>(&'a Context);

impl<'a> PinScope<'a> {
    fn new(ctx: &'a Context, pin: Option<&str>) -> Self {
        if let Some(pin) = pin {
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

/// Whether `entries` fit, stored in order: each new copy in the objects
/// free at that point, an old copy freed only after its replacement is
/// written (spec 0031), and in the token's memory.
pub fn check_room(
    store: &Store,
    free_memory: Option<usize>,
    entries: &[(&str, usize)],
    encrypt: bool,
) -> Result<()> {
    // Objects each name occupies, as the stores replayed so far leave it.
    let mut occupied = std::collections::HashMap::new();
    let mut free = store.free_count();
    for &(name, len) in entries {
        let needed = crate::orchestrator::objects_for(store, name, len, encrypt);
        let old = occupied.get(name).copied().unwrap_or_else(|| {
            store
                .find_head(name)
                .map_or(0, |head| store.chunk_chain(head.index()).len())
        });
        if needed > free {
            let replacing = if old > 0 {
                "; replacing a blob needs room for the new copy before the old one is removed"
            } else {
                ""
            };
            let need = format!("(need {needed} object(s), {free} free{replacing})");
            let message = if entries.len() == 1 {
                format!("store is full — remove some blobs first {need}")
            } else {
                format!("store is full — not enough room for '{name}' {need}; nothing was stored")
            };
            return Err(refused(Kind::StoreFull, message));
        }
        occupied.insert(name, needed);
        free = free - needed + old;
    }
    check_memory(store, free_memory, entries, encrypt)
}

/// The memory part of [`check_room`].  An old copy's memory isn't counted
/// as coming back: a token may keep it (spec 0054).
fn check_memory(
    store: &Store,
    free_memory: Option<usize>,
    entries: &[(&str, usize)],
    encrypt: bool,
) -> Result<()> {
    use crate::orchestrator::{bytes_for, MEMORY_MARGIN};
    let Some(mut free) = free_memory else {
        return Ok(());
    };
    for &(name, len) in entries {
        let needed = bytes_for(store, name, len, encrypt);
        if needed + MEMORY_MARGIN > free {
            return Err(refused(
                Kind::StoreFull,
                format!(
                    "not enough memory on the token for '{name}' (need about {needed} bytes, \
                     {free} free, {MEMORY_MARGIN} kept in reserve); nothing was stored"
                ),
            ));
        }
        free -= needed;
    }
    Ok(())
}

/// The largest content that fits `store` now, stored as is: objects, and
/// the free memory of a token that reports it (spec 0066 S3.5).
pub fn room_for(store: &Store, free_memory: Option<usize>, name: &str, encrypt: bool) -> usize {
    let fits = |len: usize| {
        crate::orchestrator::objects_for(store, name, len, encrypt) <= store.free_count()
            && free_memory.is_none_or(|free| {
                crate::orchestrator::bytes_for(store, name, len, encrypt)
                    + crate::orchestrator::MEMORY_MARGIN
                    <= free
            })
    };
    if !fits(0) {
        return 0;
    }
    // Every object's payload at most: an upper bound to search below.
    let cap = crate::store::Object::continuation_payload_capacity(store.layout.max_object_size);
    let (mut lo, mut hi) = (0usize, (store.free_count() + 1) * cap + 1);
    while lo + 1 < hi {
        let mid = lo + (hi - lo) / 2;
        if fits(mid) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    lo
}
