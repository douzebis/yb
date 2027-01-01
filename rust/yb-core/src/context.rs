// SPDX-FileCopyrightText: 2025-2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Runtime context shared across all CLI commands.

use crate::{
    auxiliaries::{self, ProtectionMode},
    errors::{CardError, PcscCode, PcscOp, YbError},
    piv::{DeviceInfo, PivBackend},
    policy::{self, SecretOp},
};
use anyhow::{bail, Context as _, Result};
use p256::PublicKey;
use std::cell::{Cell, RefCell};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Output-control flags passed to `Context::new`.
#[derive(Debug, Clone, Copy, Default)]
pub struct OutputOptions {
    pub debug: bool,
    pub quiet: bool,
}

/// Callback type for interactive device selection.
///
/// Returns the selected device together with an optional flash handle.  When
/// the picker has been flashing the LED of the chosen device, it may pass that
/// handle through so the flash continues uninterrupted into the next prompt.
pub type DevicePicker = Box<
    dyn Fn(
        &Arc<dyn PivBackend>,
        &[DeviceInfo],
    ) -> Result<Option<(DeviceInfo, Option<Box<dyn crate::piv::FlashHandle>>)>>,
>;

/// Plain configuration options for `Context::new`.
#[derive(Debug, Default)]
pub struct ContextOptions {
    /// The serial to select, as text (spec 0054 S10).
    pub serial: Option<String>,
    pub reader: Option<String>,
    pub management_key: Option<Zeroizing<String>>,
    pub pin: Option<String>,
    pub allow_defaults: bool,
}

/// Where the management key used for writes came from (spec 0022 §1
/// step 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    /// `YB_MANAGEMENT_KEY`.
    Explicit,
    /// PRINTED tag `89`.
    Printed,
    /// PRINTED tag `8A`: the previous key, kept during an interrupted switch.
    PrintedPrevious,
    /// The factory default, not stored anywhere.
    FactoryDefault,
}

impl KeySource {
    /// Whether the key was read from the PRINTED object.
    pub fn is_printed(self) -> bool {
        matches!(self, Self::Printed | Self::PrintedPrevious)
    }
}

/// What to do to PRINTED after resolving the management key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PrintedRepair {
    #[default]
    None,
    /// Rewrite as `88 { 89 <key> }`, dropping a leftover tag `8A`.
    Rewrite,
    /// Delete: the card uses the factory key, which needs no storage.
    Delete,
}

/// Repairs due after resolving the management key (spec 0022 §1 step 4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Repairs {
    /// ADMIN DATA does not record the stored key in the standard layout
    /// (legacy yb flag, or an interrupted `--protect`).
    pub flags: bool,
    pub printed: PrintedRepair,
}

impl Repairs {
    pub fn any(&self) -> bool {
        self.flags || self.printed != PrintedRepair::None
    }
}

/// What the resolver reports when no candidate key is accepted: the key
/// must be supplied (see [`Context::management_key_for_write`]).
pub const MANAGEMENT_KEY_NOT_FOUND: &str =
    "the management key is not in PRINTED and is not the factory default";

/// Outcome of [`Context::check_slot_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotKeyCheck {
    /// A family that keeps yb's public key in a certificate (YubiKey) has
    /// none in the slot.
    NoCertificate,
    /// A family that writes no certificate (eToken, spec 0054 S11) has no
    /// key in the slot.
    NoKey,
    Match,
    Mismatch,
}

struct ResolvedKey {
    key: Zeroizing<String>,
    source: KeySource,
    repairs: Repairs,
}

impl ResolvedKey {
    fn new(key: &str, source: KeySource, repairs: Repairs) -> Self {
        Self {
            key: Zeroizing::new(key.to_owned()),
            source,
            repairs,
        }
    }
}

/// A post-quantum store's FIDO2 side for one command: the paired device
/// and the FIDO2 PIN (spec 0028).
#[cfg(not(windows))]
pub struct PostQuantumSession {
    pub device: crate::fido2::Device,
    pin: Zeroizing<String>,
}

#[cfg(not(windows))]
impl PostQuantumSession {
    pub fn pin(&self) -> &str {
        &self.pin
    }

    /// The PIN alone, the device closed (a mount opens it for each
    /// assertion, spec 0066 S3.9.7).
    pub fn into_pin(self) -> Zeroizing<String> {
        self.pin
    }

    /// The protection of `descriptor`'s store, through this session.
    pub fn protection<'a>(
        &'a self,
        ctx: &'a Context,
        descriptor: &'a crate::store::Descriptor,
    ) -> crate::orchestrator::post_quantum::PostQuantumProtection<'a> {
        crate::orchestrator::post_quantum::PostQuantumProtection {
            piv: ctx.piv.as_ref(),
            reader: &ctx.reader,
            descriptor,
            fido2: &self.device,
            pin: &self.pin,
            on_touch: &*ctx.on_touch,
            on_touched: &*ctx.on_touched,
            cache: None,
        }
    }

    /// [`PostQuantumSession::protection`], with a library session's cache
    /// of the management key (spec 0056 S5).
    pub fn protection_with_cache<'a>(
        &'a self,
        ctx: &'a Context,
        descriptor: &'a crate::store::Descriptor,
        cache: &'a crate::orchestrator::post_quantum::ManagementKeyCache,
    ) -> crate::orchestrator::post_quantum::PostQuantumProtection<'a> {
        crate::orchestrator::post_quantum::PostQuantumProtection {
            cache: Some(cache),
            ..self.protection(ctx, descriptor)
        }
    }
}

pub struct Context {
    pub reader: String,
    /// The selected device, as listed (family, serial, version; spec 0054
    /// S13.2).
    pub device: DeviceInfo,
    /// Held in zeroizing memory (spec 0034 G1).
    pub management_key: Option<Zeroizing<String>>,
    /// Which factory-default credentials were still active at startup.
    pub defaults: auxiliaries::DefaultCredentials,
    /// `--allow-defaults`: the default-credential policy warns instead of
    /// refusing (spec 0024 §3).
    pub allow_defaults: bool,
    /// Cached PIN.  Starts as `None` when no non-interactive source provided
    /// one; populated on the first call to `require_pin()`.
    /// Wrapped in `Zeroizing` so the bytes are overwritten on drop.
    pin: RefCell<Option<Zeroizing<String>>>,
    /// Called by `require_pin()` when `pin` is still `None`.
    /// Returns `Some(pin)` if it can supply one, `None` otherwise.
    pub pin_fn: Box<dyn Fn() -> Result<Option<String>> + Send>,
    /// The PIN from a non-interactive source (`--pin-stdin`, `YB_PIN`), as
    /// given: it is the PIN of the store's kind (spec 0028, D10), never the
    /// PIV factory PIN `pin` may start with.
    explicit_pin: Option<Zeroizing<String>>,
    /// The FIDO2 PIN of a post-quantum store, once resolved.
    fido2_pin: RefCell<Option<Zeroizing<String>>>,
    /// Asks for the FIDO2 PIN ("PIN:", one PIN for PIV and FIDO2, spec
    /// 0059), when none was given.
    pub fido2_pin_fn: Box<dyn Fn() -> Result<Option<String>> + Send>,
    /// Called before each FIDO2 operation that waits for a touch.
    pub on_touch: Box<dyn Fn() + Send>,
    /// Called when that operation is over: touched, refused or timed out.
    pub on_touched: Box<dyn Fn() + Send>,
    /// `--allow-low-pin-attempts`: try the FIDO2 PIN even with 3 attempts
    /// or fewer left (spec 0028, D10).
    pub allow_low_pin_attempts: bool,
    pub piv: Arc<dyn PivBackend>,
    pub debug: bool,
    pub quiet: bool,
    /// How the management key is protected, from ADMIN DATA (or, on an
    /// eToken, PRINTED's metadata) at startup.
    pub protection: ProtectionMode,
    /// PRINTED holds data that isn't a management key (an eToken whose
    /// PRINTED another tool wrote, spec 0054 S6).
    pub foreign_printed: bool,
    /// The management key for writes, once resolved (see
    /// [`Context::management_key_for_write`]).
    resolved: RefCell<Option<ResolvedKey>>,
    /// The warning about `foreign_printed` was given: once per command.
    warned_foreign: Cell<bool>,
    /// Optional flash handle passed in from the interactive device picker.
    /// Kept alive so the LED continues to flash into the next prompt.
    /// Consumed by [`Context::take_flash`].
    pub flash_handle: Option<Box<dyn crate::piv::FlashHandle>>,
}

impl Context {
    /// The selected device's serial, as text (spec 0054 S10).
    pub fn serial(&self) -> &str {
        &self.device.serial
    }

    /// The selected device's firmware or applet version ("5.4.3",
    /// "v4.00").  Only reports use it.
    pub fn firmware(&self) -> &str {
        &self.device.version
    }

    /// How many connected PIV devices are of the selected device's family
    /// (FIDO2 pairing, spec 0054 S3); 1 if they can't be listed.
    pub fn piv_same_family(&self) -> usize {
        self.piv
            .list_devices()
            .map(|d| d.iter().filter(|d| d.family == self.device.family).count())
            .unwrap_or(1)
    }

    /// The selected device's family.
    pub fn family(&self) -> crate::piv::DeviceFamily {
        self.device.family
    }

    /// Build a Context from global CLI options, selecting the device.
    ///
    /// `pin` is the PIN resolved from non-interactive sources (env var, stdin,
    /// deprecated flag).  `pin_fn` is called by `require_pin()` the first time
    /// a PIN is needed and `pin` is still `None` — typically a TTY prompt
    /// closure supplied by the application layer.
    pub fn new(
        opts: ContextOptions,
        pin_fn: Box<dyn Fn() -> Result<Option<String>> + Send>,
        device_picker: DevicePicker,
        output: OutputOptions,
    ) -> Result<Self> {
        let debug = output.debug;
        let quiet = output.quiet;
        let piv = crate::piv::open_backend()?;

        let devices = piv.list_devices().context("listing security keys")?;

        let (device, selected_reader, flash_handle) = select_device(
            &devices,
            opts.serial.as_ref(),
            opts.reader.as_deref(),
            &piv,
            &*device_picker,
        )
        // An eToken found in USB but not usable: say why (spec 0064 S4).
        .map_err(|e| match (piv.unavailable_etoken(), piv.busy_reader()) {
            (Some(u), _) => u.into_error(),
            // Another program in the way of a key (spec 0066 S3.9.6).
            (None, Some(busy)) => busy.into(),
            (None, None) => e,
        })?;

        let (defaults, protection_state) = probe_card(&selected_reader, piv.as_ref());

        Ok(Self {
            reader: selected_reader,
            device: device.clone(),
            management_key: opts.management_key,
            defaults,
            allow_defaults: opts.allow_defaults,
            explicit_pin: opts.pin.clone().map(Zeroizing::new),
            pin: initial_pin(opts.pin, &defaults),
            pin_fn,
            fido2_pin: RefCell::new(None),
            fido2_pin_fn: Box::new(|| Ok(None)),
            on_touch: Box::new(|| {}),
            on_touched: Box::new(|| {}),
            allow_low_pin_attempts: false,
            piv,
            debug,
            quiet,
            protection: protection_state.mode,
            foreign_printed: protection_state.foreign_printed,
            resolved: RefCell::new(None),
            warned_foreign: Cell::new(false),
            flash_handle,
        })
    }

    /// Build a `Context` from an explicit PIV backend.
    ///
    /// Use this when you have a `VirtualPiv` (for tests) or any other
    /// custom `PivBackend` implementation.  The backend must expose exactly
    /// one device; if it exposes none or more than one, an error is returned.
    ///
    /// The card is probed exactly as by [`Context::new`] (default
    /// credentials, protection mode).  `allow_defaults` starts false.
    pub fn with_backend(
        backend: Arc<dyn PivBackend>,
        pin: Option<String>,
        debug: bool,
    ) -> Result<Self> {
        let devices = backend
            .list_devices()
            .context("listing devices in backend")?;
        let device = match devices.as_slice() {
            [] => bail!("no device found in backend"),
            [d] => d.clone(),
            _ => bail!("multiple devices in backend — use Context::new with --serial"),
        };
        let reader = device.reader.clone();
        let (defaults, protection_state) = probe_card(&reader, backend.as_ref());

        Ok(Self {
            reader,
            device: device.clone(),
            management_key: None,
            defaults,
            allow_defaults: false,
            explicit_pin: pin.clone().map(Zeroizing::new),
            pin: initial_pin(pin, &defaults),
            pin_fn: Box::new(|| Ok(None)),
            fido2_pin: RefCell::new(None),
            fido2_pin_fn: Box::new(|| Ok(None)),
            on_touch: Box::new(|| {}),
            on_touched: Box::new(|| {}),
            allow_low_pin_attempts: false,
            piv: backend,
            debug,
            quiet: false,
            protection: protection_state.mode,
            foreign_printed: protection_state.foreign_printed,
            resolved: RefCell::new(None),
            warned_foreign: Cell::new(false),
            flash_handle: None,
        })
    }

    /// Another context on the same device, as probed: the same backend,
    /// management key and options, with no PIN and no callback.
    pub(crate) fn beside(&self) -> Self {
        Self {
            reader: self.reader.clone(),
            device: self.device.clone(),
            management_key: self.management_key.clone(),
            defaults: self.defaults,
            allow_defaults: self.allow_defaults,
            explicit_pin: None,
            pin: initial_pin(None, &self.defaults),
            pin_fn: Box::new(|| Ok(None)),
            fido2_pin: RefCell::new(None),
            fido2_pin_fn: Box::new(|| Ok(None)),
            on_touch: Box::new(|| {}),
            on_touched: Box::new(|| {}),
            allow_low_pin_attempts: self.allow_low_pin_attempts,
            piv: self.piv.clone(),
            debug: self.debug,
            quiet: self.quiet,
            protection: self.protection,
            foreign_printed: self.foreign_printed,
            resolved: RefCell::new(None),
            warned_foreign: Cell::new(false),
            flash_handle: None,
        }
    }

    /// Return the PIN, invoking `pin_fn` on first call if not yet resolved.
    ///
    /// Resolution order:
    /// 1. Already-cached PIN (from a non-interactive source or a prior call).
    /// 2. `pin_fn()` — supplied by the caller of `Context::new`; typically a
    ///    TTY prompt closure in the application layer.  The result is cached so
    ///    subsequent calls never invoke `pin_fn` again.
    /// 3. `None` — the caller must decide whether to error.
    pub fn require_pin(&self) -> Result<Option<String>> {
        if self.pin.borrow().is_some() {
            return Ok(self.pin.borrow().as_ref().map(|z| z.as_str().to_owned()));
        }
        let resolved = (self.pin_fn)()?;
        *self.pin.borrow_mut() = resolved.as_deref().map(|s| Zeroizing::new(s.to_owned()));
        Ok(resolved)
    }

    /// The PIN known so far (from a non-interactive source, the factory
    /// default, or an earlier prompt), without prompting.
    pub fn known_pin(&self) -> Option<String> {
        self.pin.borrow().as_ref().map(|z| z.as_str().to_owned())
    }

    /// Replace the cached PIN, e.g. after changing it on the card.
    pub fn set_pin(&self, pin: &str) {
        *self.pin.borrow_mut() = Some(Zeroizing::new(pin.to_owned()));
    }

    /// Remember the FIDO2 PIN (e.g. just set by the guided format).
    pub fn set_fido2_pin(&self, pin: &str) {
        *self.fido2_pin.borrow_mut() = Some(Zeroizing::new(pin.to_owned()));
    }

    /// The FIDO2 PIN of a post-quantum store: the PIN given
    /// non-interactively (`--pin-stdin`, `YB_PIN`), else the FIDO2 prompt.
    /// Never the PIV factory PIN (spec 0028, D10).
    pub fn require_fido2_pin(&self) -> Result<Option<Zeroizing<String>>> {
        if let Some(pin) = self.fido2_pin.borrow().as_ref() {
            return Ok(Some(pin.clone()));
        }
        let pin = match &self.explicit_pin {
            Some(p) => Some(p.clone()),
            None => (self.fido2_pin_fn)()?.map(Zeroizing::new),
        };
        self.fido2_pin.borrow_mut().clone_from(&pin);
        Ok(pin)
    }

    /// Refuse to use the FIDO2 PIN of `device` when it is not set, blocked,
    /// or down to 3 attempts or fewer without `--allow-low-pin-attempts`
    /// (spec 0028, D10).  Uses no attempt.
    #[cfg(not(windows))]
    pub fn check_fido2_pin_attempts(&self, device: &crate::fido2::Device) -> Result<()> {
        use crate::fido2::Fido2Error;
        if !device.has_pin() {
            return Err(Fido2Error::PinNotSet.into());
        }
        match device.pin_retries()? {
            0 => Err(Fido2Error::PinBlocked.into()),
            n if n <= 3 && !self.allow_low_pin_attempts => Err(Fido2Error::FewAttempts(n).into()),
            _ => Ok(()),
        }
    }

    /// What a command needs for a post-quantum store (spec 0028): the
    /// FIDO2 device of the selected YubiKey (paired as in "Finding the
    /// FIDO2 side"), its attempts checked, and the FIDO2 PIN.  The PIN is
    /// asked first: no device is open while the user types (spec 0066
    /// S3.9.2 rule 2).
    #[cfg(not(windows))]
    pub fn post_quantum_session(&self) -> Result<PostQuantumSession> {
        Ok(self.post_quantum_session_remembered()?.0)
    }

    /// [`post_quantum_session`](Self::post_quantum_session), and how to
    /// open the same FIDO2 device again, without a selection touch (a
    /// mount opens it for each assertion, spec 0066 S3.9.7).
    #[cfg(not(windows))]
    pub fn post_quantum_session_remembered(
        &self,
    ) -> Result<(PostQuantumSession, crate::fido2::pairing::Paired)> {
        let Some(pin) = self.require_fido2_pin()? else {
            bail!("the PIN is required (prompt, --pin-stdin or YB_PIN)");
        };
        let (device, paired) = crate::fido2::pairing::open_paired_remembered(
            &self.device,
            self.piv_same_family(),
            &*self.on_touch,
        )?;
        self.check_fido2_pin_attempts(&device)?;
        Ok((PostQuantumSession { device, pin }, paired))
    }

    /// Forget the PIN and the resolved management key, overwriting them in
    /// memory.  Library sessions hold secrets for one call only (spec 0039
    /// G5).
    pub fn clear_secrets(&self) {
        *self.pin.borrow_mut() = None;
        *self.fido2_pin.borrow_mut() = None;
        *self.resolved.borrow_mut() = None;
    }

    /// Detect the factory-default credentials again, after changing some
    /// of them (spec 0023 §6).
    pub fn refresh_defaults(&mut self) {
        self.defaults = probe_card(&self.reader, self.piv.as_ref()).0;
    }

    /// Apply the default-credential policy for `op` (spec 0024): refuse
    /// with `Err`, or return the warnings that apply, printed unless
    /// `--quiet`.  Call once per command, before its first card write.
    pub fn enforce_default_policy(&self, op: SecretOp) -> Result<Vec<String>> {
        let warnings = policy::default_policy(op, &self.defaults, self.allow_defaults)?;
        if !self.quiet {
            for warning in &warnings {
                eprintln!("{warning}");
            }
        }
        Ok(warnings)
    }

    /// Fail if the card's management key protection is one yb cannot write
    /// with (PIN-derived, or unparseable ADMIN DATA).
    pub fn ensure_supported_protection(&self) -> Result<()> {
        match self.protection {
            ProtectionMode::Derived => Err(auxiliaries::pin_derived_unsupported().into()),
            ProtectionMode::Invalid => Err(YbError::new(format!(
                "the {}'s ADMIN DATA object (0x5FFF00) cannot be parsed",
                self.family()
            ))
            .why(format!(
                "yb does not write to a {} whose management key setup it cannot read",
                self.family()
            ))
            .fix("inspect it with `ykman piv objects export 0x5fff00 -`")
            .into()),
            ProtectionMode::None
            | ProtectionMode::Standard
            | ProtectionMode::LegacyOrPukBlocked => Ok(()),
        }
    }

    /// Return the management key to use for write operations, after
    /// checking that the card accepts it (spec 0022 §1 step 4).
    ///
    /// This is the single place in yb that reads PRINTED for a key.  The
    /// first candidate the card accepts wins:
    /// 1. the explicit key (`YB_MANAGEMENT_KEY`) — if rejected, fail;
    /// 2. PRINTED tag `89`, then tag `8A` (kept during a key switch), when
    ///    a PIN is available — whatever the ADMIN DATA flags say;
    /// 3. the factory default.
    ///
    /// A key found in PRINTED may leave repairs due (see [`Repairs`]),
    /// carried out by [`Context::complete_pending_repairs`].  The result
    /// is cached for the rest of the invocation.
    pub fn management_key_for_write(&self) -> Result<Zeroizing<String>> {
        if let Some(r) = self.resolved.borrow().as_ref() {
            return Ok(r.key.clone());
        }
        self.ensure_supported_protection()?;
        if self.foreign_printed && !self.quiet && !self.warned_foreign.replace(true) {
            eprintln!(
                "yb: warning: PRINTED holds data that isn't a management key (written by \
                 another tool); yb leaves it alone"
            );
        }
        let resolved = self.resolve_management_key(true)?;
        let key = resolved.key.clone();
        *self.resolved.borrow_mut() = Some(resolved);
        Ok(key)
    }

    /// [`Context::management_key_for_write`] without the factory key: the
    /// explicit key, or the key yb keeps in PRINTED; never a key the user
    /// didn't give (spec 0059's invariant: the guided format asks for the
    /// factory key instead of trying it).  The result is cached as by
    /// `management_key_for_write`.
    pub fn management_key_kept_or_given(&self) -> Result<Zeroizing<String>> {
        if let Some(r) = self.resolved.borrow().as_ref() {
            return Ok(r.key.clone());
        }
        self.ensure_supported_protection()?;
        let resolved = self.resolve_management_key(false)?;
        let key = resolved.key.clone();
        *self.resolved.borrow_mut() = Some(resolved);
        Ok(key)
    }

    fn resolve_management_key(&self, try_factory: bool) -> Result<ResolvedKey> {
        let piv = self.piv.as_ref();
        // A deactivated key is never tried (spec 0060 S6).
        if piv.management_key_deactivated(&self.reader) {
            return Err(crate::piv::family::etoken::deactivated_error());
        }
        let accepts = |key: &str| piv.authenticate_management_key(&self.reader, key).is_ok();

        if let Some(ref key) = self.management_key {
            piv.authenticate_management_key(&self.reader, key)
                .with_context(|| {
                    format!(
                        "the {} rejected the management key from YB_MANAGEMENT_KEY",
                        self.family()
                    )
                })?;
            return Ok(ResolvedKey::new(
                key,
                KeySource::Explicit,
                Repairs::default(),
            ));
        }

        let printed = match self.require_pin()? {
            Some(pin) => {
                // Verify first, so that a wrong PIN is reported as such and
                // not mistaken for an empty PRINTED object.
                piv.verify_pin(&self.reader, &pin)?;
                auxiliaries::read_printed_keys(&self.reader, piv, &pin)?
            }
            None if matches!(
                self.protection,
                ProtectionMode::Standard | ProtectionMode::LegacyOrPukBlocked
            ) =>
            {
                return Err(YbError::new(format!(
                    "a PIN is needed to read the management key kept on the {}",
                    self.family()
                ))
                .fix("set YB_PIN, use --pin-stdin, or run yb in a terminal")
                .into())
            }
            None => auxiliaries::PrintedKeys::default(),
        };
        let has_printed_keys = printed.current.is_some() || printed.previous.is_some();

        // The factory key, unless a failure would cost a try that might
        // not be regained: on a family whose management key has a retry
        // counter (an eToken), only with every try left (spec 0054 S4).
        let factory = auxiliaries::default_management_key(&self.reader, piv);
        let factory_allowed = try_factory
            && (!self.family().profile().management_key_tries
                || matches!(
                    piv.credential_status(&self.reader).mgmt.tries,
                    Some((left, max)) if left == max
                ));
        let candidates = [
            (
                printed.current.as_ref().map(|k| k.as_str()),
                KeySource::Printed,
            ),
            (
                printed.previous.as_ref().map(|k| k.as_str()),
                KeySource::PrintedPrevious,
            ),
            (
                factory_allowed.then_some(factory),
                KeySource::FactoryDefault,
            ),
        ];
        for (key, source) in candidates {
            let Some(key) = key.filter(|k| accepts(k)) else {
                continue;
            };
            let repairs = if key == factory {
                // The factory key needs no protection: drop any key left in
                // PRINTED (e.g. a switch from the factory key that did not
                // take effect).
                Repairs {
                    flags: false,
                    printed: if has_printed_keys {
                        PrintedRepair::Delete
                    } else {
                        PrintedRepair::None
                    },
                }
            } else {
                Repairs {
                    flags: self.protection != ProtectionMode::Standard,
                    printed: if printed.previous.is_some() {
                        PrintedRepair::Rewrite
                    } else {
                        PrintedRepair::None
                    },
                }
            };
            return Ok(ResolvedKey::new(key, source, repairs));
        }
        let error = YbError::new(MANAGEMENT_KEY_NOT_FOUND).fix("set YB_MANAGEMENT_KEY");
        if !factory_allowed && try_factory {
            return Err(error
                .why(
                    "yb tries the factory key only while the management key has every \
                     try left; a failure would cost one of its 16 tries",
                )
                .into());
        }
        Err(error.into())
    }

    /// Whether the management key is already PIN-protected (spec 0023
    /// §3a): PRINTED tag `89` holds the key the card accepts, however that
    /// key was obtained.  The factory key never counts as protected.
    ///
    /// Resolves the management key first.  When the key was given
    /// explicitly, PRINTED is read with the PIN, and the repairs a
    /// protected card needs (legacy flag, leftover tag `8A`) are recorded
    /// as for a key read from PRINTED.
    pub fn management_key_protected(&self) -> Result<bool> {
        let key = self.management_key_for_write()?;
        if key.eq_ignore_ascii_case(auxiliaries::default_management_key(
            &self.reader,
            self.piv.as_ref(),
        )) {
            return Ok(false);
        }
        match self.management_key_source() {
            Some(KeySource::Printed) => Ok(true),
            Some(KeySource::Explicit) => {
                let Some(pin) = self.require_pin()? else {
                    return Ok(false);
                };
                self.piv.verify_pin(&self.reader, &pin)?;
                let printed =
                    auxiliaries::read_printed_keys(&self.reader, self.piv.as_ref(), &pin)?;
                let protected = printed
                    .current
                    .as_deref()
                    .is_some_and(|k| k.eq_ignore_ascii_case(&key));
                if protected {
                    if let Some(r) = self.resolved.borrow_mut().as_mut() {
                        r.repairs = Repairs {
                            flags: self.protection != ProtectionMode::Standard,
                            printed: if printed.previous.is_some() {
                                PrintedRepair::Rewrite
                            } else {
                                PrintedRepair::None
                            },
                        };
                    }
                }
                Ok(protected)
            }
            Some(KeySource::PrintedPrevious | KeySource::FactoryDefault) | None => Ok(false),
        }
    }

    /// Whether PRINTED holds the resolved management key, in tag `89` or
    /// `8A`, whatever the key's source (spec 0027 §3a).  A failed key
    /// switch puts it back there.
    pub fn management_key_in_printed(&self) -> Result<bool> {
        let key = self.management_key_for_write()?;
        match self.management_key_source() {
            Some(source) if source.is_printed() => Ok(true),
            Some(KeySource::Explicit) => {
                let Some(pin) = self.require_pin()? else {
                    return Ok(false);
                };
                self.piv.verify_pin(&self.reader, &pin)?;
                let printed =
                    auxiliaries::read_printed_keys(&self.reader, self.piv.as_ref(), &pin)?;
                Ok([printed.current, printed.previous]
                    .iter()
                    .flatten()
                    .any(|k| k.eq_ignore_ascii_case(&key)))
            }
            _ => Ok(false),
        }
    }

    /// Where the resolved management key came from, once resolved.
    pub fn management_key_source(&self) -> Option<KeySource> {
        self.resolved.borrow().as_ref().map(|r| r.source)
    }

    /// Repairs due from the management key resolution (none before it).
    pub fn pending_repairs(&self) -> Repairs {
        self.resolved
            .borrow()
            .as_ref()
            .map(|r| r.repairs)
            .unwrap_or_default()
    }

    /// Carry out the repairs found by [`Context::management_key_for_write`]:
    /// rewrite ADMIN DATA in the standard layout (spec 0021 §4) and/or
    /// clean up PRINTED (spec 0022 §1 step 4).
    ///
    /// Call once the command's own writes have succeeded.  A failure is a
    /// warning and does not fail the command: the next write retries.
    pub fn complete_pending_repairs(&self) {
        let (key, repairs) = match self.resolved.borrow_mut().as_mut() {
            Some(r) => (r.key.clone(), std::mem::take(&mut r.repairs)),
            None => return,
        };
        let (reader, piv) = (self.reader.as_str(), self.piv.as_ref());
        // The repairs read and rewrite objects: under the card lock (spec
        // 0048).  Without it, they wait for the next write.
        let Ok(_lock) = piv.exclusive(reader) else {
            return;
        };
        let note = |msg: &str| {
            if !self.quiet {
                eprintln!("yb: note: {msg}");
            }
        };

        if repairs.flags && self.family().profile().has_admin_data {
            match auxiliaries::admin_data_with_stored_key(reader, piv, true)
                .and_then(|data| piv.write_object(reader, auxiliaries::OBJ_ADMIN_DATA, &data, &key))
            {
                Ok(()) if self.protection == ProtectionMode::LegacyOrPukBlocked => note(
                    "upgraded the stored management key metadata \
                     to the standard (ykman-compatible) layout",
                ),
                Ok(()) => note(
                    "repaired the stored management key metadata \
                     after an interrupted key switch",
                ),
                Err(e) => {
                    eprintln!("Warning: could not update the stored management key metadata: {e:#}")
                }
            }
        }

        let printed = match repairs.printed {
            PrintedRepair::None => return,
            PrintedRepair::Rewrite => auxiliaries::encode_printed(&key, None),
            PrintedRepair::Delete => Ok(Zeroizing::new(Vec::new())),
        };
        match printed
            .and_then(|data| piv.write_object(reader, auxiliaries::OBJ_PRINTED, &data, &key))
        {
            Ok(()) => note("removed a management key left in PRINTED by an interrupted key switch"),
            Err(e) => eprintln!("Warning: could not clean up PRINTED: {e:#}"),
        }
    }

    /// Check that the key in `slot` matches the public key in the slot's
    /// certificate, by signing a random digest and verifying the signature
    /// (spec 0022 §1 step 5).  Needs the PIN.
    pub fn check_slot_key(&self, slot: u8) -> Result<SlotKeyCheck> {
        use p256::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};

        let public_key = if self.family().profile().writes_certificate {
            let Ok(cert_der) = self.piv.read_certificate(&self.reader, slot) else {
                return Ok(SlotKeyCheck::NoCertificate);
            };
            parse_ec_public_key_from_cert_der(&cert_der).with_context(|| {
                format!("the certificate in slot 0x{slot:02x} does not hold an EC P-256 key")
            })?
        } else {
            // The public key comes from the key itself: the check proves
            // the key works and is P-256 (invariant 0008, spec 0054 S11).
            match self.piv.read_public_key(&self.reader, slot) {
                Ok(pk) => pk,
                Err(_) => return Ok(SlotKeyCheck::NoKey),
            }
        };
        let digest: [u8; 32] = rand::random();
        let pin = self.require_pin()?;
        let raw = self
            .piv
            .ecdsa_sign(&self.reader, slot, &digest, pin.as_deref())
            .with_context(|| format!("signing with the key in slot 0x{slot:02x}"))?;
        let signature = Signature::from_slice(&raw).context("parsing the slot signature")?;
        let matches = VerifyingKey::from(&public_key)
            .verify_prehash(&digest, &signature)
            .is_ok();
        Ok(if matches {
            SlotKeyCheck::Match
        } else {
            SlotKeyCheck::Mismatch
        })
    }

    /// Take the flash handle passed in from the interactive device picker.
    ///
    /// Returns `Some(handle)` the first time it is called (if the picker
    /// provided one), and `None` on all subsequent calls.  The LED stops
    /// flashing when the returned handle is dropped.
    pub fn take_flash(&mut self) -> Option<Box<dyn crate::piv::FlashHandle>> {
        self.flash_handle.take()
    }

    /// Retrieve the YubiKey's public key from the given PIV slot.
    pub fn get_public_key(&self, slot: u8) -> Result<PublicKey> {
        self.piv
            .read_public_key(&self.reader, slot)
            .with_context(|| format!("reading the public key of slot 0x{slot:02x}"))
    }
}

// ---------------------------------------------------------------------------
// Card probe shared by both constructors
// ---------------------------------------------------------------------------

/// Read-only state probed when a `Context` is built: which credentials are
/// still at their factory values (unless `YB_SKIP_DEFAULT_CHECK` is set),
/// and how the management key is protected.  Nothing is enforced here:
/// unsupported protection modes are refused only when a management key is
/// needed, and default credentials per command (spec 0024).
fn probe_card(
    reader: &str,
    piv: &dyn PivBackend,
) -> (auxiliaries::DefaultCredentials, crate::piv::ProtectionState) {
    let defaults = if std::env::var("YB_SKIP_DEFAULT_CHECK").is_ok() {
        auxiliaries::DefaultCredentials::default()
    } else {
        auxiliaries::detect_default_credentials(reader, piv)
    };
    (defaults, piv.protection_state(reader))
}

/// The PIN a `Context` starts with: an explicit one always wins; otherwise
/// the factory PIN when the card reports it (spec 0024 §2a).
fn initial_pin(
    explicit: Option<String>,
    defaults: &auxiliaries::DefaultCredentials,
) -> RefCell<Option<Zeroizing<String>>> {
    let pin = explicit.or_else(|| defaults.pin.then(|| auxiliaries::DEFAULT_PIN.to_owned()));
    RefCell::new(pin.map(Zeroizing::new))
}

// ---------------------------------------------------------------------------
// Device selection
// ---------------------------------------------------------------------------

#[allow(clippy::type_complexity)]
fn select_device(
    devices: &[DeviceInfo],
    serial: Option<&String>,
    reader: Option<&str>,
    piv: &Arc<dyn PivBackend>,
    device_picker: &dyn Fn(
        &Arc<dyn PivBackend>,
        &[DeviceInfo],
    ) -> Result<
        Option<(DeviceInfo, Option<Box<dyn crate::piv::FlashHandle>>)>,
    >,
) -> Result<(DeviceInfo, String, Option<Box<dyn crate::piv::FlashHandle>>)> {
    use crate::session::Kind;
    if let Some(s) = serial {
        if let Some((family, _)) = s.split_once('/') {
            if crate::piv::DeviceFamily::from_id(family).is_none() {
                return Err(YbError::new(format!("unknown device family `{family}`"))
                    .fix("use yubikey/<serial> or etoken/<serial>, or the serial alone")
                    .kind(Kind::InvalidArgument)
                    .into());
            }
        }
        let matching: Vec<&DeviceInfo> = devices.iter().filter(|d| d.matches_serial(s)).collect();
        let dev = match matching.as_slice() {
            [] => {
                // Not echoing the serial: it would end up in pasted reports.
                return Err(YbError::new(
                    "no connected security key has the requested serial number",
                )
                .fix("`yb list-readers` lists the connected security keys")
                .kind(Kind::NoDevice)
                .into());
            }
            [d] => *d,
            // Two devices showing the same serial (an eToken's printed
            // serial can be rewritten): never pick one (spec 0054 S10,
            // invariant 0007).
            several => {
                let names: Vec<String> = several
                    .iter()
                    .map(|d| format!("{} ({})", d.qualified_serial(), d.reader))
                    .collect();
                let distinct = several
                    .iter()
                    .map(|d| d.family)
                    .collect::<std::collections::HashSet<_>>()
                    .len()
                    == several.len();
                return Err(YbError::new(format!(
                    "several connected security keys show this serial: {}",
                    names.join(", ")
                ))
                .fix(if distinct {
                    "name the family too, e.g. --serial etoken/<serial>, or use --reader"
                } else {
                    "select the device with --reader"
                })
                .kind(Kind::SeveralDevices)
                .into());
            }
        };
        return Ok((dev.clone(), dev.reader.clone(), None));
    }

    if let Some(r) = reader {
        let dev = devices.iter().find(|d| d.reader == r).ok_or_else(|| {
            YbError::new("no security key on the requested reader")
                .fix("`yb list-readers` lists the readers")
                .kind(Kind::NoDevice)
        })?;
        return Ok((dev.clone(), r.to_owned(), None));
    }

    match devices.len() {
        0 => Err(CardError::Pcsc {
            op: PcscOp::ListReaders,
            code: PcscCode::NoReaders,
        }
        .into()),
        1 => Ok((devices[0].clone(), devices[0].reader.clone(), None)),
        _ => {
            // Multiple devices: invoke the picker (interactive or fallback).
            match device_picker(piv, devices)? {
                Some((dev, flash)) => {
                    let reader = dev.reader.clone();
                    Ok((dev, reader, flash))
                }
                None => bail!("device selection cancelled"),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Certificate / public-key parsing
// ---------------------------------------------------------------------------

/// Extract the EC P-256 public key from a DER-encoded X.509 certificate.
pub fn parse_ec_public_key_from_cert_der(cert_der: &[u8]) -> Result<PublicKey> {
    use der::Decode;
    use p256::elliptic_curve::sec1::FromEncodedPoint;
    use x509_cert::Certificate;

    let cert = Certificate::from_der(cert_der).context("parsing DER certificate")?;

    // SubjectPublicKeyInfo → raw bit string → uncompressed EC point.
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let point_bytes = spki.subject_public_key.as_bytes().ok_or_else(|| {
        anyhow::anyhow!("certificate SubjectPublicKeyInfo: unexpected bit-string encoding")
    })?;

    let encoded = p256::EncodedPoint::from_bytes(point_bytes)
        .map_err(|e| anyhow::anyhow!("parsing EC point from SPKI: {e}"))?;
    let pk: Option<p256::PublicKey> = p256::PublicKey::from_encoded_point(&encoded).into();
    pk.ok_or_else(|| anyhow::anyhow!("EC point in certificate is not on P-256 curve"))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(all(test, feature = "virtual-piv"))]
mod tests {
    use super::*;
    use crate::piv::VirtualPiv;

    /// Spec 0056 S1: a YubiKey and an eToken showing the same serial; the
    /// qualified serial picks one, the bare serial is refused, naming both.
    #[test]
    fn qualified_serial_selects_among_families() {
        let piv: Arc<dyn PivBackend> = Arc::new(VirtualPiv::new());
        let yubikey = DeviceInfo::yubikey(12345678, "5.7.1", "r0");
        let etoken = DeviceInfo {
            family: crate::piv::DeviceFamily::ETokenFusion,
            serial: "12345678".to_owned(),
            version: "v4.00".to_owned(),
            reader: "r1".to_owned(),
            usb_serial: None,
            label: None,
        };
        let devices = [yubikey, etoken];
        let picker = |_: &Arc<dyn PivBackend>, _: &[DeviceInfo]| -> Result<_> { Ok(None) };
        let pick = |s: &str| select_device(&devices, Some(&s.to_owned()), None, &piv, &picker);
        assert_eq!(pick("etoken/12345678").unwrap().1, "r1");
        assert_eq!(pick("yubikey/12345678").unwrap().1, "r0");
        let err = format!("{:#}", pick("12345678").err().unwrap());
        assert!(err.contains("yubikey/12345678 (r0)"), "{err}");
        assert!(err.contains("etoken/12345678 (r1)"), "{err}");
        assert!(
            format!("{:#}", pick("nfc/12345678").err().unwrap()).contains("unknown device family")
        );
        assert!(pick("etoken/99999999").is_err());
        // Their kinds, for the library (spec 0066 S3.10).
        use crate::session::{kind_of, Kind};
        let kind = |s: &str| kind_of(&pick(s).err().unwrap()).0;
        assert_eq!(kind("12345678"), Kind::SeveralDevices);
        assert_eq!(kind("nfc/12345678"), Kind::InvalidArgument);
        assert_eq!(kind("etoken/99999999"), Kind::NoDevice);
    }

    /// `YB_SKIP_DEFAULT_CHECK` disables detection in both constructors
    /// (spec 0024 §3).  This is the only test in this binary that builds a
    /// `Context`, so setting the process-wide variable cannot race.
    #[test]
    fn skip_default_check_disables_detection() {
        // VirtualPiv::new() keeps every factory credential.
        let piv: Arc<dyn PivBackend> = Arc::new(VirtualPiv::new());
        let ctx = Context::with_backend(piv.clone(), None, false).unwrap();
        assert!(ctx.defaults.any());
        assert_eq!(ctx.require_pin().unwrap().as_deref(), Some("123456"));

        std::env::set_var("YB_SKIP_DEFAULT_CHECK", "1");
        let ctx = Context::with_backend(piv, None, false);
        std::env::remove_var("YB_SKIP_DEFAULT_CHECK");
        let ctx = ctx.unwrap();
        assert!(!ctx.defaults.any());
        assert_eq!(ctx.require_pin().unwrap(), None, "no PIN filled in");
        assert!(ctx
            .enforce_default_policy(SecretOp::Store)
            .unwrap()
            .is_empty());
    }
}
