// SPDX-FileCopyrightText: 2025-2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! PIV backend trait and implementations.

pub(crate) mod certificate;
pub mod emulated;
pub mod family;
#[cfg(all(unix, feature = "test-fixture"))]
mod fixture_lock;
pub mod hardware;
pub mod lock;
pub mod mgmt;
pub(crate) mod recovery;
pub mod session;
pub mod status;
pub(crate) mod tlv;
pub mod virtual_etoken;
pub mod virtual_piv;

pub use family::{DeviceFamily, FamilyProfile};
pub use lock::{set_wait_notice, CardLock, CardScheduler};
pub use mgmt::MgmtAlgo;
pub use recovery::{set_recovery_notice, EtokenUnavailable};
pub use status::{Credential, CredentialStatus, MemoryReport, ProtectionState, ResetCredentials};
pub use virtual_piv::{Fault, VirtualPiv};

use anyhow::Result;

// ---------------------------------------------------------------------------
// FlashHandle — returned by PivBackend::start_flash
// ---------------------------------------------------------------------------

/// Opaque handle returned by [`PivBackend::start_flash`].
///
/// Dropping the handle stops the flash loop on the device.
pub trait FlashHandle: Send {}

/// No-op flash handle used by backends that do not support LED flashing
/// (e.g. `VirtualPiv`).
pub struct NoopFlash;
impl FlashHandle for NoopFlash {}

// ---------------------------------------------------------------------------
// DeviceInfo
// ---------------------------------------------------------------------------

/// Device info returned by list_devices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    /// The token's family, detected at discovery (spec 0054 S13.2).
    pub family: DeviceFamily,
    /// The serial users see: a YubiKey's decimal serial, an eToken's
    /// printed serial (`5FFF13`), as text (S10).
    pub serial: String,
    /// Firmware or applet version ("5.7.1", "v4.00").
    pub version: String,
    /// The PC/SC reader name.
    pub reader: String,
    /// The USB serial number, when the reader name carries it (eToken:
    /// pairs the PIV reader with its FIDO2 interface, S3).
    pub usb_serial: Option<String>,
    /// The token's label, when it has one (eToken: `5FFF12`, S10).
    pub label: Option<String>,
}

impl DeviceInfo {
    /// A YubiKey, identified by its numeric serial.
    pub fn yubikey(serial: u32, version: impl Into<String>, reader: impl Into<String>) -> Self {
        Self {
            family: DeviceFamily::YubiKey,
            serial: serial.to_string(),
            version: version.into(),
            reader: reader.into(),
            usb_serial: None,
            label: None,
        }
    }

    /// A YubiKey's numeric serial; `None` for other families (or a serial
    /// that isn't a number).
    pub fn yubikey_serial(&self) -> Option<u32> {
        match self.family {
            DeviceFamily::YubiKey => self.serial.parse().ok(),
            DeviceFamily::ETokenFusion => None,
        }
    }

    /// The device's qualified serial, `<family>/<serial>` (spec 0056 S1):
    /// unambiguous even when a YubiKey and an eToken show the same serial.
    pub fn qualified_serial(&self) -> String {
        format!("{}/{}", self.family.id(), self.serial)
    }

    /// Whether `wanted` names this device: a qualified serial
    /// (`etoken/433RFL61`), or a bare serial.
    pub fn matches_serial(&self, wanted: &str) -> bool {
        match wanted.split_once('/') {
            Some((family, serial)) => {
                DeviceFamily::from_id(family) == Some(self.family) && serial == self.serial
            }
            None => wanted == self.serial,
        }
    }

    /// The family and version, as listed ("YubiKey 5.7.1", "eToken Fusion
    /// v4.00").
    pub fn model(&self) -> String {
        format!("{} {}", self.family, self.version)
    }
}

/// The credential changed by [`PivBackend::change_reference`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinRef {
    Pin,
    Puk,
}

impl PinRef {
    /// Key reference (P2 of VERIFY / CHANGE REFERENCE DATA).
    pub fn reference(self) -> u8 {
        match self {
            Self::Pin => 0x80,
            Self::Puk => 0x81,
        }
    }
}

impl std::fmt::Display for PinRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Pin => "PIN",
            Self::Puk => "PUK",
        })
    }
}

/// Abstract PIV backend.  Both HardwarePiv and EmulatedPiv implement this.
pub trait PivBackend: Send + Sync {
    /// List connected PC/SC readers.
    fn list_readers(&self) -> Result<Vec<String>>;

    /// List connected security keys (every family).
    fn list_devices(&self) -> Result<Vec<DeviceInfo>>;

    /// Hold the card until the returned lock is dropped (spec 0048): the
    /// calling thread's commands to `reader` meanwhile are the only ones
    /// that reach it; other programs', and other threads', wait.
    /// Re-entrant.  Every whole-store read and every write runs under it.
    ///
    /// The default holds nothing, for backends that model no card lock.
    fn exclusive(&self, reader: &str) -> Result<CardLock<'_>> {
        let _ = reader;
        Ok(CardLock::none())
    }

    /// An eToken that discovery found in USB but couldn't make usable
    /// (spec 0064 S4), for the error of a command that then finds no
    /// security key.  The default: none.
    #[doc(hidden)]
    fn unavailable_etoken(&self) -> Option<EtokenUnavailable> {
        None
    }

    /// The device on `reader`, if one: a session's identity check (spec
    /// 0066 S3.5) reads that reader only where the backend can.  The
    /// default lists every device and keeps the one there.
    fn device_at(&self, reader: &str) -> Result<Option<DeviceInfo>> {
        Ok(self
            .list_devices()?
            .into_iter()
            .find(|d| d.reader == reader))
    }

    /// Why the last listing left a reader out because another program was
    /// in the way (its FIDO2 side held, the reader held exclusively, the
    /// card held: spec 0066 S3.9.6), for the error of a command that then
    /// finds no security key.  The default: none.
    #[doc(hidden)]
    fn busy_reader(&self) -> Option<crate::runtime::Busy> {
        None
    }

    /// The family of the device on `reader` (spec 0054 S13.2).  The default
    /// is a YubiKey, for backends that model one.
    fn family(&self, reader: &str) -> DeviceFamily {
        let _ = reader;
        DeviceFamily::YubiKey
    }

    /// Read a PIV data object by its numeric ID.
    fn read_object(&self, reader: &str, id: u32) -> Result<Vec<u8>>;

    /// Write a PIV data object, authenticating with `management_key`.
    ///
    /// Empty `data` deletes the object.  The management key is always
    /// explicit: resolving it (e.g. from the PIN-protected PRINTED object)
    /// is the caller's job — see `Context::management_key_for_write`.
    fn write_object(&self, reader: &str, id: u32, data: &[u8], management_key: &str) -> Result<()>;

    /// Authenticate with `management_key` and write nothing.  Fails if the
    /// card rejects the key.
    fn authenticate_management_key(&self, reader: &str, management_key: &str) -> Result<()>;

    /// Verify the user PIN.  Returns Err if verification fails.
    fn verify_pin(&self, reader: &str, pin: &str) -> Result<()>;

    /// Send a raw APDU and return the response bytes (SW stripped).
    /// Returns Err if the card returns a non-9000 status.
    fn send_apdu(&self, reader: &str, apdu: &[u8]) -> Result<Vec<u8>>;

    /// ECDH key agreement: given the peer's uncompressed P-256 point (65 bytes),
    /// return the shared secret: its x-coordinate (32 bytes).
    fn ecdh(&self, reader: &str, slot: u8, peer_point: &[u8], pin: Option<&str>)
        -> Result<Vec<u8>>;

    /// ECDSA sign: compute SHA-256(`digest`) and sign it with the P-256 key in
    /// `slot`.  Returns the raw 64-byte signature `[r (32 bytes) || s (32 bytes)]`.
    /// PIN is required; pass `None` only if already verified in a prior call.
    fn ecdsa_sign(
        &self,
        reader: &str,
        slot: u8,
        digest: &[u8],
        pin: Option<&str>,
    ) -> Result<[u8; 64]> {
        let _ = (reader, slot, digest, pin);
        anyhow::bail!("ecdsa_sign not implemented for this backend")
    }

    /// Read the DER-encoded X.509 certificate from a PIV slot.
    fn read_certificate(&self, reader: &str, slot: u8) -> Result<Vec<u8>>;

    /// Generate an EC P-256 key pair in `slot`; return the public key as an
    /// uncompressed point (65 bytes).  Requires prior management key auth.
    fn generate_key(&self, reader: &str, slot: u8, management_key: Option<&str>)
        -> Result<Vec<u8>>;

    /// Generate an EC P-256 key pair in `slot`, create a self-signed X.509
    /// certificate with the given subject, and import it into the slot.
    /// Returns the DER-encoded certificate.
    fn generate_certificate(
        &self,
        reader: &str,
        slot: u8,
        subject: &str,
        management_key: &str,
        pin: Option<&str>,
    ) -> Result<Vec<u8>>;

    /// Read the raw content of the PRINTED object (0x5FC109) after verifying PIN.
    ///
    /// Implementations must perform PIN verification and object read in the same
    /// session to prevent the card from resetting PIN-verified state between calls.
    fn read_printed_object_with_pin(&self, reader: &str, pin: &str) -> Result<Vec<u8>>;

    /// Return the algorithm of the card's current management key.
    ///
    /// The default implementation reports 3DES, for backends that do not
    /// model the management key algorithm.
    fn management_key_algorithm(&self, reader: &str) -> Result<MgmtAlgo> {
        let _ = reader;
        Ok(MgmtAlgo::Tdes)
    }

    /// Replace the management key.
    ///
    /// `old_key_hex` is the current management key.  `new_key_hex` is the
    /// replacement, which must be `algo.key_len()` bytes long; it is
    /// installed with algorithm `algo`.
    /// The implementation must authenticate with `old_key_hex` first, then
    /// issue SET MANAGEMENT KEY to install `new_key_hex`.
    fn set_management_key(
        &self,
        reader: &str,
        old_key_hex: &str,
        new_key_hex: &str,
        algo: MgmtAlgo,
    ) -> Result<()>;

    /// Change the PIN or the PUK (CHANGE REFERENCE DATA).  Both values are
    /// at most 8 bytes; the card enforces its own rules on the new one.
    fn change_reference(&self, reader: &str, which: PinRef, old: &str, new: &str) -> Result<()> {
        let _ = (reader, which, old, new);
        anyhow::bail!("changing the {which} is not implemented for this backend")
    }

    /// Return the size in bytes of a PIV data object, or `None` if the object
    /// does not exist.  Used by `scan_nvm` to measure NVM usage without writes.
    /// The default implementation attempts `read_object` and maps "not found"
    /// errors to `None`; hardware backends should override with an efficient
    /// implementation that issues a single GET DATA without reading the payload.
    fn object_size(&self, reader: &str, id: u32) -> Result<Option<usize>> {
        match self.read_object(reader, id) {
            Ok(data) => Ok(Some(data.len())),
            Err(_) => Ok(None),
        }
    }

    /// Persist state to a fixture file (no-op for hardware backends).
    ///
    /// `VirtualPiv` overrides this to serialize its in-memory state back to
    /// disk, allowing subprocess tests to share state across process
    /// boundaries via the `YB_FIXTURE` env var.
    fn save_fixture(&self, _path: &std::path::Path) -> Result<()> {
        Ok(())
    }

    /// Reload state from a fixture file (no-op for hardware backends): the
    /// counterpart of [`save_fixture`](Self::save_fixture), for a process
    /// that shares a simulated YubiKey with its child processes.
    fn load_fixture(&self, _path: &std::path::Path) -> Result<()> {
        Ok(())
    }

    /// The public key of the key in `slot` (spec 0054 S11, S13.4).  The
    /// default reads it from the slot's certificate, as on a YubiKey; a
    /// family that writes no certificate reads it from the key itself.
    fn read_public_key(&self, reader: &str, slot: u8) -> Result<p256::PublicKey> {
        let cert_der = self.read_certificate(reader, slot)?;
        crate::context::parse_ec_public_key_from_cert_der(&cert_der)
    }

    /// Whether the management key is deactivated, hence unusable: an
    /// eToken's key container after a refused key write (metadata `8A`
    /// not `05`, spec 0060 S6).  Read without authenticating.
    fn management_key_deactivated(&self, _reader: &str) -> bool {
        false
    }

    /// The PIN's, PUK's and management key's tries and default status,
    /// without spending a try (spec 0054 S13.4).  The default asks a
    /// YubiKey with GET METADATA (firmware 5.3+); without it, nothing is
    /// known.
    fn credential_status(&self, reader: &str) -> CredentialStatus {
        metadata_credential_status(&|apdu| self.send_apdu(reader, apdu).ok())
    }

    /// How the management key is protected (spec 0054 S6, S13.4).  The
    /// default reads ADMIN DATA, as on a YubiKey.
    fn protection_state(&self, reader: &str) -> ProtectionState {
        ProtectionState {
            mode: admin_data_mode(self.read_object(reader, crate::auxiliaries::OBJ_ADMIN_DATA)),
            foreign_printed: false,
        }
    }

    /// The token's free memory, when it reports it (spec 0054 S5).  The
    /// default reports nothing (a YubiKey doesn't).
    fn memory(&self, reader: &str) -> Result<Option<MemoryReport>> {
        let _ = reader;
        Ok(None)
    }

    /// Reset the PIV application to its factory state (spec 0054 S7).  On
    /// a YubiKey, as `ykman piv reset` does: block the PIN and the PUK
    /// with wrong values, then RESET (`00 FB 00 00`); `credentials` are
    /// not needed.  Erases every PIV key, certificate and data object; the
    /// PIN, PUK and management key return to their factory values.  OTP,
    /// FIDO2 and OATH are unaffected.
    ///
    /// Blocking is unrecoverable on a family whose PUK only its vendor can
    /// unblock: such a family overrides this method (an eToken).
    fn reset_piv(&self, reader: &str, credentials: &ResetCredentials) -> Result<()> {
        let _ = credentials;
        if self.family(reader) != DeviceFamily::YubiKey {
            anyhow::bail!("this device can't be reset by blocking its PIN and PUK");
        }
        block_reference(|wrong| self.verify_pin(reader, wrong))?;
        block_reference(|wrong| self.change_reference(reader, PinRef::Puk, wrong, wrong))?;
        self.reset_blocked_piv(reader)
    }

    /// The RESET command itself; the card accepts it only once the PIN and
    /// the PUK are blocked.  A YubiKey's command: refused, without sending
    /// anything, on other families (spec 0054 S7).
    fn reset_blocked_piv(&self, reader: &str) -> Result<()> {
        if self.family(reader) != DeviceFamily::YubiKey {
            anyhow::bail!("this device has no RESET command");
        }
        self.send_apdu(reader, &[0x00, 0xFB, 0x00, 0x00])
            .map(|_| ())
    }

    /// Start flashing the LED on the device attached to `reader`.
    ///
    /// `on_ms` — how long the LED stays on per cycle (milliseconds).
    /// `off_ms` — how long the LED stays off per cycle (milliseconds).
    ///
    /// Recommended values:
    /// - Device selection: on=400, off=400 (calm 1.25 Hz, easy to follow)
    /// - Destructive confirmation: on=200, off=400 (faster, conveys urgency)
    ///
    /// Returns a [`FlashHandle`]; the LED stops flashing when the handle is
    /// dropped.  The default implementation is a no-op so existing backends
    /// are unaffected.
    fn start_flash(&self, _reader: &str, _on_ms: u64, _off_ms: u64) -> Box<dyn FlashHandle> {
        Box::new(NoopFlash)
    }
}

/// The protection mode ADMIN DATA records, from its read: a missing object
/// reads as empty (as `detect_protection_mode`).
fn admin_data_mode(read: Result<Vec<u8>>) -> crate::auxiliaries::ProtectionMode {
    use crate::auxiliaries::{AdminData, ProtectionMode};
    match read {
        Err(_) => AdminData::default().protection_mode(),
        Ok(raw) => AdminData::parse(&raw)
            .map(|a| a.protection_mode())
            .unwrap_or(ProtectionMode::Invalid),
    }
}

/// [`PivBackend::protection_state`]'s default, for backends that override
/// it per family: ADMIN DATA, as on a YubiKey.
pub(crate) fn default_protection_state(piv: &dyn PivBackend, reader: &str) -> ProtectionState {
    ProtectionState {
        mode: admin_data_mode(piv.read_object(reader, crate::auxiliaries::OBJ_ADMIN_DATA)),
        foreign_printed: false,
    }
}

/// A YubiKey's credential status from GET METADATA (firmware 5.3+), sent
/// through `send`; nothing is known without it.
pub(crate) fn metadata_credential_status(
    send: &dyn Fn(&[u8]) -> Option<Vec<u8>>,
) -> CredentialStatus {
    let (Some(pin), Some(puk), Some(mgmt)) = (
        send(&mgmt::GET_METADATA_PIN),
        send(&mgmt::GET_METADATA_PUK),
        send(&mgmt::GET_METADATA_MGMT),
    ) else {
        return CredentialStatus::default();
    };
    let reference = |data: &[u8]| match mgmt::parse_credential_metadata(data) {
        Ok(m) => Credential {
            tries: Some((m.retries_left, m.retries_total)),
            is_default: Some(m.is_default),
        },
        Err(_) => Credential::default(),
    };
    CredentialStatus {
        pin: reference(&pin),
        puk: reference(&puk),
        mgmt: Credential {
            // A YubiKey's management key has no retry counter.
            tries: None,
            is_default: mgmt::parse_mgmt_metadata(&mgmt).ok().map(|m| m.is_default),
        },
    }
}

/// The simulated YubiKey file named by `YB_FIXTURE`, in builds with the
/// `test-fixture` feature only (spec 0034 G3).  Without it, always `None`:
/// the variable is ignored, and yb uses real YubiKeys.
pub fn fixture_path() -> Option<std::path::PathBuf> {
    fixture_path_from(std::env::var_os("YB_FIXTURE"))
}

/// [`fixture_path`], given the variable's value.
fn fixture_path_from(var: Option<std::ffi::OsString>) -> Option<std::path::PathBuf> {
    if cfg!(feature = "test-fixture") {
        var.map(std::path::PathBuf::from)
    } else {
        None
    }
}

/// The PIV backend yb uses: the simulated YubiKey of [`fixture_path`], if
/// any, otherwise the real YubiKeys.
pub fn open_backend() -> Result<std::sync::Arc<dyn PivBackend>> {
    #[cfg(feature = "test-fixture")]
    if let Some(path) = fixture_path() {
        // A virtual eToken's fixture names its family (spec 0054 S13.7).
        let text = std::fs::read_to_string(&path)
            .map_err(|e| anyhow::anyhow!("reading fixture {path:?}: {e}"))?;
        // The file is shared by every process that names it (spec 0066
        // S3.11): its lock is the card lock.
        #[cfg(unix)]
        let lock = fixture_lock::FixtureLock::new(&path);
        let piv: std::sync::Arc<dyn PivBackend> = if let Ok(state) =
            virtual_etoken::VirtualETokenState::from_yaml(&text)
        {
            // A simulated lock-up beside it (spec 0064 S6).
            let piv = match virtual_etoken::lock_up_from_yaml(&text) {
                Some(lock_up) => hardware::HardwarePiv::virtual_etoken_with_lock_up(state, lock_up),
                None => hardware::HardwarePiv::virtual_etoken(state),
            };
            #[cfg(unix)]
            piv.set_scheduler(lock.clone());
            std::sync::Arc::new(piv)
        } else {
            let piv = VirtualPiv::from_fixture_yaml(&text)
                .map_err(|e| anyhow::anyhow!("fixture {path:?}: {e}"))?;
            #[cfg(unix)]
            piv.set_scheduler(lock.clone());
            std::sync::Arc::new(piv)
        };
        #[cfg(unix)]
        lock.attach(&piv);
        return Ok(piv);
    }
    Ok(std::sync::Arc::new(hardware::HardwarePiv::new()))
}

/// Present wrong values until the card reports the PIN or PUK blocked
/// (`SW 6983`).  A "wrong" value that turns out to be the right one is
/// replaced by the next.
pub(crate) fn block_reference(mut attempt: impl FnMut(&str) -> Result<()>) -> Result<()> {
    const WRONG: [&str; 3] = ["00000000", "99999999", "13579246"];
    let mut wrong = 0;
    // A PIV retry counter is at most 255.
    for _ in 0..(256 + WRONG.len()) {
        let Some(value) = WRONG.get(wrong) else { break };
        match attempt(value) {
            Ok(()) => wrong += 1,
            Err(e) => match e.downcast_ref::<crate::errors::CardError>() {
                Some(crate::errors::CardError::Status { sw: 0x6983, .. }) => return Ok(()),
                Some(crate::errors::CardError::Status { sw, .. }) if sw & 0xFFF0 == 0x63C0 => {}
                _ => return Err(e),
            },
        }
    }
    anyhow::bail!("could not block the PIN or PUK before the PIV reset")
}

#[cfg(test)]
mod fixture_tests {
    /// Spec 0034 G3: honored with the feature, ignored without it.  Run
    /// both ways: `cargo test -p yb-core` (without) and with
    /// `--features test-fixture`.
    #[test]
    fn fixture_path_follows_the_feature() {
        let got = super::fixture_path_from(Some("card.yaml".into()));
        assert_eq!(got.is_some(), cfg!(feature = "test-fixture"));
        assert_eq!(super::fixture_path_from(None), None);
    }
}
