// SPDX-FileCopyrightText: 2025-2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Hardware PIV backend — communicates directly with the YubiKey PIV applet
//! via PC/SC APDUs (NIST SP 800-73-4).  No external subprocesses required.

use super::virtual_etoken::{VirtualETokenState, VirtualETokenTransport, VIRTUAL_ETOKEN_READER};
use super::{
    session, tlv, CardLock, CredentialStatus, DeviceFamily, DeviceInfo, FlashHandle, MemoryReport,
    MgmtAlgo, PinRef, PivBackend, ProtectionState, ResetCredentials,
};
use crate::auxiliaries::ProtectionMode;
use crate::errors::{CardError, CardOp, PcscOp};
use crate::pcsc;
use anyhow::{bail, Context, Result};
use session::{PcscSession, SELECT_PIV};
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread::ThreadId;

// ---------------------------------------------------------------------------
// HardwarePiv — PivBackend over PC/SC
// ---------------------------------------------------------------------------

/// The PC/SC backend.  Each command opens its own connection, which holds
/// the card lock while open (spec 0048), unless the calling thread holds
/// the card through [`PivBackend::exclusive`]: its commands then go through
/// that one, locked connection.
pub struct HardwarePiv {
    held: Mutex<Vec<Held>>,
    /// Each reader's family, from discovery or first use (spec 0054
    /// S13.2).
    families: Mutex<HashMap<String, DeviceFamily>>,
    /// A virtual eToken in place of PC/SC (tests, spec 0054 S13.7).
    virtual_etoken: Option<Arc<Mutex<VirtualETokenState>>>,
    /// The APDUs the virtual eToken received (tests).
    virtual_log: Arc<Mutex<Vec<Vec<u8>>>>,
    /// Whether discovery checked the eTokens in USB (spec 0064), and what
    /// it couldn't fix, by USB serial.
    recovery_checked: std::sync::atomic::AtomicBool,
    unavailable: Mutex<Vec<(String, super::EtokenUnavailable)>>,
    /// Readers the last listing left out: another program in the way.
    busy: Mutex<Vec<(String, crate::runtime::Busy)>>,
    /// The virtual eToken's simulated lock-up (tests, spec 0064 S6).
    sim_lock_up: Option<Arc<Mutex<super::virtual_etoken::SimLockUp>>>,
    /// The virtual eToken's card lock, which its connections hold as PC/SC
    /// transactions are held (spec 0066 S3.11).
    virtual_card: Arc<super::lock::SimulatedLock>,
}

/// A connection kept open by [`PivBackend::exclusive`].  Only its thread
/// uses it; it has its own lock so that a command on it doesn't hold the
/// list of connections, which other threads read.
struct Held {
    reader: String,
    thread: ThreadId,
    depth: usize,
    session: Arc<Mutex<PcscSession>>,
}

impl HardwarePiv {
    pub fn new() -> Self {
        Self {
            held: Mutex::new(Vec::new()),
            families: Mutex::new(HashMap::new()),
            virtual_etoken: None,
            virtual_log: Arc::default(),
            recovery_checked: std::sync::atomic::AtomicBool::new(false),
            unavailable: Mutex::new(Vec::new()),
            busy: Mutex::new(Vec::new()),
            sim_lock_up: None,
            virtual_card: Arc::default(),
        }
    }

    /// A backend whose only reader holds a virtual eToken (spec 0054
    /// S13.7): the same code as on a real token, below the APDUs.
    pub fn virtual_etoken(state: VirtualETokenState) -> Self {
        Self {
            virtual_etoken: Some(Arc::new(Mutex::new(state))),
            ..Self::new()
        }
    }

    /// A virtual eToken with a simulated lock-up (spec 0064 S6, S7): what
    /// its USB bridge, pcscd and a reset do; [`Self::virtual_etoken_lock_up`]
    /// then tells what yb did.
    pub fn virtual_etoken_with_lock_up(
        state: VirtualETokenState,
        lock_up: super::virtual_etoken::SimLockUp,
    ) -> Self {
        Self {
            sim_lock_up: Some(Arc::new(Mutex::new(lock_up))),
            ..Self::virtual_etoken(state)
        }
    }

    /// The virtual eToken's simulated lock-up and its record (tests).
    /// Order the virtual eToken's clients with `scheduler` (spec 0048),
    /// for tests that choose how concurrent clients interleave, as
    /// [`VirtualPiv::set_scheduler`](super::VirtualPiv::set_scheduler)
    /// does for the virtual YubiKey.
    pub fn set_scheduler(&self, scheduler: Arc<dyn super::lock::CardScheduler>) {
        self.virtual_card.set_scheduler(scheduler);
    }

    pub fn virtual_etoken_lock_up(&self) -> Option<super::virtual_etoken::SimLockUp> {
        self.sim_lock_up.as_ref().map(|l| l.lock().unwrap().clone())
    }

    /// The virtual eToken's state (tests).
    pub fn virtual_etoken_state(&self) -> Option<VirtualETokenState> {
        self.virtual_etoken
            .as_ref()
            .map(|s| s.lock().unwrap().clone())
    }

    /// Every APDU the virtual eToken received so far, in order (tests:
    /// what yb sent, spec 0059's invariant).
    pub fn virtual_etoken_apdus(&self) -> Vec<Vec<u8>> {
        self.virtual_log.lock().unwrap().clone()
    }

    /// The readers PC/SC lists; the virtual eToken's, unless its simulated
    /// lock-up hides it.
    fn pcsc_readers(&self) -> Result<Vec<String>> {
        if self.virtual_etoken.is_some() {
            let hidden = self
                .sim_lock_up
                .as_ref()
                .is_some_and(|l| !l.lock().unwrap().visible());
            return Ok(if hidden {
                Vec::new()
            } else {
                vec![VIRTUAL_ETOKEN_READER.to_owned()]
            });
        }
        let ctx = pcsc::Context::establish(pcsc::Scope::User)
            .map_err(|e| CardError::pcsc(PcscOp::Establish, e))?;
        let mut buf = vec![0u8; 65536];
        let readers: Vec<String> = match ctx.list_readers(&mut buf) {
            // No readers is not an error for listing: the caller decides.
            Err(pcsc::Error::NoReadersAvailable) => return Ok(Vec::new()),
            other => other.map_err(|e| CardError::pcsc(PcscOp::ListReaders, e))?,
        }
        .map(|cstr| cstr.to_string_lossy().into_owned())
        .collect();
        Ok(readers)
    }

    /// Check the eTokens in USB once (spec 0064): recover what it can,
    /// remember what it can't; the serials that got the direct probe.
    fn recover_etokens(&self) -> Vec<String> {
        use std::sync::atomic::Ordering;
        if self.recovery_checked.swap(true, Ordering::SeqCst) {
            return Vec::new();
        }
        let (unavailable, probed) = match &self.virtual_etoken {
            Some(_) => match &self.sim_lock_up {
                Some(lock_up) => {
                    // The simulated token's state changes under its card
                    // lock, so that a shared fixture saves it.
                    let Ok(_hold) = self.virtual_card.connection() else {
                        return Vec::new();
                    };
                    super::recovery::check_all(&super::recovery::sim::SimOps::new(Arc::clone(
                        lock_up,
                    )))
                }
                None => return Vec::new(),
            },
            #[cfg(target_os = "linux")]
            None => {
                // Recovery talks to the tokens: inside the turn (spec 0066
                // S3.9.2 rule 1).  Without it, no recovery now.
                let Ok(_turn) = crate::runtime::turn::door() else {
                    return Vec::new();
                };
                super::recovery::check_all(&super::recovery::real::RealOps::default())
            }
            #[cfg(not(target_os = "linux"))]
            None => return Vec::new(),
        };
        self.unavailable.lock().unwrap().extend(unavailable);
        probed
    }

    /// A connection to `reader`: PC/SC, or the virtual eToken.
    fn connect(&self, reader: &str) -> Result<PcscSession> {
        match &self.virtual_etoken {
            Some(state) if reader == VIRTUAL_ETOKEN_READER => {
                PcscSession::with_transport(Box::new(VirtualETokenTransport::with_lock(
                    Arc::clone(state),
                    Arc::clone(&self.virtual_log),
                    Arc::clone(&self.virtual_card),
                )?))
            }
            Some(_) => Err(CardError::Pcsc {
                op: PcscOp::Connect,
                code: crate::errors::PcscCode::NoReaders,
            }
            .into()),
            None => PcscSession::open(reader),
        }
    }

    /// Open a session on `reader` with its family set: the cached one, or
    /// detected on this very session.
    fn open_session(&self, reader: &str) -> Result<PcscSession> {
        // As for SELECT (`PcscSession::open`): a program resetting the card
        // as it closes may do so just as this connection takes the lock,
        // and detection's first command then fails.  Nothing was done yet:
        // connect again.
        let mut attempts = 0;
        loop {
            let mut session = self.connect(reader)?;
            let known = self.families.lock().unwrap().get(reader).copied();
            let family = match known {
                Some(family) => family,
                None => match detect_family(&mut session) {
                    Ok(family) => {
                        self.families
                            .lock()
                            .unwrap()
                            .insert(reader.to_owned(), family);
                        family
                    }
                    Err(e) if attempts < session::RESET_RETRIES && session::is_reset(&e) => {
                        attempts += 1;
                        continue;
                    }
                    Err(e) => return Err(e),
                },
            };
            session.family = family;
            return Ok(session);
        }
    }

    /// Run `f` on the calling thread's held connection to `reader`, or on
    /// a connection of its own.
    fn with_session<T>(
        &self,
        reader: &str,
        f: impl FnOnce(&mut PcscSession) -> Result<T>,
    ) -> Result<T> {
        let mine =
            find_held(&mut self.held.lock().unwrap(), reader).map(|h| Arc::clone(&h.session));
        match mine {
            Some(session) => f(&mut session.lock().unwrap()),
            None => f(&mut self.open(reader)?),
        }
    }

    /// A new connection to `reader`.  Refused while the calling thread
    /// holds the card: the new connection would wait for that thread's own
    /// lock.
    fn open(&self, reader: &str) -> Result<PcscSession> {
        if find_held(&mut self.held.lock().unwrap(), reader).is_some() {
            bail!("a second connection to the security key while holding it (bug)");
        }
        self.open_session(reader)
    }
}

fn find_held<'a>(held: &'a mut [Held], reader: &str) -> Option<&'a mut Held> {
    let me = std::thread::current().id();
    held.iter_mut()
        .find(|h| h.reader == reader && h.thread == me)
}

impl Default for HardwarePiv {
    fn default() -> Self {
        Self::new()
    }
}

impl PivBackend for HardwarePiv {
    fn exclusive(&self, reader: &str) -> Result<CardLock<'_>> {
        let release = {
            let reader = reader.to_owned();
            move || {
                let me = std::thread::current().id();
                let mut held = self.held.lock().unwrap();
                if let Some(i) = held
                    .iter()
                    .position(|h| h.reader == reader && h.thread == me)
                {
                    held[i].depth -= 1;
                    if held[i].depth == 0 {
                        // Closing the connection ends its transaction.
                        held.swap_remove(i);
                    }
                }
            }
        };
        if let Some(h) = find_held(&mut self.held.lock().unwrap(), reader) {
            h.depth += 1;
            return Ok(CardLock::new(release));
        }
        let session = self.open_session(reader)?;
        self.held.lock().unwrap().push(Held {
            reader: reader.to_owned(),
            thread: std::thread::current().id(),
            depth: 1,
            session: Arc::new(Mutex::new(session)),
        });
        Ok(CardLock::new(release))
    }

    fn list_readers(&self) -> Result<Vec<String>> {
        // Before the first PC/SC call, which starts pcscd (spec 0064 S1).
        let probed = self.recover_etokens();
        let readers = self.pcsc_readers()?;
        if !probed.is_empty() {
            let missing = super::recovery::not_listed(&probed, &readers);
            self.unavailable.lock().unwrap().extend(missing);
        }
        Ok(readers)
    }

    fn unavailable_etoken(&self) -> Option<super::EtokenUnavailable> {
        self.unavailable.lock().unwrap().first().map(|(_, e)| *e)
    }

    fn list_devices(&self) -> Result<Vec<DeviceInfo>> {
        use crate::runtime::{Busy, Unavailable};
        let readers = self.list_readers()?;
        let mut devices = Vec::new();
        let mut busy = Vec::new();
        for reader in &readers {
            match self.with_session(reader, |s| identify(s, reader)) {
                Ok(info) => devices.push(info),
                // No turn, or no runtime directory: nothing can be listed.
                Err(e)
                    if e.downcast_ref::<Busy>() == Some(&Busy::Turn)
                        || e.downcast_ref::<crate::cancel::Canceled>().is_some()
                        || e.downcast_ref::<Unavailable>().is_some() =>
                {
                    return Err(e);
                }
                // Another program in the way of this one: left out, and
                // said if the command then finds no security key.
                Err(e) if e.downcast_ref::<Busy>().is_some() => {
                    busy.push((reader.clone(), e.downcast_ref::<Busy>().unwrap().clone()));
                }
                // A reader holding no supported token is ignored, as before.
                Err(_) => {}
            }
        }
        *self.busy.lock().unwrap() = busy;
        Ok(devices)
    }

    fn device_at(&self, reader: &str) -> Result<Option<DeviceInfo>> {
        use crate::runtime::{Busy, Unavailable};
        match self.with_session(reader, |s| identify(s, reader)) {
            Ok(info) => Ok(Some(info)),
            Err(e)
                if e.downcast_ref::<Busy>().is_some()
                    || e.downcast_ref::<crate::cancel::Canceled>().is_some()
                    || e.downcast_ref::<Unavailable>().is_some() =>
            {
                Err(e)
            }
            // No card there, or none yb supports.
            Err(_) => Ok(None),
        }
    }

    fn busy_reader(&self) -> Option<crate::runtime::Busy> {
        self.busy.lock().unwrap().first().map(|(_, b)| b.clone())
    }

    fn save_fixture(&self, path: &std::path::Path) -> Result<()> {
        if let Some(state) = &self.virtual_etoken {
            let lock_up = self.virtual_etoken_lock_up();
            let yaml = state.lock().unwrap().to_yaml_with(lock_up.as_ref())?;
            std::fs::write(path, yaml).with_context(|| format!("writing fixture {path:?}"))?;
        }
        Ok(())
    }

    fn load_fixture(&self, path: &std::path::Path) -> Result<()> {
        if let Some(state) = &self.virtual_etoken {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("reading fixture {path:?}"))?;
            *state.lock().unwrap() = VirtualETokenState::from_yaml(&text)?;
            if let (Some(sim), Some(lock_up)) = (
                &self.sim_lock_up,
                super::virtual_etoken::lock_up_from_yaml(&text),
            ) {
                *sim.lock().unwrap() = lock_up;
            }
        }
        Ok(())
    }

    fn family(&self, reader: &str) -> DeviceFamily {
        if let Some(family) = self.families.lock().unwrap().get(reader) {
            return *family;
        }
        self.with_session(reader, |s| Ok(s.family))
            .unwrap_or_default()
    }

    fn read_public_key(&self, reader: &str, slot: u8) -> Result<p256::PublicKey> {
        match self.family(reader) {
            DeviceFamily::YubiKey => {
                let cert_der = self.read_certificate(reader, slot)?;
                crate::context::parse_ec_public_key_from_cert_der(&cert_der)
            }
            DeviceFamily::ETokenFusion => {
                let point = self.with_session(reader, |s| s.etoken_read_public_key(slot))?;
                p256::PublicKey::from_sec1_bytes(&point)
                    .with_context(|| format!("the key in slot 0x{slot:02x} is not an EC P-256 key"))
            }
        }
    }

    fn management_key_deactivated(&self, reader: &str) -> bool {
        match self.family(reader) {
            DeviceFamily::YubiKey => false,
            DeviceFamily::ETokenFusion => self
                .with_session(reader, |s| s.etoken_management_key_deactivated())
                .unwrap_or(false),
        }
    }

    fn credential_status(&self, reader: &str) -> CredentialStatus {
        match self.family(reader) {
            DeviceFamily::YubiKey => yubikey_credential_status(self, reader),
            DeviceFamily::ETokenFusion => self
                .with_session(reader, |s| s.etoken_credential_status())
                .unwrap_or_default(),
        }
    }

    fn protection_state(&self, reader: &str) -> ProtectionState {
        match self.family(reader) {
            DeviceFamily::YubiKey => super::default_protection_state(self, reader),
            DeviceFamily::ETokenFusion => self
                .with_session(reader, etoken_protection_state)
                .unwrap_or(ProtectionState {
                    mode: ProtectionMode::Invalid,
                    foreign_printed: false,
                }),
        }
    }

    fn memory(&self, reader: &str) -> Result<Option<MemoryReport>> {
        match self.family(reader) {
            DeviceFamily::YubiKey => Ok(None),
            DeviceFamily::ETokenFusion => self.with_session(reader, |s| {
                Ok(Some(MemoryReport {
                    free: s.admin_free_memory()?,
                }))
            }),
        }
    }

    fn read_object(&self, reader: &str, id: u32) -> Result<Vec<u8>> {
        self.with_session(reader, |session| session.get_data(id))
    }

    fn write_object(&self, reader: &str, id: u32, data: &[u8], management_key: &str) -> Result<()> {
        self.with_session(reader, |session| {
            session.authenticate_once(management_key)?;
            session.put_data(id, data)
        })
    }

    fn authenticate_management_key(&self, reader: &str, management_key: &str) -> Result<()> {
        self.with_session(reader, |session| {
            session.authenticate_management_key(management_key)
        })
    }

    fn verify_pin(&self, reader: &str, pin: &str) -> Result<()> {
        self.with_session(reader, |session| session.verify_pin(pin))
    }

    fn send_apdu(&self, reader: &str, apdu: &[u8]) -> Result<Vec<u8>> {
        self.with_session(reader, |session| {
            session.transmit_check(apdu, CardOp::Command)
        })
    }

    fn change_reference(&self, reader: &str, which: PinRef, old: &str, new: &str) -> Result<()> {
        self.with_session(reader, |session| match session.family {
            DeviceFamily::YubiKey => session.change_reference(which, old, new),
            DeviceFamily::ETokenFusion => session.etoken_change_reference(which, old, new),
        })
    }

    fn reset_piv(&self, reader: &str, credentials: &ResetCredentials) -> Result<()> {
        match self.family(reader) {
            DeviceFamily::YubiKey => {
                super::block_reference(|wrong| self.verify_pin(reader, wrong))?;
                super::block_reference(|wrong| {
                    self.change_reference(reader, PinRef::Puk, wrong, wrong)
                })?;
                self.reset_blocked_piv(reader)
            }
            // Never by blocking: an eToken's PUK only Thales can unblock
            // (spec 0054 S7).
            DeviceFamily::ETokenFusion => {
                let (Some(key), Some(puk)) = (&credentials.management_key, &credentials.puk) else {
                    bail!("resetting an eToken needs its management key and its PUK");
                };
                let store = DeviceFamily::ETokenFusion.profile().store;
                let note = self.with_session(reader, |s| s.etoken_reset(key, puk, &store))?;
                if let Some(note) = note {
                    eprintln!("yb: note: {note}");
                }
                Ok(())
            }
        }
    }

    fn reset_blocked_piv(&self, reader: &str) -> Result<()> {
        if self.family(reader) != DeviceFamily::YubiKey {
            bail!("this device has no RESET command");
        }
        self.with_session(reader, |session| {
            session.transmit_check(&[0x00, 0xFB, 0x00, 0x00], CardOp::ResetPiv)?;
            Ok(())
        })
    }

    fn ecdh(
        &self,
        reader: &str,
        slot: u8,
        peer_point: &[u8],
        pin: Option<&str>,
    ) -> Result<Vec<u8>> {
        self.with_session(reader, |session| {
            if let Some(p) = pin {
                session.verify_pin(p)?;
            }
            session.general_authenticate_ecdh(slot, peer_point)
        })
    }

    fn ecdsa_sign(
        &self,
        reader: &str,
        slot: u8,
        digest: &[u8],
        pin: Option<&str>,
    ) -> Result<[u8; 64]> {
        self.with_session(reader, |session| {
            if let Some(p) = pin {
                session.verify_pin(p)?;
            }
            session.general_authenticate_sign_raw(slot, digest)
        })
    }

    fn object_size(&self, reader: &str, id: u32) -> Result<Option<usize>> {
        self.with_session(reader, |session| session.try_get_data_size(id))
    }

    fn read_certificate(&self, reader: &str, slot: u8) -> Result<Vec<u8>> {
        let object_id = slot_to_object_id(slot)?;
        let raw = self.with_session(reader, |session| {
            session.get_data_as(object_id, CardOp::ReadCertificate(slot))
        })?;
        // Cert TLV: 53 <len> [ 70 <len> <DER cert> 71 01 00 FE 00 ]
        // get_data already stripped the outer 53 wrapper.
        // Now parse the inner TLV for tag 0x70.
        let inner = crate::auxiliaries::parse_tlv_flat(&raw);
        inner
            .get(&0x70)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("cert object for slot 0x{slot:02x}: missing tag 0x70"))
    }

    fn generate_key(
        &self,
        reader: &str,
        slot: u8,
        management_key: Option<&str>,
    ) -> Result<Vec<u8>> {
        self.with_session(reader, |session| {
            if let Some(key) = management_key {
                session.authenticate_management_key(key)?;
            }
            session.generate_key(slot)
        })
    }

    fn read_printed_object_with_pin(&self, reader: &str, pin: &str) -> Result<Vec<u8>> {
        use crate::auxiliaries::OBJ_PRINTED;
        self.with_session(reader, |session| {
            session.verify_pin(pin)?;
            session.get_data(OBJ_PRINTED)
        })
    }

    fn management_key_algorithm(&self, reader: &str) -> Result<MgmtAlgo> {
        self.with_session(reader, |session| session.management_key_algorithm())
    }

    fn set_management_key(
        &self,
        reader: &str,
        old_key_hex: &str,
        new_key_hex: &str,
        algo: MgmtAlgo,
    ) -> Result<()> {
        let new_bytes = zeroize::Zeroizing::new(
            hex::decode(new_key_hex).context("decoding new management key")?,
        );
        algo.check_key_len(&new_bytes)?;
        self.with_session(reader, |session| {
            if session.family == DeviceFamily::ETokenFusion {
                // Same algorithm and length only, checked before any
                // authentication or write: another one would deactivate
                // the key for good (spec 0060 S6).
                super::family::etoken::check_same_management_key_algorithm(
                    session.management_key_algorithm()?,
                    algo,
                    new_bytes.len(),
                )?;
                session.authenticate_management_key(old_key_hex)?;
                session.etoken_set_management_key(algo, &new_bytes)?;
                session.forget_authentication();
                return Ok(());
            }
            session.authenticate_management_key(old_key_hex)?;
            session.yubikey_set_management_key(algo, &new_bytes)?;
            session.set_cached_management_key_algorithm(algo);
            // Authenticated with the old key, which no longer is the card's.
            session.forget_authentication();
            Ok(())
        })
    }

    fn generate_certificate(
        &self,
        reader: &str,
        slot: u8,
        subject: &str,
        management_key: &str,
        pin: Option<&str>,
    ) -> Result<Vec<u8>> {
        use sha2::{Digest, Sha256};

        // ---- Step 1: authenticate, generate key ----
        let mut session = self.open(reader)?;
        session.authenticate_management_key(management_key)?;
        let mgmt_key_owned = management_key.to_owned();
        let pubkey_point = session.generate_key(slot)?;
        drop(session);

        // ---- Step 2: self-signed certificate, signed by the device ----
        let reader_owned = reader.to_owned();
        let mut sign_session = self.open(&reader_owned)?;
        if let Some(p) = pin {
            sign_session.verify_pin(p)?;
        }
        let cert_der = super::certificate::self_signed_p256(subject, &pubkey_point, |tbs| {
            sign_session.general_authenticate_sign(slot, &Sha256::digest(tbs))
        })?;
        drop(sign_session); // released before opening write_session

        // ---- Step 3: import certificate ----
        let object_id = slot_to_object_id(slot)?;
        let mut write_session = self.open(&reader_owned)?;
        write_session.authenticate_management_key(&mgmt_key_owned)?;
        // Cert TLV: 53 <len> [ 70 <len> <DER> 71 01 00 FE 00 ]
        let mut inner = tlv::encode_tlv(0x70, &cert_der);
        inner.extend_from_slice(&[0x71, 0x01, 0x00, 0xFE, 0x00]);
        write_session.put_data(object_id, &inner)?;

        Ok(cert_der)
    }

    fn start_flash(&self, reader: &str, on_ms: u64, off_ms: u64) -> Box<dyn FlashHandle> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let reader_owned = reader.to_owned();
        if self.virtual_etoken.is_some() {
            return Box::new(super::NoopFlash);
        }
        if self.family(reader) == DeviceFamily::ETokenFusion {
            let thread = std::thread::Builder::new()
                .name("yb-flash".to_owned())
                .spawn(move || etoken_flash_loop(&reader_owned, &stop_clone))
                .ok();
            return Box::new(HardwareFlash { stop, thread });
        }

        let thread = std::thread::Builder::new()
            .name("yb-flash".to_owned())
            .spawn(move || {
                flash_loop(&reader_owned, on_ms, off_ms, &stop_clone);
            })
            .ok();

        Box::new(HardwareFlash { stop, thread })
    }
}

// ---------------------------------------------------------------------------
// Family detection and identity (spec 0054 S13.2)
// ---------------------------------------------------------------------------

/// The family of the token on `session`: a YubiKey answers GET SERIAL; an
/// eToken Fusion's admin applet answers on channel 1.  Only SELECT and GET
/// DATA-class commands, no try spent, nothing written (S1).  A card's
/// refusal rules a family out; a PC/SC error (the card reset by another
/// program's connection as it closed) is returned as it is, not taken for
/// an unsupported token.
fn detect_family(session: &mut PcscSession) -> Result<DeviceFamily> {
    match session.transmit_raw(&[0x00, 0xF8, 0x00, 0x00, 0x00]) {
        Ok(resp) if matches!(resp.as_slice(), [_, _, _, _, 0x90, 0x00]) => {
            return Ok(DeviceFamily::YubiKey)
        }
        Ok(_) => {}
        Err(e) => return Err(e),
    }
    match session.admin_version() {
        Ok(_) => return Ok(DeviceFamily::ETokenFusion),
        Err(e) if is_pcsc_error(&e) => return Err(e),
        Err(_) => session.admin_selected = false,
    }
    bail!("not a supported security key")
}

/// Whether `e` comes from PC/SC rather than from the card's answer.
fn is_pcsc_error(e: &anyhow::Error) -> bool {
    matches!(e.downcast_ref::<CardError>(), Some(CardError::Pcsc { .. }))
}

/// The device on `session`, as listed.
fn identify(session: &mut PcscSession, reader: &str) -> Result<DeviceInfo> {
    match session.family {
        DeviceFamily::YubiKey => {
            let serial = session
                .yubikey_serial()
                .ok_or_else(|| anyhow::anyhow!("GET SERIAL failed"))?;
            let version = session
                .yubikey_version()
                .unwrap_or_else(|| "unknown".to_owned());
            Ok(DeviceInfo::yubikey(serial, version, reader))
        }
        DeviceFamily::ETokenFusion => {
            let version = session.admin_version()?;
            let usb_serial = usb_serial_from_reader(reader);
            let text = |session: &mut PcscSession, id| {
                session.get_data(id).ok().and_then(|raw| printable(&raw))
            };
            // The serial printed on the token; else the USB serial (S10).
            let serial = text(session, ETOKEN_SERIAL)
                .or_else(|| usb_serial.clone())
                .ok_or_else(|| anyhow::anyhow!("an eToken without a serial"))?;
            Ok(DeviceInfo {
                family: DeviceFamily::ETokenFusion,
                serial,
                version,
                reader: reader.to_owned(),
                usb_serial,
                label: session
                    .get_data(ETOKEN_LABEL)
                    .ok()
                    .and_then(|raw| etoken_label(&raw)),
            })
        }
    }
}

/// The eToken's printed serial (ASCII, e.g. "433RFL61") and label.
const ETOKEN_SERIAL: u32 = 0x5F_FF13;
const ETOKEN_LABEL: u32 = 0x5F_FF12;

/// The label of an eToken, from its `5FFF12` record: a header, then
/// entries `80 00 11 <id> <len> <text>` (entry 01: the product name, 02:
/// the part number; tested on both tokens), e.g. "eToken Fusion NFC PIV
/// (FUSANPIV40F21)".
fn etoken_label(raw: &[u8]) -> Option<String> {
    let mut entries = std::collections::BTreeMap::new();
    let mut i = 0;
    while i + 5 <= raw.len() {
        if raw[i..i + 3] == [0x80, 0x00, 0x11] {
            let (id, len) = (raw[i + 3], usize::from(raw[i + 4]));
            if let Some(value) = raw.get(i + 5..i + 5 + len) {
                entries.insert(id, printable(value));
                i += 5 + len;
                continue;
            }
        }
        i += 1;
    }
    let name = entries.get(&0x01).cloned().flatten()?;
    Some(match entries.get(&0x02).cloned().flatten() {
        Some(part) => format!("{name} ({part})"),
        None => name,
    })
}

/// `raw` as text, if it is non-empty printable ASCII.
fn printable(raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?.trim_end_matches('\0').trim();
    (!text.is_empty() && text.chars().all(|c| c.is_ascii_graphic() || c == ' '))
        .then(|| text.to_owned())
}

/// The USB serial in a reader name such as "SafeNet eToken Fusion
/// (130017000BH0S 37K) 00 00": what is between the parentheses (S3).
pub(crate) fn usb_serial_from_reader(reader: &str) -> Option<String> {
    let start = reader.find('(')? + 1;
    let end = start + reader[start..].find(')')?;
    let serial = reader[start..end].trim();
    (!serial.is_empty()).then(|| serial.to_owned())
}

/// An eToken's protection, from PRINTED's metadata (internal tag
/// `FFF309`), which needs neither PIN nor management key (spec 0054 S6):
/// empty → not protected; holding a management-key record's size for the
/// key's algorithm (`4 + n` or `6 + 2n` bytes) → protected, confirmed when
/// the key is read; anything else → written by another tool.
fn etoken_protection_state(session: &mut PcscSession) -> Result<ProtectionState> {
    let md = session.admin_metadata(0xFF_F309)?;
    let n = session.management_key_algorithm()?.key_len() as u32;
    let (mode, foreign_printed) = match (md.state(), md.last_size) {
        (Some(session::ObjectState::Empty), _) => (ProtectionMode::None, false),
        (Some(session::ObjectState::Present), Some(size)) if size == 4 + n || size == 6 + 2 * n => {
            (ProtectionMode::Standard, false)
        }
        _ => (ProtectionMode::None, true),
    };
    Ok(ProtectionState {
        mode,
        foreign_printed,
    })
}

/// A YubiKey's credential status (GET METADATA).
fn yubikey_credential_status(piv: &HardwarePiv, reader: &str) -> CredentialStatus {
    super::metadata_credential_status(&|apdu| piv.send_apdu(reader, apdu).ok())
}

// ---------------------------------------------------------------------------
// HardwareFlash — flash handle for real YubiKey
// ---------------------------------------------------------------------------

pub struct HardwareFlash {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl FlashHandle for HardwareFlash {}

/// Stopping waits for the flash thread: a YubiKey's holds the key
/// exclusively, and whoever connects next would otherwise get
/// `SCARD_E_SHARING_VIOLATION`.  The loops check the flag every 10 ms.
impl Drop for HardwareFlash {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Background loop: blink the LED on the YubiKey.
///
/// ## How the LED is controlled
///
/// The YubiKey has no dedicated "blink" command.  The LED lights when the card
/// processes an APDU and goes dark when power is removed.  Specifically:
///
/// - `SCardConnect` powers the card up (brief transient flash).
/// - `SELECT PIV` (00 A4 04 00 05 A0 00 00 03 08) lights the LED while the
///   card is processing — the LED stays on as long as the connection is open.
/// - `SCardDisconnect(SCARD_UNPOWER_CARD)` cuts power immediately → LED off.
/// - Keeping the connection open indefinitely leaves the LED continuously lit.
///
/// ## Cycle structure
///
/// To produce a clean blink the loop reconnects on every cycle:
///
/// ```text
/// connect (power-up transient)
/// loop:
///   SELECT_PIV → LED on
///   sleep on_ms
///   disconnect(UnpowerCard) → LED off
///   sleep off_ms
///   connect (power-up transient, absorbed into next on-period)
/// ```
///
/// The power-up transient on `connect` is brief and indistinguishable from the
/// intentional flash because it is immediately followed by SELECT_PIV.
///
/// ## Known residual noise
///
/// A faint off/on dip (~50 ms) occurs every ~3 seconds regardless of timing.
/// This is intrinsic YubiKey firmware behavior (observed on YubiKey 5 series):
/// the device performs a periodic internal housekeeping operation that briefly
/// interrupts LED state.  It cannot be suppressed from the host side; we accept
/// it as an unavoidable artifact.
///
/// Any PC/SC error (card removed, USB glitch) silently terminates the loop.
/// The thread never panics the process.
fn flash_loop(reader: &str, on_ms: u64, off_ms: u64, stop: &AtomicBool) {
    let ctx = match pcsc::Context::establish(pcsc::Scope::User) {
        Ok(c) => c,
        Err(_) => return,
    };
    let reader_cstr = match std::ffi::CString::new(reader) {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut buf = vec![0u8; pcsc::MAX_BUFFER_SIZE_EXTENDED];

    // Sleep helpers: check stop flag every 10 ms for responsiveness.
    let on_ticks = (on_ms / 10).max(1);
    let off_ticks = (off_ms / 10).max(1);

    loop {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        // One blink per turn (spec 0066 S3.9.2): skipped while another
        // program has it.
        let turn = match crate::runtime::turn::door_now() {
            Ok(Some(turn)) => turn,
            Ok(None) => {
                for _ in 0..(on_ticks + off_ticks) {
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                continue;
            }
            Err(_) => return,
        };
        // Exclusive mode, so UnpowerCard takes effect immediately with no
        // other holders keeping the card powered.
        let card = match ctx.connect(
            &reader_cstr,
            pcsc::ShareMode::Exclusive,
            pcsc::Protocols::ANY,
        ) {
            Ok(c) => c,
            Err(_) => return,
        };
        // SELECT PIV → LED on.
        if card.transmit(SELECT_PIV, &mut buf).is_err() {
            return;
        }
        // Hold on-period — check stop flag every 10 ms.
        for _ in 0..on_ticks {
            if stop.load(Ordering::Relaxed) {
                // Unpower immediately so the LED goes dark without delay.
                let _ = card.disconnect(pcsc::Disposition::UnpowerCard);
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        // UnpowerCard → LED off immediately.
        if card.disconnect(pcsc::Disposition::UnpowerCard).is_err() {
            return;
        }
        drop(turn);
        // Off-period — check stop flag every 10 ms.
        for _ in 0..off_ticks {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}

/// Blink an eToken's connector LED (spec 0054 S9): its LED flickers with
/// PIV traffic, so a GET DATA on an empty object every 250 ms makes it
/// blink (tested; it reads better than faster).  Each read on its own
/// shared connection, with a transaction, and the card left as it is: SAC
/// may hold the token too (S2b).  Any error ends the loop.
fn etoken_flash_loop(reader: &str, stop: &AtomicBool) {
    const GET_EMPTY: [u8; 11] = [
        0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xFF, 0x33, 0x00,
    ];
    loop {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        // One blink per turn, skipped while another program has it (spec
        // 0066 S3.9.2).
        use crate::runtime::turn::{with_wait, Busy, Wait};
        match with_wait(Wait::Never, None, || PcscSession::open(reader)) {
            Ok(mut session) => {
                let _ = session.transmit_raw(&GET_EMPTY);
            }
            // The turn or the card taken: no blink this time.
            Err(e) if e.downcast_ref::<Busy>().is_some() => {}
            Err(_) => return,
        }
        for _ in 0..25 {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}

// ---------------------------------------------------------------------------
// PIV slot → object ID mapping
// ---------------------------------------------------------------------------

/// Map a PIV slot byte to its data object ID (NIST SP 800-73-4 Table 3).
pub fn slot_to_object_id(slot: u8) -> Result<u32> {
    match slot {
        0x9a => Ok(0x5F_C105),
        0x9c => Ok(0x5F_C10A),
        0x9d => Ok(0x5F_C10B),
        0x9e => Ok(0x5F_C101),
        0x82 => Ok(0x5F_C10D),
        0x83 => Ok(0x5F_C10E),
        0x84 => Ok(0x5F_C10F),
        0x85 => Ok(0x5F_C110),
        0x86 => Ok(0x5F_C111),
        0x87 => Ok(0x5F_C112),
        0x88 => Ok(0x5F_C113),
        0x89 => Ok(0x5F_C114),
        0x8a => Ok(0x5F_C115),
        0x8b => Ok(0x5F_C116),
        0x8c => Ok(0x5F_C117),
        0x8d => Ok(0x5F_C118),
        0x8e => Ok(0x5F_C119),
        0x8f => Ok(0x5F_C11A),
        0x90 => Ok(0x5F_C11B),
        0x91 => Ok(0x5F_C11C),
        0x92 => Ok(0x5F_C11D),
        0x93 => Ok(0x5F_C11E),
        0x94 => Ok(0x5F_C11F),
        0x95 => Ok(0x5F_C120),
        _ => bail!("unsupported PIV slot 0x{slot:02x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A card that gives the scripted answers in turn, then refuses every
    /// command (`6D00`).
    struct Scripted(std::collections::VecDeque<Result<Vec<u8>>>);

    impl session::CardTransport for Scripted {
        fn transmit(&mut self, _apdu: &[u8]) -> Result<Vec<u8>> {
            self.0.pop_front().unwrap_or_else(|| Ok(vec![0x6D, 0x00]))
        }
        fn close(&mut self, _reset: bool) {}
    }

    /// A session whose SELECT PIV succeeds, then `answers`.
    fn scripted(answers: Vec<Result<Vec<u8>>>) -> PcscSession {
        let mut script: std::collections::VecDeque<_> = answers.into();
        script.push_front(Ok(vec![0x90, 0x00]));
        PcscSession::with_transport(Box::new(Scripted(script))).unwrap()
    }

    fn reset_card() -> Result<Vec<u8>> {
        Err(CardError::Pcsc {
            op: PcscOp::Transmit,
            code: crate::errors::PcscCode::ResetCard,
        }
        .into())
    }

    #[test]
    fn a_yubikey_answers_get_serial() {
        let mut session = scripted(vec![Ok(vec![0, 0, 0, 1, 0x90, 0x00])]);
        assert_eq!(detect_family(&mut session).unwrap(), DeviceFamily::YubiKey);
    }

    /// The card reset by another connection as detection starts: a reset,
    /// which `open_session` retries, not an unsupported token.
    #[test]
    fn a_reset_during_detection_is_not_an_unsupported_token() {
        let e = detect_family(&mut scripted(vec![reset_card()])).unwrap_err();
        assert!(session::is_reset(&e), "{e:#}");

        // On the eToken's path too.
        let e = detect_family(&mut scripted(vec![Ok(vec![0x6D, 0x00]), reset_card()])).unwrap_err();
        assert!(session::is_reset(&e), "{e:#}");
    }

    #[test]
    fn a_token_that_refuses_both_is_unsupported() {
        let e = detect_family(&mut scripted(vec![])).unwrap_err();
        assert_eq!(e.to_string(), "not a supported security key");
    }

    #[test]
    fn usb_serial_from_the_reader_name() {
        assert_eq!(
            usb_serial_from_reader("SafeNet eToken Fusion (130017000BH0S 37K) 00 00").as_deref(),
            Some("130017000BH0S 37K")
        );
        assert_eq!(
            usb_serial_from_reader("Yubico YubiKey OTP+FIDO+CCID 00 00"),
            None
        );
    }

    /// The USB-A token's `5FFF12`, as read (2026-12-19).
    #[test]
    fn etoken_label_record() {
        let raw = hex::decode(
            "FFFF00060400 01AF7880 001101 15 65546F6B656E20467573696F6E204E4643205049 56\
             800011020D 46555341 4E504956 34304632 31 8000115904 47333232"
                .split_whitespace()
                .collect::<String>(),
        )
        .unwrap();
        assert_eq!(
            etoken_label(&raw).as_deref(),
            Some("eToken Fusion NFC PIV (FUSANPIV40F21)")
        );
        assert_eq!(etoken_label(b"garbage"), None);
    }
}
