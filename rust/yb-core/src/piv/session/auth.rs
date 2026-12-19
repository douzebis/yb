// SPDX-FileCopyrightText: 2025 - 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! PIN verification and management-key authentication.

use super::transport::PcscSession;
use crate::errors::CardOp;
use crate::piv::mgmt::MgmtAlgo;
use crate::piv::{DeviceFamily, PinRef};
use anyhow::{bail, Context, Result};

/// A PIN or PUK padded to 8 bytes with 0xFF, as PIV requires.
fn pad_pin(value: &str, which: PinRef) -> Result<[u8; 8]> {
    let bytes = value.as_bytes();
    if bytes.len() > 8 {
        bail!("{which} too long (max 8 bytes)");
    }
    let mut padded = [0xFFu8; 8];
    padded[..bytes.len()].copy_from_slice(bytes);
    Ok(padded)
}

impl PcscSession {
    /// VERIFY PIN (P2=0x80 = user PIN reference).
    /// YubiKey PIV requires the PIN padded to 8 bytes with 0xFF.
    pub(crate) fn verify_pin(&mut self, pin: &str) -> Result<()> {
        let mut apdu = vec![0x00, 0x20, 0x00, 0x80, 0x08];
        apdu.extend_from_slice(&pad_pin(pin, PinRef::Pin)?);
        self.transmit_check(&apdu, CardOp::VerifyPin)?;
        Ok(())
    }

    /// CHANGE REFERENCE DATA for the PIN or the PUK: old and new value,
    /// each padded to 8 bytes with 0xFF.
    pub(crate) fn change_reference(&mut self, which: PinRef, old: &str, new: &str) -> Result<()> {
        let op = match which {
            PinRef::Pin => CardOp::ChangePin,
            PinRef::Puk => CardOp::ChangePuk,
        };
        let mut apdu = vec![0x00, 0x24, 0x00, which.reference(), 0x10];
        apdu.extend_from_slice(&pad_pin(old, which)?);
        apdu.extend_from_slice(&pad_pin(new, which)?);
        self.transmit_check(&apdu, op)?;
        Ok(())
    }

    /// Return the algorithm of the card's management key.
    ///
    /// Sends GET METADATA (slot 9B) on first use and caches the result for
    /// the rest of the session.  Firmware without GET METADATA (< 5.3,
    /// SW=6D00) only supports 3DES management keys, so 3DES is assumed.
    pub(crate) fn management_key_algorithm(&mut self) -> Result<MgmtAlgo> {
        if let Some(algo) = self.mgmt_algo {
            return Ok(algo);
        }
        let algo = match self.family {
            DeviceFamily::YubiKey => self.yubikey_management_key_algorithm()?,
            DeviceFamily::ETokenFusion => self.etoken_management_key_algorithm()?,
        };
        self.mgmt_algo = Some(algo);
        Ok(algo)
    }

    /// Record the algorithm of a management key just installed with
    /// SET MANAGEMENT KEY, keeping the session cache accurate.
    pub(crate) fn set_cached_management_key_algorithm(&mut self, algo: MgmtAlgo) {
        self.mgmt_algo = Some(algo);
    }

    /// Authenticate the management key using GENERAL AUTHENTICATE (3-pass
    /// mutual auth), with the algorithm reported by the card.
    pub(crate) fn authenticate_management_key(&mut self, key_hex: &str) -> Result<()> {
        self.authenticated = None;
        let key_bytes =
            zeroize::Zeroizing::new(hex::decode(key_hex).context("decoding management key")?);
        let algo = self.management_key_algorithm()?;
        algo.check_key_len(&key_bytes)?;
        match self.family {
            DeviceFamily::YubiKey => self.yubikey_authenticate(algo, &key_bytes)?,
            DeviceFamily::ETokenFusion => self.etoken_authenticate(algo, &key_bytes)?,
        }
        self.authenticated = Some(zeroize::Zeroizing::new(key_hex.to_owned()));
        Ok(())
    }

    /// Forget the key this session authenticated with (it was replaced).
    pub(crate) fn forget_authentication(&mut self) {
        self.authenticated = None;
    }

    /// Authenticate with `key_hex`, unless this session already did with
    /// that key: the writes of one locked sequence authenticate once.
    pub(crate) fn authenticate_once(&mut self, key_hex: &str) -> Result<()> {
        if self.authenticated.as_deref().map(String::as_str) == Some(key_hex) {
            return Ok(());
        }
        self.authenticate_management_key(key_hex)
    }
}
