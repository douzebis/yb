// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! The YubiKey's commands (spec 0054 S13.3): what the PC/SC session sends
//! on a YubiKey where it sends the eToken's on an eToken ([`etoken`]):
//! Yubico's GET METADATA, the witness flow for the management key, SET
//! MANAGEMENT KEY (`INS FF`), key generation, GET SERIAL and GET VERSION.
//!
//! [`etoken`]: super::etoken

use crate::errors::{CardError, CardOp};
use crate::piv::mgmt::{parse_mgmt_metadata, MgmtAlgo, GET_METADATA_MGMT};
use crate::piv::session::{tlv_get, PcscSession};
use crate::piv::tlv::{crypto_ecb, encode_length, encode_tlv, parse_gen_key_response, EcbDir};
use anyhow::Result;
use std::sync::Once;
use subtle::ConstantTimeEq;

/// The touch-policy warning is printed at most once per process, however
/// many sessions authenticate.
static TOUCH_WARNING: Once = Once::new();

impl PcscSession {
    /// The management key's algorithm, from GET METADATA (slot 9B).
    /// Firmware without GET METADATA (< 5.3, SW=6D00) only supports 3DES
    /// management keys, so 3DES is assumed.
    pub(crate) fn yubikey_management_key_algorithm(&mut self) -> Result<MgmtAlgo> {
        let op = CardOp::GetMetadata(0x9B);
        let resp = self.transmit_raw(&GET_METADATA_MGMT)?;
        let n = resp.len();
        if n < 2 {
            return Err(CardError::protocol(op, "response too short").into());
        }
        let algo = match (resp[n - 2], resp[n - 1]) {
            (0x90, 0x00) => {
                let md = parse_mgmt_metadata(&resp[..n - 2])?;
                if md.touch_required() {
                    TOUCH_WARNING.call_once(|| {
                        eprintln!(
                            "Warning: this YubiKey's management key requires touch; \
                             touch the key when it blinks during write operations."
                        );
                    });
                }
                md.algo
            }
            (0x6D, 0x00) => MgmtAlgo::Tdes,
            (s1, s2) => return Err(self.status_error(op, s1, s2).into()),
        };
        Ok(algo)
    }

    /// Authenticate the management key with the witness flow (3-pass
    /// mutual authentication, tag `80`).
    pub(crate) fn yubikey_authenticate(&mut self, algo: MgmtAlgo, key_bytes: &[u8]) -> Result<()> {
        let p1 = algo.id();
        let block_size = algo.block_size();

        // Step 1: request witness (card encrypts a challenge).
        let step1 = [0x00, 0x87, p1, 0x9B, 0x04, 0x7C, 0x02, 0x80, 0x00];
        let resp1 = self.transmit_check(&step1, CardOp::MgmtAuth)?;

        // Parse: 7C <len> 80 <len> <witness>
        let outer = tlv_get(&resp1, 0x7C, "MGMT AUTH step1")?;
        let witness_enc = tlv_get(&outer, 0x80, "MGMT AUTH step1")?;

        // Step 2: decrypt witness, generate our own challenge, send both.
        let witness_dec = crypto_ecb(algo, key_bytes, &witness_enc, EcbDir::Decrypt)?;
        let challenge: Vec<u8> = (0..block_size).map(|_| rand::random::<u8>()).collect();

        // Build data: 7C <len> [ 80 <len> <decrypted-witness> 81 <len> <challenge> ]
        let mut inner2 = encode_tlv(0x80, &witness_dec);
        inner2.extend(encode_tlv(0x81, &challenge));
        let outer2 = encode_tlv(0x7C, &inner2);

        let mut step2 = vec![0x00, 0x87, p1, 0x9B];
        step2.extend(encode_length(outer2.len()));
        step2.extend(&outer2);

        let resp2 = self.transmit_check(&step2, CardOp::MgmtAuth)?;

        // Step 3: verify the card encrypted our challenge correctly.
        let outer_r = tlv_get(&resp2, 0x7C, "MGMT AUTH step2")?;
        let challenge_resp = tlv_get(&outer_r, 0x82, "MGMT AUTH step2")?;

        let challenge_enc = crypto_ecb(algo, key_bytes, &challenge, EcbDir::Encrypt)?;
        if challenge_enc.ct_eq(&challenge_resp).unwrap_u8() == 0 {
            return Err(CardError::protocol(CardOp::MgmtAuth, "card response mismatch").into());
        }

        Ok(())
    }

    /// SET MANAGEMENT KEY (`INS FF`, P1 P2 `FF FF`: no touch): algorithm,
    /// tag `9B`, the key.  The caller authenticated with the current key.
    pub(crate) fn yubikey_set_management_key(&mut self, algo: MgmtAlgo, key: &[u8]) -> Result<()> {
        let mut apdu = vec![
            0x00,
            0xFF,
            0xFF,
            0xFF,
            (3 + key.len()) as u8,
            algo.id(),
            0x9B,
            key.len() as u8,
        ];
        apdu.extend_from_slice(key);
        self.transmit_check(&apdu, CardOp::SetMgmtKey)?;
        Ok(())
    }

    /// GENERATE ASYMMETRIC KEY, EC P-256 (`AC 03 80 01 11`); the caller
    /// authenticated with the management key.
    pub(crate) fn yubikey_generate_key(&mut self, slot: u8) -> Result<Vec<u8>> {
        let apdu = [
            0x00, 0x47, 0x00, slot, 0x05, 0xAC, 0x03, 0x80, 0x01, 0x11, 0x00,
        ];
        let resp = self.transmit_check(&apdu, CardOp::GenerateKey(slot))?;
        parse_gen_key_response(&resp)
    }

    /// GET SERIAL (Yubico, `00 F8`).
    pub(crate) fn yubikey_serial(&mut self) -> Option<u32> {
        let resp = self.transmit_raw(&[0x00, 0xF8, 0x00, 0x00, 0x00]).ok()?;
        match resp.as_slice() {
            [a, b, c, d, 0x90, 0x00] => Some(u32::from_be_bytes([*a, *b, *c, *d])),
            _ => None,
        }
    }

    /// GET VERSION (Yubico, `00 FD`).
    pub(crate) fn yubikey_version(&mut self) -> Option<String> {
        let resp = self.transmit_raw(&[0x00, 0xFD, 0x00, 0x00, 0x00]).ok()?;
        match resp.as_slice() {
            [a, b, c, 0x90, 0x00] => Some(format!("{a}.{b}.{c}")),
            _ => None,
        }
    }
}
