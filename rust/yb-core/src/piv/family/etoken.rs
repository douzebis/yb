// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! The Thales eToken Fusion's commands (spec 0054 S13.3): what the PC/SC
//! session sends on an eToken where it sends Yubico's commands on a
//! YubiKey.  The admin applet's commands are in `piv/session/admin.rs`.
//!
//! Every command and reply format here was tested on the stock token
//! (spec 0054, "What we know about the eToken Fusion").

use crate::errors::{CardError, CardOp, YbError};
use crate::piv::session::{PcscSession, TAG_MGMT, TAG_PIN, TAG_PUK};
use crate::piv::status::{Credential, CredentialStatus};
use crate::piv::tlv::{crypto_ecb, encode_tlv, parse_gen_key_response, EcbDir};
use crate::piv::MgmtAlgo;
use anyhow::{Context, Result};
use std::sync::atomic::{AtomicBool, Ordering};

// ---------------------------------------------------------------------------
// The management key's guard (spec 0054 S4)
// ---------------------------------------------------------------------------

/// yb doesn't try the management key with this many tries left or fewer
/// (as for the FIDO2 PIN, invariant 0017): 16 failures block it for good.
pub const MANAGEMENT_KEY_LOW_TRIES: u8 = 3;

static ALLOW_LOW_TRIES: AtomicBool = AtomicBool::new(false);

/// `--allow-low-management-key-attempts`: try the management key even with
/// few tries left (a user who knows the right key: a success resets the
/// counter).  Process-wide, so that no path authenticates around the
/// guard.
pub fn set_allow_low_management_key_attempts(allow: bool) {
    ALLOW_LOW_TRIES.store(allow, Ordering::Relaxed);
}

fn low_tries_allowed() -> bool {
    ALLOW_LOW_TRIES.load(Ordering::Relaxed)
}

/// What the guard refuses: the management key with `left` tries left.
pub fn low_tries_error(left: u8) -> anyhow::Error {
    YbError::new(format!(
        "the management key has only {left} tries left: yb won't try it"
    ))
    .why("16 failures block an eToken's management key for good (only Thales can recover it)")
    .fix("if you are sure of the key, pass --allow-low-management-key-attempts; a success resets the counter")
    .into()
}

// ---------------------------------------------------------------------------
// The management key's algorithm and life cycle (spec 0060 S6)
// ---------------------------------------------------------------------------

/// What yb says of a deactivated management key, in `yb fsck` and when a
/// command needs the key.
pub const MANAGEMENT_KEY_DEACTIVATED: &str =
    "deactivated (unusable): only the issuer can reinitialize it";

/// The error of a command that needs a deactivated management key: it
/// stops before any authentication (spec 0060 S6).
pub fn deactivated_error() -> anyhow::Error {
    YbError::new(format!("the management key is {MANAGEMENT_KEY_DEACTIVATED}"))
        .why(
            "a refused key write deactivated the eToken's management key container; every \
             authentication is now refused",
        )
        .fix("only an issuer reinitialization (Thales) can restore the token's PIV administration")
        .into()
}

/// Refuse a new management key whose algorithm or length differs from
/// the eToken's current one, before anything is sent: the token refuses
/// such a write and deactivates its key for good (spec 0060 S6, tested on
/// 433RFL61, 2026-12-21).
pub fn check_same_management_key_algorithm(
    current: MgmtAlgo,
    new: MgmtAlgo,
    new_len: usize,
) -> Result<()> {
    if current != new || new_len != current.key_len() {
        return Err(YbError::new(format!(
            "an eToken keeps its management key's algorithm and length ({}, {} bytes): yb              won't write a {}-byte {} key",
            current.name(),
            current.key_len(),
            new_len,
            new.name()
        ))
        .why("the token refuses such a write and deactivates its management key for good")
        .fix(format!(
            "use a {} key ({} characters or {} hex digits), or a random one",
            current.name(),
            current.key_len(),
            2 * current.key_len()
        ))
        .into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Key slots and key containers
// ---------------------------------------------------------------------------

/// The key container (internal tag) of a PIV key slot: `FF900A`, `FF900C`,
/// `FF900D`, `FF900E`, and `FF9010`–`FF9023` for retired slots 82–95.
pub fn key_container(slot: u8) -> Option<u32> {
    match slot {
        0x9A => Some(0xFF_900A),
        0x9C => Some(0xFF_900C),
        0x9D => Some(0xFF_900D),
        0x9E => Some(0xFF_900E),
        0x82..=0x95 => Some(0xFF_9010 + u32::from(slot - 0x82)),
        _ => None,
    }
}

/// Every PIV key slot's container: what a reset deletes (spec 0054 S7),
/// and nothing else (`FF9004`, `FF840B`, `FF840E` are not key slots).
pub fn is_piv_key_container(tag: u32) -> bool {
    matches!(
        tag,
        0xFF_900A | 0xFF_900C | 0xFF_900D | 0xFF_900E | 0xFF_9010..=0xFF_9023
    )
}

fn container_of(slot: u8) -> Result<u32> {
    key_container(slot).ok_or_else(|| anyhow::anyhow!("unsupported PIV slot 0x{slot:02x}"))
}

/// The P-256 domain parameters (SEC 2), loaded into a key container before
/// GENERATE (the token needs them, and they go away with the key).
const P256_PARAMS: [(u8, &str); 6] = [
    (
        0x81,
        "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF",
    ),
    (
        0x82,
        "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC",
    ),
    (
        0x83,
        "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B",
    ),
    (
        0x84,
        "046B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296\
         4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5",
    ),
    (
        0x85,
        "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
    ),
    (0x87, "0001"),
];

/// PIV algorithm identifier of EC P-256.
const ALGO_P256: u8 = 0x11;

/// PUT DATA's data field for a key container: `5C 03 <container> <body>`.
fn container_put(container: u32, body: &[u8]) -> Vec<u8> {
    let t = container.to_be_bytes();
    let mut data = vec![0x5C, 0x03, t[1], t[2], t[3]];
    data.extend_from_slice(body);
    let mut apdu = vec![0x00, 0xDB, 0x3F, 0xFF, data.len() as u8];
    apdu.extend(data);
    apdu
}

// ---------------------------------------------------------------------------
// The session's eToken commands
// ---------------------------------------------------------------------------

impl PcscSession {
    /// The management key's algorithm, from metadata `FF840B` tag `80`.
    pub(crate) fn etoken_management_key_algorithm(&mut self) -> Result<MgmtAlgo> {
        let md = self.admin_metadata(TAG_MGMT)?;
        let id = md
            .max_or_algo
            .ok_or_else(|| anyhow::anyhow!("eToken metadata FF840B: no algorithm"))?;
        let id = u8::try_from(id).unwrap_or(0);
        MgmtAlgo::from_id(id)
            .ok_or_else(|| anyhow::anyhow!("unsupported management key algorithm 0x{id:02x}"))
    }

    /// The management key's tries left and maximum (metadata `FF840B`).
    pub(crate) fn etoken_management_key_tries(&mut self) -> Result<(u8, u8)> {
        self.admin_metadata(TAG_MGMT)?
            .tries()
            .ok_or_else(|| anyhow::anyhow!("eToken metadata FF840B: no retry counter"))
    }

    /// Whether the management key container is deactivated (metadata
    /// `FF840B` tag `8A` not `05`, spec 0060 S6).  A reply without the tag
    /// counts as active.
    pub(crate) fn etoken_management_key_deactivated(&mut self) -> Result<bool> {
        let md = self.admin_metadata(TAG_MGMT)?;
        Ok(md.state.is_some_and(|state| state != 0x05))
    }

    /// Authenticate the management key with the challenge flow (spec 0054
    /// S4), after the guards: a deactivated key is not tried (spec 0060
    /// S6), nor one with few tries left; the card sends a challenge (tag
    /// `81`), yb returns it encrypted with the key (tag `82`).  A failure
    /// costs one of 16 tries; the error then says how many are left.
    pub(crate) fn etoken_authenticate(&mut self, algo: MgmtAlgo, key: &[u8]) -> Result<()> {
        let md = self.admin_metadata(TAG_MGMT)?;
        if md.state.is_some_and(|state| state != 0x05) {
            return Err(deactivated_error());
        }
        let (left, _) = md
            .tries()
            .ok_or_else(|| anyhow::anyhow!("eToken metadata FF840B: no retry counter"))?;
        if left <= MANAGEMENT_KEY_LOW_TRIES && !low_tries_allowed() {
            return Err(low_tries_error(left));
        }
        let p1 = algo.id();
        let challenge_reply = self.transmit_check(
            &[0x00, 0x87, p1, 0x9B, 0x04, 0x7C, 0x02, 0x81, 0x00, 0x00],
            CardOp::MgmtAuth,
        )?;
        let outer = crate::piv::session::tlv_get(&challenge_reply, 0x7C, "9B challenge")?;
        let challenge = crate::piv::session::tlv_get(&outer, 0x81, "9B challenge")?;
        let response = crypto_ecb(algo, key, &challenge, EcbDir::Encrypt)?;
        let body = encode_tlv(0x7C, &encode_tlv(0x82, &response));
        let mut apdu = vec![0x00, 0x87, p1, 0x9B, body.len() as u8];
        apdu.extend(body);
        apdu.push(0x00);
        match self.transmit_check(&apdu, CardOp::MgmtAuth) {
            Ok(_) => Ok(()),
            // 6985 (6982 too): the key is wrong, an ordinary outcome on an
            // eToken, not a card error to report (tested).
            Err(e)
                if crate::piv::session::is_status(&e, 0x6985)
                    || crate::piv::session::is_status(&e, 0x6982) =>
            {
                let left = self
                    .etoken_management_key_tries()
                    .map(|(left, max)| format!("{left}/{max} tries left"))
                    .unwrap_or_else(|_| "tries left unknown".to_owned());
                Err(YbError::new(format!(
                    "the eToken refused the management key: it is not the right key ({left})"
                ))
                .why("each wrong key costs one of 16 tries; a right one restores them")
                .fix(
                    "check the key; an eToken never changed by yb or SAC has the factory key \
                     01020304050607080102030405060708",
                )
                .into())
            }
            Err(e) => Err(e),
        }
    }

    /// Replace the management key (PUT DATA `FF840B`): same algorithm and
    /// length only.  The caller authenticated with the current key.
    pub(crate) fn etoken_set_management_key(&mut self, algo: MgmtAlgo, key: &[u8]) -> Result<()> {
        // The last guard before the write (spec 0060 S6), whatever the
        // caller checked: the token's own algorithm, and an active key.
        let md = self.admin_metadata(TAG_MGMT)?;
        if md.state.is_some_and(|state| state != 0x05) {
            return Err(deactivated_error());
        }
        let current = md
            .max_or_algo
            .and_then(|id| u8::try_from(id).ok())
            .and_then(MgmtAlgo::from_id)
            .ok_or_else(|| anyhow::anyhow!("eToken metadata FF840B: no algorithm"))?;
        check_same_management_key_algorithm(current, algo, key.len())?;
        let mut inner = vec![0x80, 0x01, algo.id()];
        inner.extend(encode_tlv(0x90, key));
        let body = encode_tlv_2(0x7F4A, &inner);
        self.transmit_check(&container_put(TAG_MGMT, &body), CardOp::SetMgmtKey)?;
        Ok(())
    }

    /// Generate an EC P-256 key in `slot`: only 9A, 9C, 9D; the curve
    /// parameters first, every time (spec 0054 S11).  A container that
    /// isn't empty (a key, or a refused GENERATE left it deactivated) is
    /// cleared first.  The caller authenticated with the management key.
    pub(crate) fn etoken_generate_key(&mut self, slot: u8) -> Result<Vec<u8>> {
        if !crate::piv::DeviceFamily::ETokenFusion.can_generate_in(slot) {
            return Err(YbError::new(format!(
                "an eToken can't generate a key in slot 0x{slot:02x}"
            ))
            .fix("use slot 9d (the default), 9a or 9c")
            .into());
        }
        let container = container_of(slot)?;
        let state = self.admin_metadata(container)?.state();
        if state != Some(crate::piv::session::ObjectState::Empty) {
            self.etoken_delete_key(slot)?;
        }
        for (tag, value) in P256_PARAMS {
            let value = hex::decode(value).expect("constant hex");
            let mut inner = vec![0x80, 0x01, ALGO_P256];
            inner.extend(encode_tlv(tag, &value));
            let mut apdu = container_put(container, &encode_tlv_2(0x7F49, &inner));
            apdu.push(0x00);
            self.transmit_check(&apdu, CardOp::GenerateKey(slot))
                .context("loading the curve parameters")?;
        }
        let apdu = [
            0x00, 0x47, 0x00, slot, 0x05, 0xAC, 0x03, 0x80, 0x01, ALGO_P256, 0x00,
        ];
        let resp = self.transmit_check(&apdu, CardOp::GenerateKey(slot))?;
        parse_gen_key_response(&resp)
    }

    /// Delete the key in `slot`: PUT DATA `7F48`, then `7F49`, both empty
    /// (the slot then refuses GENERAL AUTHENTICATE).
    pub(crate) fn etoken_delete_key(&mut self, slot: u8) -> Result<()> {
        let container = container_of(slot)?;
        for tag in [0x7F48u16, 0x7F49] {
            let t = tag.to_be_bytes();
            self.transmit_check(
                &container_put(container, &[t[0], t[1], 0x00]),
                CardOp::GenerateKey(slot),
            )
            .with_context(|| format!("deleting the key in slot 0x{slot:02x}"))?;
        }
        Ok(())
    }

    /// The public key of the key in `slot`, as an uncompressed point, read
    /// from its container without PIN or management key (spec 0054 S11).
    pub(crate) fn etoken_read_public_key(&mut self, slot: u8) -> Result<Vec<u8>> {
        let t = container_of(slot)?.to_be_bytes();
        let apdu = [
            0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, t[1], t[2], t[3], 0x00,
        ];
        let resp = self
            .transmit_check(&apdu, CardOp::ReadCertificate(slot))
            .map_err(|e| absent_as_no_key(e, slot))?;
        // Some applets wrap the reply in 53; this one answers 7F49 (tested).
        let resp = match resp.first() {
            Some(0x53) => crate::piv::tlv::parse_tlv53(&resp)?,
            _ => resp,
        };
        parse_gen_key_response(&resp)
            .with_context(|| format!("reading the public key of slot 0x{slot:02x}"))
    }

    /// The PIN's, PUK's and management key's tries; an eToken can't tell
    /// whether they are the factory values (spec 0054 S8).
    pub(crate) fn etoken_credential_status(&mut self) -> Result<CredentialStatus> {
        let mut tries = |tag| -> Result<Credential> {
            Ok(Credential {
                tries: self.admin_metadata(tag)?.tries(),
                is_default: None,
            })
        };
        Ok(CredentialStatus {
            pin: tries(TAG_PIN)?,
            puk: tries(TAG_PUK)?,
            mgmt: tries(TAG_MGMT)?,
        })
    }

    /// Whether the token answers as an eToken Fusion: its admin applet
    /// reports a version (only SELECT and GET DATA-class commands).
    pub(crate) fn detect_etoken(&mut self) -> Option<String> {
        let version = self.admin_version().ok();
        if version.is_none() {
            self.admin_selected = false;
        }
        version
    }
}

impl PcscSession {
    /// Reset the token to its factory state (spec 0054 S7), on this one
    /// session, in the order that keeps every step safe to interrupt and
    /// repeat:
    ///
    /// 1. authenticate with the management key (the guard applies);
    /// 2. prove the PUK first: RESET RETRY COUNTER sets the default PIN
    ///    (a wrong PUK costs one try and changes nothing else); then the
    ///    PUK itself goes back to its default;
    /// 3. clear every standard data object that holds data, but the CHUID
    ///    (and PRINTED, step 6), and yb's store objects; the token's own
    ///    vendor objects are left alone;
    /// 4. delete every PIV key slot's key, 9E included (SAC's reset
    ///    misses it), and nothing else;
    /// 5. set the factory management key back, when the current key is
    ///    AES-128 (the token keeps a key's algorithm);
    /// 6. clear PRINTED, never before step 5: it may hold the only copy of
    ///    the current key (invariant 0009).
    ///
    /// Returns a note for the user when the management key was kept.
    pub(crate) fn etoken_reset(
        &mut self,
        management_key: &str,
        puk: &str,
        store: &crate::store::layout::StoreLayout,
    ) -> Result<Option<String>> {
        use crate::auxiliaries::{DEFAULT_PIN, DEFAULT_PUK};
        use crate::piv::session::ObjectState;

        // 1.
        self.authenticate_management_key(management_key)?;

        // 2.
        let pad = |v: &str| {
            let mut p = [0xFFu8; 8];
            p[..v.len().min(8)].copy_from_slice(&v.as_bytes()[..v.len().min(8)]);
            p
        };
        let mut apdu = vec![0x00, 0x2C, 0x00, 0x80, 0x10];
        apdu.extend(pad(puk));
        apdu.extend(pad(DEFAULT_PIN));
        if let Err(e) = self.transmit_check(&apdu, CardOp::ChangePin) {
            let left = self
                .admin_metadata(TAG_PUK)
                .ok()
                .and_then(|md| md.tries_left)
                .map(|n| format!(" ({n} tries left)"))
                .unwrap_or_default();
            return Err(e.context(format!(
                "the eToken refused the PUK{left}; nothing was reset"
            )));
        }
        if puk != DEFAULT_PUK {
            self.change_reference(crate::piv::PinRef::Puk, puk, DEFAULT_PUK)
                .context("setting the PUK back to its default")?;
        }

        // 3.
        for internal in self.admin_list(0x34)? {
            let md = self.admin_metadata(internal)?;
            let Some(real) = md.real_tag else { continue };
            if md.state() != Some(ObjectState::Present) {
                continue;
            }
            let standard = (0x5F_C101..=0x5F_C123).contains(&real);
            let keep = matches!(real, 0x5F_C102 | crate::auxiliaries::OBJ_PRINTED);
            if (standard && !keep) || store.contains(real) {
                self.put_data(real, &[])
                    .with_context(|| format!("clearing object 0x{real:06X}"))?;
            }
        }

        // 4.
        for container in self.admin_list(0x35)? {
            if !is_piv_key_container(container) {
                continue;
            }
            if self.admin_metadata(container)?.state() == Some(ObjectState::Empty) {
                continue;
            }
            for tag in [0x7F48u16, 0x7F49] {
                let t = tag.to_be_bytes();
                self.transmit_check(
                    &container_put(container, &[t[0], t[1], 0x00]),
                    CardOp::Command,
                )
                .with_context(|| format!("deleting the key in container {container:06X}"))?;
            }
        }

        // 5.
        let algo = self.management_key_algorithm()?;
        let default = crate::piv::DeviceFamily::ETokenFusion
            .profile()
            .default_management_key;
        let note = if algo == MgmtAlgo::Aes128 {
            if !management_key.eq_ignore_ascii_case(default) {
                let key = hex::decode(default).expect("constant hex");
                self.etoken_set_management_key(algo, &key)
                    .context("setting the factory management key back")?;
            }
            self.authenticate_management_key(default)?;
            None
        } else {
            Some(format!(
                "the management key ({}) was kept: an eToken only takes a key of the same \
                 algorithm, and the factory key is AES-128",
                algo.name()
            ))
        };

        // 6.
        let printed = self.admin_metadata(0xFF_F309)?;
        if printed.state() == Some(ObjectState::Present) && note.is_none() {
            self.put_data(crate::auxiliaries::OBJ_PRINTED, &[])
                .context("clearing PRINTED")?;
        }
        Ok(note)
    }
}

impl PcscSession {
    /// CHANGE REFERENCE DATA on an eToken (spec 0054 S8): the new value is
    /// checked against the token's policy (metadata `91`) before it is
    /// sent, so that a policy refusal never reaches the card; if the card
    /// still refuses it (`6A80`), `81 26` says why.
    pub(crate) fn etoken_change_reference(
        &mut self,
        which: crate::piv::PinRef,
        old: &str,
        new: &str,
    ) -> Result<()> {
        use crate::piv::session::{pin_refusal_reason, PinPolicy};
        let tag = match which {
            crate::piv::PinRef::Pin => TAG_PIN,
            crate::piv::PinRef::Puk => TAG_PUK,
        };
        let policy = self
            .admin_metadata(tag)?
            .policy
            .as_deref()
            .and_then(PinPolicy::parse);
        if let Some(why) = policy.and_then(|p| p.violation(new)) {
            return Err(
                YbError::new(format!("this eToken won't take the new {which}: {why}"))
                    .why("the token's policy, checked before sending: no try was spent")
                    .into(),
            );
        }
        match self.change_reference(which, old, new) {
            Err(e) if crate::piv::session::is_status(&e, 0x6A80) => {
                let reason = self
                    .admin_pin_refusal()
                    .map(pin_refusal_reason)
                    .unwrap_or("refused by the token's policy");
                Err(e.context(format!("the eToken refused the new {which}: {reason}")))
            }
            other => other,
        }
    }
}

/// An empty or unknown key container: "no key in this slot".
fn absent_as_no_key(e: anyhow::Error, slot: u8) -> anyhow::Error {
    match e.downcast_ref::<CardError>() {
        Some(CardError::Status {
            sw: 0x6A80 | 0x6A82,
            ..
        }) => e.context(format!("no key in slot 0x{slot:02x}")),
        _ => e,
    }
}

/// On an eToken, GET DATA on an empty object answers `6A80`: the same
/// "absent" as a YubiKey's `6A82` (spec 0054 S5), mapped here so that the
/// store, `fsck` and the report need no family test.
pub(crate) fn empty_as_absent(e: anyhow::Error) -> anyhow::Error {
    match e.downcast::<CardError>() {
        Ok(CardError::Status {
            op,
            sw: 0x6A80,
            ctx,
        }) => CardError::Status {
            op,
            sw: 0x6A82,
            ctx,
        }
        .into(),
        Ok(other) => other.into(),
        Err(e) => e,
    }
}

/// A TLV with a two-byte tag (`7F49`, `7F4A`).
fn encode_tlv_2(tag: u16, value: &[u8]) -> Vec<u8> {
    let t = tag.to_be_bytes();
    let mut out = vec![t[0]];
    out.extend(encode_tlv(t[1], value));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_containers_of_the_piv_slots() {
        assert_eq!(key_container(0x9D), Some(0xFF_900D));
        assert_eq!(key_container(0x9E), Some(0xFF_900E));
        assert_eq!(key_container(0x82), Some(0xFF_9010));
        assert_eq!(key_container(0x95), Some(0xFF_9023));
        assert_eq!(key_container(0x9B), None);
        assert!(is_piv_key_container(0xFF_900E));
        assert!(!is_piv_key_container(0xFF_9004));
        assert!(!is_piv_key_container(0xFF_840B));
        assert!(!is_piv_key_container(0xFF_840E));
    }

    /// The tested management key change: `00 DB 3F FF 1D 5C 03 FF 84 0B
    /// 7F 4A 15 80 01 08 90 10 <key>`.
    #[test]
    fn management_key_change_apdu() {
        let key = [0x11u8; 16];
        let mut inner = vec![0x80, 0x01, 0x08];
        inner.extend(encode_tlv(0x90, &key));
        let apdu = container_put(TAG_MGMT, &encode_tlv_2(0x7F4A, &inner));
        let mut expected =
            hex::decode("00DB3FFF1D5C03FF840B7F4A1580010890 10".replace(' ', "")).unwrap();
        expected.extend(key);
        assert_eq!(apdu, expected);
    }

    /// The tested key deletion: `00 DB 3F FF 08 5C 03 FF 90 0D 7F 48 00`.
    #[test]
    fn key_delete_apdu() {
        assert_eq!(
            container_put(0xFF_900D, &[0x7F, 0x48, 0x00]),
            hex::decode("00DB3FFF085C03FF900D7F4800").unwrap()
        );
    }

    #[test]
    fn p256_parameters_are_sec2s() {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let g = p256::ProjectivePoint::GENERATOR
            .to_affine()
            .to_encoded_point(false);
        assert_eq!(hex::decode(P256_PARAMS[3].1).unwrap(), g.as_bytes());
        let n = hex::decode(P256_PARAMS[4].1).unwrap();
        assert_eq!(n.len(), 32);
    }

    #[test]
    fn empty_maps_to_absent() {
        let e: anyhow::Error = CardError::status(CardOp::ReadObject(0x5F_FF20), 0x6A, 0x80).into();
        let mapped = empty_as_absent(e);
        assert!(matches!(
            mapped.downcast_ref::<CardError>(),
            Some(CardError::Status { sw: 0x6A82, .. })
        ));
    }
}
