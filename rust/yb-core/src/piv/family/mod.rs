// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Token families: what differs between a YubiKey and a Thales eToken
//! Fusion (spec 0054 S1, S13.1).
//!
//! The set is closed: a new family is a deliberate change to yb, and each
//! `match` on [`DeviceFamily`] lists the places it must handle.  Data that
//! differs lives in [`FamilyProfile`]; behavior that differs lives in the
//! family's module ([`etoken`]), called from the PC/SC session.

pub mod etoken;
pub(crate) mod yubikey;

use crate::piv::MgmtAlgo;
use crate::store::layout::StoreLayout;

/// A family of PIV tokens yb supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DeviceFamily {
    /// Yubico YubiKey 5 series (and compatible: the virtual YubiKey,
    /// piv-authenticator).
    #[default]
    YubiKey,
    /// Thales SafeNet eToken Fusion (NFC) PIV: IDPrime PIV 4.0.
    ETokenFusion,
}

/// What is fixed for a family (spec 0054 S13.1).
#[derive(Debug)]
pub struct FamilyProfile {
    /// The family's name in messages ("YubiKey", "eToken Fusion").
    pub display_name: &'static str,
    /// Where and how large yb's store objects are.
    pub store: StoreLayout,
    /// The factory management key, as hex.
    pub default_management_key: &'static str,
    /// Its algorithm.
    pub default_management_algo: MgmtAlgo,
    /// The slot `yb format` uses for its key when none is given.
    pub default_key_slot: u8,
    /// Slots where the token can generate a key (`None`: every slot).
    pub generate_slots: Option<&'static [u8]>,
    /// USB vendor IDs of the family's FIDO2 interface.
    pub fido2_vendor_ids: &'static [u16],
    /// Whether yb writes a self-signed certificate for its key (S11).
    pub writes_certificate: bool,
    /// Whether ADMIN DATA (`0x5FFF00`) exists and carries the protection
    /// flags (S6).
    pub has_admin_data: bool,
    /// Whether the management key has a retry counter yb can read (S4).
    pub management_key_tries: bool,
    /// Whether the device reports if a credential is still the factory
    /// default (S8).
    pub reports_default_credentials: bool,
}

/// The YubiKey's factory management key (3DES, or AES-192 on firmware
/// 5.7 and later).
pub const YUBIKEY_DEFAULT_MANAGEMENT_KEY: &str = "010203040506070801020304050607080102030405060708";
/// The eToken Fusion's factory management key (AES-128).
pub const ETOKEN_DEFAULT_MANAGEMENT_KEY: &str = "01020304050607080102030405060708";

/// Thales's USB vendor ID.
pub const THALES_VENDOR_ID: u16 = 0x08e6;
/// Yubico's USB vendor ID.
pub const YUBICO_VENDOR_ID: u16 = 0x1050;

static YUBIKEY: FamilyProfile = FamilyProfile {
    display_name: "YubiKey",
    store: StoreLayout::YUBIKEY,
    default_management_key: YUBIKEY_DEFAULT_MANAGEMENT_KEY,
    default_management_algo: MgmtAlgo::Tdes,
    default_key_slot: 0x82,
    generate_slots: None,
    fido2_vendor_ids: &[YUBICO_VENDOR_ID],
    writes_certificate: true,
    has_admin_data: true,
    management_key_tries: false,
    reports_default_credentials: true,
};

static ETOKEN_FUSION: FamilyProfile = FamilyProfile {
    display_name: "eToken Fusion",
    store: StoreLayout::ETOKEN_FUSION,
    default_management_key: ETOKEN_DEFAULT_MANAGEMENT_KEY,
    default_management_algo: MgmtAlgo::Aes128,
    default_key_slot: 0x9d,
    generate_slots: Some(&[0x9a, 0x9c, 0x9d]),
    fido2_vendor_ids: &[THALES_VENDOR_ID],
    writes_certificate: false,
    has_admin_data: false,
    management_key_tries: true,
    reports_default_credentials: false,
};

impl DeviceFamily {
    /// The family's identifier in qualified serials and locations
    /// (`yubikey/32283437`, spec 0056 S1).
    pub fn id(self) -> &'static str {
        match self {
            Self::YubiKey => "yubikey",
            Self::ETokenFusion => "etoken",
        }
    }

    /// The family named `id` (see [`DeviceFamily::id`]).
    pub fn from_id(id: &str) -> Option<Self> {
        match id {
            "yubikey" => Some(Self::YubiKey),
            "etoken" => Some(Self::ETokenFusion),
            _ => None,
        }
    }

    /// The family's fixed data.
    pub fn profile(self) -> &'static FamilyProfile {
        match self {
            Self::YubiKey => &YUBIKEY,
            Self::ETokenFusion => &ETOKEN_FUSION,
        }
    }

    /// The management key algorithms yb may set on this device, strongest
    /// first (spec 0060 S5): on a YubiKey, AES-256, AES-192, AES-128 and
    /// 3DES from firmware 5.4, 3DES only before; on an eToken, its current
    /// algorithm only (S6: another one deactivates the key).
    pub fn management_algorithms(self, firmware: &str, current: MgmtAlgo) -> Vec<MgmtAlgo> {
        match self {
            Self::YubiKey if firmware_at_least(firmware, (5, 4)) => vec![
                MgmtAlgo::Aes256,
                MgmtAlgo::Aes192,
                MgmtAlgo::Aes128,
                MgmtAlgo::Tdes,
            ],
            Self::YubiKey => vec![MgmtAlgo::Tdes],
            Self::ETokenFusion => vec![current],
        }
    }

    /// The algorithm of a random new management key (spec 0060 S2): the
    /// strongest the device supports, 3DES only when it is the only one
    /// (S3: otherwise only when forced).
    pub fn strongest_management_algorithm(self, firmware: &str, current: MgmtAlgo) -> MgmtAlgo {
        let algos = self.management_algorithms(firmware, current);
        algos
            .iter()
            .copied()
            .find(|a| *a != MgmtAlgo::Tdes)
            .unwrap_or(algos[0])
    }

    /// Whether the token can generate a key in `slot`.
    pub fn can_generate_in(self, slot: u8) -> bool {
        self.profile()
            .generate_slots
            .is_none_or(|slots| slots.contains(&slot))
    }
}

/// Whether a firmware version ("5.7.1", "v4.00") is at least `min`.
pub fn firmware_at_least(version: &str, min: (u32, u32)) -> bool {
    let mut parts = version
        .trim_start_matches(['v', 'V'])
        .split('.')
        .map(|p| p.parse::<u32>().unwrap_or(0));
    let major = parts.next().unwrap_or(0);
    let minor = parts.next().unwrap_or(0);
    (major, minor) >= min
}

impl std::fmt::Display for DeviceFamily {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.profile().display_name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yubikey_profile_matches_todays_constants() {
        let p = DeviceFamily::YubiKey.profile();
        assert_eq!(
            p.default_key_slot,
            crate::store::constants::DEFAULT_KEY_SLOT
        );
        assert_eq!(
            p.default_management_key,
            crate::auxiliaries::DEFAULT_MANAGEMENT_KEY
        );
        assert!(DeviceFamily::YubiKey.can_generate_in(0x82));
    }

    #[test]
    fn management_algorithms_by_device() {
        use MgmtAlgo::*;
        let y = DeviceFamily::YubiKey;
        assert_eq!(
            y.management_algorithms("5.4.3", Tdes),
            [Aes256, Aes192, Aes128, Tdes]
        );
        assert_eq!(y.strongest_management_algorithm("5.7.1", Aes192), Aes256);
        assert_eq!(y.management_algorithms("5.2.7", Tdes), [Tdes]);
        assert_eq!(y.strongest_management_algorithm("5.2.7", Tdes), Tdes);
        let e = DeviceFamily::ETokenFusion;
        assert_eq!(e.management_algorithms("v4.00", Aes128), [Aes128]);
        assert_eq!(e.strongest_management_algorithm("v4.00", Aes256), Aes256);
    }

    #[test]
    fn etoken_generates_only_in_9a_9c_9d() {
        let f = DeviceFamily::ETokenFusion;
        assert!(f.can_generate_in(0x9d));
        assert!(!f.can_generate_in(0x82));
        assert!(!f.can_generate_in(0x9e));
        assert_eq!(f.profile().default_management_algo.key_len(), 16);
    }
}
