// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Family-neutral facts about a token, returned by [`PivBackend`]'s
//! methods so that the layers above never match on the family (spec 0054
//! S13.4).
//!
//! [`PivBackend`]: super::PivBackend

use zeroize::Zeroizing;

/// One credential's state, as far as the device tells it without spending a
/// try.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Credential {
    /// Tries left and the maximum, when the device reports them.
    pub tries: Option<(u8, u8)>,
    /// Whether it is still the factory value; `None`: the device can't
    /// tell (an eToken, or a YubiKey before firmware 5.3).
    pub is_default: Option<bool>,
}

impl Credential {
    /// Known to be the factory value.  Unknown is not default (spec 0054
    /// S8).
    pub fn known_default(&self) -> bool {
        self.is_default == Some(true)
    }

    /// The tries left, if reported.
    pub fn tries_left(&self) -> Option<u8> {
        self.tries.map(|(left, _)| left)
    }
}

/// The PIN, the PUK and the management key (spec 0054 S13.4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CredentialStatus {
    pub pin: Credential,
    pub puk: Credential,
    pub mgmt: Credential,
}

/// How the management key is protected (spec 0054 S6): today's
/// [`ProtectionMode`], plus whether PRINTED holds something that isn't a
/// management key (an eToken whose PRINTED another tool wrote).
///
/// [`ProtectionMode`]: crate::auxiliaries::ProtectionMode
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectionState {
    pub mode: crate::auxiliaries::ProtectionMode,
    /// PRINTED holds data that isn't a management-key record: yb warns
    /// and never overwrites it without asking.
    pub foreign_printed: bool,
}

/// The token's memory, when it reports it (spec 0054 S5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryReport {
    /// Free bytes, as the token reports them.
    pub free: usize,
}

/// What a reset needs (spec 0054 S7).  A YubiKey needs neither; an eToken
/// needs both.
#[derive(Default)]
pub struct ResetCredentials {
    /// The current management key, as hex.
    pub management_key: Option<Zeroizing<String>>,
    /// The current PUK.
    pub puk: Option<Zeroizing<String>>,
}
