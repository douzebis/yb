// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Where a store's objects live on a given token family, and how large
//! they may be (spec 0054 S5, S13.5).
//!
//! The store formats don't record any of this: an object's size comes
//! from its length, and blob sizes are 24-bit.  A layout only tells yb
//! which PIV objects to use and the limits to check.

use super::constants::{DEFAULT_OBJECT_COUNT, OBJECT_ID_ZERO, OBJECT_MAX_SIZE};

/// The largest object any supported family accepts: the bound for parsing
/// an object before its store's layout is known.
pub const LARGEST_OBJECT_SIZE: usize = StoreLayout::ETOKEN_FUSION.max_object_size;

/// A family's store objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreLayout {
    /// The first object's PIV data object ID (object index 0).
    pub base: u32,
    /// How many PIV objects the range holds, from `base` on (for scans and
    /// `fsck`).
    pub objects: u8,
    /// The most objects a legacy store may have, and `yb format`'s default.
    pub legacy_max: u8,
    /// The most chunks a post-quantum store may have (its descriptor is
    /// object 0, chunks start at object 1), and `yb format`'s default.
    pub pq_max_chunks: u8,
    /// The largest object the token accepts, in bytes.
    pub max_object_size: usize,
    /// The token keeps an object's largest allocation until the object is
    /// deleted (an eToken, measured): an object emptied by yb is deleted
    /// before its 9-byte sentinel is written, which gives the memory back.
    pub release_on_empty: bool,
}

impl StoreLayout {
    /// A YubiKey: today's constants, unchanged (`0x5F0000`–`0x5F0020`).
    pub const YUBIKEY: Self = Self {
        base: OBJECT_ID_ZERO,
        objects: 33,
        legacy_max: DEFAULT_OBJECT_COUNT,
        pq_max_chunks: DEFAULT_OBJECT_COUNT,
        max_object_size: OBJECT_MAX_SIZE,
        release_on_empty: false,
    };

    /// An eToken Fusion: the 20 empty vendor objects `0x5FFF20`–`0x5FFF33`,
    /// up to 32,763 bytes each (tested).
    pub const ETOKEN_FUSION: Self = Self {
        base: 0x5F_FF20,
        objects: 20,
        legacy_max: 20,
        pq_max_chunks: 19,
        max_object_size: 32_763,
        release_on_empty: true,
    };

    /// The PIV object ID of object `index`.
    pub fn object_id(&self, index: u8) -> u32 {
        self.base + u32::from(index)
    }

    /// The last PIV object ID of the range.
    pub fn last_object_id(&self) -> u32 {
        self.base + u32::from(self.objects) - 1
    }

    /// Whether `id` is one of the range's objects.
    pub fn contains(&self, id: u32) -> bool {
        (self.base..=self.last_object_id()).contains(&id)
    }
}

impl Default for StoreLayout {
    fn default() -> Self {
        Self::YUBIKEY
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::constants::LAST_YB_OBJECT_ID;

    #[test]
    fn yubikey_layout_is_todays_constants() {
        let l = StoreLayout::YUBIKEY;
        assert_eq!(l.base, OBJECT_ID_ZERO);
        assert_eq!(l.last_object_id(), LAST_YB_OBJECT_ID);
        assert_eq!(l.legacy_max, 32);
        assert_eq!(l.pq_max_chunks, 32);
        assert_eq!(l.max_object_size, 3_063);
    }

    #[test]
    fn etoken_layout_has_room_for_its_descriptor() {
        let l = StoreLayout::ETOKEN_FUSION;
        assert_eq!(l.last_object_id(), 0x5F_FF33);
        assert_eq!(l.pq_max_chunks + 1, l.objects);
        assert!(l.legacy_max <= l.objects);
        // A whole object must still fit a short APDU chain's TLV length.
        assert!(l.max_object_size <= 0xFFFF);
    }
}
