// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! The one error table (spec 0066 S3.10): what kind of failure an error
//! is, for the Rust API's `ErrorKind`, the C ABI's statuses and yb's exit
//! statuses.  Numbers 1 to 21 are ABI 3's; 22 to 26 are new.

use crate::cancel::Canceled;
use crate::errors::{CardError, PcscCode, YbError};
use crate::orchestrator::{BlobChanged, NoPinFetchError, StoreFormattedAgain};
use crate::runtime::{Busy, InUse, Unavailable};

/// What kind of failure an error is (spec 0066 S3.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// No blob of that name.
    NotFound,
    /// The content doesn't fit (now, or ever); nothing written.
    StoreFull,
    /// The device ran out of memory while writing; blobs keep their
    /// previous content.
    CardFull,
    /// Wrong PIN, with the tries left.
    WrongPin,
    PinBlocked,
    /// None connected, none with that id, or the session's device is no
    /// longer in its reader.
    NoDevice,
    /// Several devices and none named.
    SeveralDevices,
    /// The device isn't set up for yb, or its store can't be read.
    NoStore,
    /// Removed during the call.
    CardRemoved,
    /// A blob's signature or checksum doesn't verify.
    Corrupted,
    /// A write to a legacy store behind a factory PIN or PUK.
    DefaultCredentials,
    /// A bad argument, a name yb refuses.
    InvalidArgument,
    /// Anything else.
    Internal,
    /// A seal doesn't verify, or the management key doesn't match.
    Tampered,
    /// Not touched in time, or refused.
    NoTouch,
    /// 3 FIDO2 PIN attempts or fewer: not tried.
    FewPinAttempts,
    /// The device must be unplugged and replugged.
    Replug,
    /// The store's FIDO2 credential is gone.
    NoCredential,
    /// The FIDO2 side can't be found or opened.
    NoFido2Access,
    /// `fetch_unencrypted` on an encrypted blob.
    Encrypted,
    /// `if_unchanged` and the blob changed, or the store was formatted
    /// again.
    Changed,
    /// This machine lacks what yb needs (a library, the PC/SC service, a
    /// usable runtime directory).
    Unavailable,
    /// The PIN table says PIN and none was given.
    PinRequired,
    /// The call's token; nothing written.
    Canceled,
    /// A store (not a legacy one) on Windows.
    Unsupported,
    /// Another program is in the way; nothing was written.
    Busy,
}

impl Kind {
    /// The C ABI's status number.
    pub fn status(self) -> i32 {
        match self {
            Kind::NotFound => 1,
            Kind::StoreFull => 2,
            Kind::CardFull => 3,
            Kind::WrongPin => 4,
            Kind::PinBlocked => 5,
            Kind::NoDevice => 6,
            Kind::SeveralDevices => 7,
            Kind::NoStore => 8,
            Kind::CardRemoved => 9,
            Kind::Corrupted => 10,
            Kind::DefaultCredentials => 11,
            Kind::InvalidArgument => 12,
            Kind::Internal => 13,
            Kind::Tampered => 14,
            Kind::NoTouch => 15,
            Kind::FewPinAttempts => 16,
            Kind::Replug => 17,
            Kind::NoCredential => 18,
            Kind::NoFido2Access => 19,
            Kind::Encrypted => 20,
            Kind::Changed => 21,
            Kind::Unavailable => 22,
            Kind::PinRequired => 23,
            Kind::Canceled => 24,
            Kind::Unsupported => 25,
            Kind::Busy => 26,
        }
    }
}

/// A session-layer failure with its own kind, raised from the copy: no
/// device traffic came before it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub kind: Kind,
    pub message: String,
}

impl Refused {
    pub fn new(kind: Kind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Refused {}

/// A store that is there and can't be read ([`Kind::NoStore`]), with the
/// failure itself: yb shows it as it is.
#[derive(Debug)]
pub struct StoreUnreadable(pub anyhow::Error);

impl std::fmt::Display for StoreUnreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the store is unreadable")
    }
}

impl std::error::Error for StoreUnreadable {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}

/// A wrong FIDO2 PIN, with the attempts left.  It reads as the error it
/// holds.
#[derive(Debug)]
pub struct PinTries {
    pub error: anyhow::Error,
    pub left: u8,
}

impl std::fmt::Display for PinTries {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.error)
    }
}

impl std::error::Error for PinTries {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.error.source()
    }
}

/// The kind of `e`, and the PIN tries left when it tells them: the first
/// cause in its chain that has a kind, else [`Kind::Internal`].
pub fn kind_of(e: &anyhow::Error) -> (Kind, Option<u8>) {
    for cause in e.chain() {
        if let Some(r) = cause.downcast_ref::<Refused>() {
            return (r.kind, None);
        }
        if let Some(t) = cause.downcast_ref::<PinTries>() {
            return (Kind::WrongPin, Some(t.left));
        }
        if cause.downcast_ref::<StoreUnreadable>().is_some() {
            return (Kind::NoStore, None);
        }
        if let Some(kind) = cause.downcast_ref::<YbError>().and_then(|e| e.kind) {
            return (kind, None);
        }
        if cause.downcast_ref::<Canceled>().is_some() {
            return (Kind::Canceled, None);
        }
        if cause.downcast_ref::<Busy>().is_some() || cause.downcast_ref::<InUse>().is_some() {
            return (Kind::Busy, None);
        }
        if cause.downcast_ref::<Unavailable>().is_some()
            || cause.downcast_ref::<crate::LibraryMissing>().is_some()
        {
            return (Kind::Unavailable, None);
        }
        if cause.downcast_ref::<BlobChanged>().is_some()
            || cause.downcast_ref::<StoreFormattedAgain>().is_some()
        {
            return (Kind::Changed, None);
        }
        if cause
            .downcast_ref::<crate::piv::EtokenUnavailable>()
            .is_some()
        {
            return (Kind::Replug, None);
        }
        match cause.downcast_ref::<NoPinFetchError>() {
            Some(NoPinFetchError::Encrypted(_)) => return (Kind::Encrypted, None),
            Some(NoPinFetchError::Corrupted(_)) => return (Kind::Corrupted, None),
            None => {}
        }
        #[cfg(not(windows))]
        if let Some(k) = fido2_kind(cause) {
            return (k, None);
        }
        match cause.downcast_ref::<CardError>() {
            Some(CardError::Status { sw, .. }) if sw & 0xFFF0 == 0x63C0 => {
                return (Kind::WrongPin, Some((sw & 0x000F) as u8))
            }
            Some(CardError::Status { sw: 0x6983, .. }) => return (Kind::PinBlocked, None),
            Some(CardError::Status { sw: 0x6A84, .. }) => return (Kind::CardFull, None),
            Some(CardError::Pcsc {
                code: PcscCode::RemovedCard | PcscCode::ResetCard,
                ..
            }) => return (Kind::CardRemoved, None),
            Some(CardError::Pcsc {
                code: PcscCode::NoReaders,
                ..
            }) => return (Kind::NoDevice, None),
            Some(CardError::Pcsc {
                code: PcscCode::NoService,
                ..
            }) => return (Kind::Unavailable, None),
            _ => {}
        }
    }
    (Kind::Internal, None)
}

/// The kind of a FIDO2 failure (spec 0028).
#[cfg(not(windows))]
fn fido2_kind(cause: &(dyn std::error::Error + 'static)) -> Option<Kind> {
    use crate::fido2::{Fido2Error, TouchInterrupted};
    use crate::orchestrator::post_quantum::IntegrityError;
    if cause.downcast_ref::<TouchInterrupted>().is_some() {
        return Some(Kind::Canceled);
    }
    if let Some(e) = cause.downcast_ref::<IntegrityError>() {
        return Some(match e {
            IntegrityError::Corrupted(_) => Kind::Corrupted,
            IntegrityError::SealFailed(_) | IntegrityError::ManagementKeyMismatch => Kind::Tampered,
        });
    }
    cause.downcast_ref::<Fido2Error>().map(|e| match e {
        Fido2Error::NoTouch => Kind::NoTouch,
        Fido2Error::PinInvalid => Kind::WrongPin,
        Fido2Error::PinAuthBlocked => Kind::Replug,
        Fido2Error::PinBlocked => Kind::PinBlocked,
        // A store's key had a FIDO2 PIN: none means a FIDO2 reset, which
        // destroyed the credential too.
        Fido2Error::PinNotSet | Fido2Error::NoCredential => Kind::NoCredential,
        Fido2Error::FewAttempts(_) => Kind::FewPinAttempts,
        Fido2Error::NoDevice => Kind::NoFido2Access,
        Fido2Error::Other(_) => Kind::Internal,
    })
}
