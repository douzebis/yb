// SPDX-FileCopyrightText: 2025-2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! PC/SC session: a single card connection with APDU helpers.
//!
//! Sub-modules:
//! - [`transport`] — `PcscSession` struct, APDU send/receive, SW helper
//! - [`objects`]   — GET DATA / PUT DATA (PIV data objects)
//! - [`auth`]      — PIN verify, management-key authenticate/resolve
//! - [`crypto`]    — GENERAL AUTHENTICATE, key generation, DER/raw ECDSA
//! - [`admin`]     — the eToken Fusion's admin applet (channel 1)

mod admin;
mod auth;
mod crypto;
mod helper;
mod objects;
mod transport;

pub(crate) use admin::{pin_refusal_reason, ObjectState, PinPolicy, TAG_MGMT, TAG_PIN, TAG_PUK};
pub(crate) use crypto::tlv_get;
pub(crate) use transport::{
    is_reset, is_status, CardTransport, PcscSession, RESET_RETRIES, SELECT_PIV,
};
