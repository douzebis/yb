// SPDX-FileCopyrightText: 2025-2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! PC/SC session struct and low-level APDU transport helpers.

use crate::errors::{CardError, CardOp, ErrCtx, PcscOp};
use crate::pcsc;
use anyhow::Result;
use std::ffi::CString;

// ---------------------------------------------------------------------------
// PcscSession — card handle + helpers for a single PC/SC connection
// ---------------------------------------------------------------------------

/// What carries APDUs to a card (spec 0054 S13.3): a PC/SC connection
/// ([`PcscTransport`]), or, in test builds, a virtual card at the APDU
/// level.  Everything above it, `PcscSession` and its modules, is the same
/// code either way.
pub(crate) trait CardTransport: Send {
    /// Send one APDU and return the whole response, status word included.
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>>;

    /// Close the connection.  `reset`: reset the card, so that the next
    /// program doesn't inherit a verified PIN or an authenticated
    /// management key; else leave it as it is.
    fn close(&mut self, reset: bool);
}

/// A PC/SC connection, holding the card's transaction (spec 0048) and the
/// turn (spec 0066 S3.9.2 rule 1), for as long as it is open.
pub(crate) struct PcscTransport {
    /// The connection; `None` once closed.
    card: Option<pcsc::Card>,
    /// Released after the connection, when the transport is dropped.
    _turn: crate::runtime::turn::Ticket,
}

impl PcscTransport {
    pub(crate) fn new(card: pcsc::Card, turn: crate::runtime::turn::Ticket) -> Self {
        Self {
            card: Some(card),
            _turn: turn,
        }
    }
}

impl CardTransport for PcscTransport {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
        let card = self.card.as_ref().expect("an open connection");
        crate::trace::event(crate::trace::Event::PivExchange);
        transmit_raw_card(card, apdu)
    }

    fn close(&mut self, reset: bool) {
        if let Some(card) = self.card.take() {
            let disposition = if reset {
                pcsc::Disposition::ResetCard
            } else {
                pcsc::Disposition::LeaveCard
            };
            // On failure, the card is dropped, which resets it.
            let _ = card.disconnect(disposition);
        }
    }
}

pub(crate) struct PcscSession {
    /// The connection.
    transport: Box<dyn CardTransport>,
    /// Whether a command may have changed the card's security state (a
    /// PIN verified, the management key authenticated): the card is then
    /// reset when the connection closes.
    secured: bool,
    /// Management key algorithm, detected on first use and cached for the
    /// lifetime of the session (spec 0021 §1).
    pub(crate) mgmt_algo: Option<crate::piv::MgmtAlgo>,
    /// The management key this session last authenticated with, so that a
    /// sequence of writes on one connection authenticates once (spec 0048).
    pub(crate) authenticated: Option<zeroize::Zeroizing<String>>,
    /// The token's family, which decides the commands that differ (spec
    /// 0054 S13.3).  Set by the backend after opening; a YubiKey until then.
    pub(crate) family: crate::piv::DeviceFamily,
    /// Whether the eToken's admin applet is selected on logical channel 1.
    pub(crate) admin_selected: bool,
}

impl PcscSession {
    /// Open a connection to `reader` and SELECT the PIV applet.
    pub(crate) fn open(reader: &str) -> Result<Self> {
        Self::open_with_mode(reader, pcsc::ShareMode::Shared)
    }

    pub(super) fn open_with_mode(reader: &str, mode: pcsc::ShareMode) -> Result<Self> {
        let ctx = pcsc::Context::establish(pcsc::Scope::User)
            .map_err(|e| CardError::pcsc(PcscOp::Establish, e))?;
        // A program resetting the card as it closes (once it releases the
        // lock, pcsc-lite's SCardDisconnect) may do so just as this
        // connection takes the lock: its first command, SELECT, then fails.
        // Nothing was done yet: connect again (spec 0048).
        let mut attempts = 0;
        loop {
            let started = std::time::Instant::now();
            let turn = door(reader)?;
            let card = match crate::runtime::turn::card_bound(started) {
                // A yb command waits for the card without bound, here.
                None => connect_reader_mode(&ctx, reader, mode)?,
                // A library call or a mount's operation: on a helper
                // thread, within its bound (spec 0066 S3.9.2).
                Some((deadline, cancel)) => {
                    let owned = reader.to_owned();
                    card_helpers().wait(
                        reader,
                        move || {
                            let ctx = pcsc::Context::establish(pcsc::Scope::User)
                                .map_err(|e| CardError::pcsc(PcscOp::Establish, e))?;
                            connect_reader_mode(&ctx, &owned, mode)
                        },
                        deadline,
                        cancel.as_ref(),
                    )?
                }
            };
            match Self::with_transport(Box::new(PcscTransport::new(card, turn))) {
                Ok(session) => return Ok(session),
                Err(e) if attempts < RESET_RETRIES && is_reset(&e) => attempts += 1,
                Err(e) => return Err(e),
            }
        }
    }

    /// A session over `transport`, with the PIV applet selected.
    pub(crate) fn with_transport(transport: Box<dyn CardTransport>) -> Result<Self> {
        let mut session = Self {
            transport,
            secured: false,
            mgmt_algo: None,
            authenticated: None,
            family: crate::piv::DeviceFamily::YubiKey,
            admin_selected: false,
        };
        session.select_piv()?;
        Ok(session)
    }

    /// SELECT PIV applet (AID A0 00 00 03 08).  A token that wants the
    /// whole AID (the eToken Fusion answers `6A82` to the short one, spec
    /// 0054) is selected with it; a YubiKey's command is unchanged.
    pub(crate) fn select_piv(&mut self) -> Result<()> {
        match self.transmit_check(SELECT_PIV, CardOp::SelectPiv) {
            Ok(_) => Ok(()),
            Err(e) if is_status(&e, 0x6A82) => {
                self.transmit_check(SELECT_PIV_FULL, CardOp::SelectPiv)?;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Send an APDU and return the full response (including SW).
    pub(crate) fn transmit_raw(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
        if !is_read_only(apdu) {
            self.secured = true;
        }
        self.transport.transmit(apdu)
    }

    /// What this session knows, for error reports (spec 0025 §1).
    pub(crate) fn err_ctx(&self) -> ErrCtx {
        ErrCtx {
            algo: self.mgmt_algo,
        }
    }

    /// A card error for `op` with status word `sw1 sw2`, carrying this
    /// session's context.
    pub(crate) fn status_error(&self, op: CardOp, sw1: u8, sw2: u8) -> CardError {
        CardError::status(op, sw1, sw2).with_ctx(self.err_ctx())
    }

    /// Send an APDU, handle SW=61xx chaining, check SW=9000, return data (SW stripped).
    pub(crate) fn transmit_check(&mut self, apdu: &[u8], op: CardOp) -> Result<Vec<u8>> {
        let mut resp = self.transmit_raw(apdu)?;
        let mut data = Vec::new();

        loop {
            let n = resp.len();
            if n < 2 {
                return Err(
                    CardError::protocol(op, format!("response too short ({n} bytes)")).into(),
                );
            }
            let sw1 = resp[n - 2];
            let sw2 = resp[n - 1];
            data.extend_from_slice(&resp[..n - 2]);

            if sw1 == 0x90 && sw2 == 0x00 {
                break; // success
            }
            if sw1 == 0x61 {
                // More data available: issue GET RESPONSE, on the
                // command's logical channel (spec 0054 S2).
                let le = if sw2 == 0x00 { 0x00u8 } else { sw2 };
                let get_resp = [channel_cla(apdu[0]), 0xC0, 0x00, 0x00, le];
                resp = self.transmit_raw(&get_resp)?;
                continue;
            }
            return Err(self.status_error(op, sw1, sw2).into());
        }

        Ok(data)
    }
}

/// Closing the connection: the card is reset after a command that may have
/// changed its security state, so that the next program does not inherit
/// a verified PIN or an authenticated management key.  A connection that
/// only read is closed leaving the card as it is: resetting it would make
/// every other program's connection reconnect (spec 0048).
impl Drop for PcscSession {
    fn drop(&mut self) {
        self.transport.close(self.secured);
    }
}

/// Instructions that change nothing on the card: SELECT, GET DATA, GET
/// RESPONSE, GET METADATA, GET SERIAL, GET VERSION.
const READ_ONLY_INS: [u8; 6] = [0xA4, 0xCB, 0xC0, 0xF7, 0xF8, 0xFD];

/// Whether `apdu` changes nothing on the card (spec 0048: such a session
/// leaves the card as it is when it closes).  Besides [`READ_ONLY_INS`], the
/// eToken admin applet's `81 26` (why a new PIN was refused, spec 0054 S2),
/// matched on CLA and INS together.
pub(crate) fn is_read_only(apdu: &[u8]) -> bool {
    match apdu {
        [_, ins, ..] if READ_ONLY_INS.contains(ins) => true,
        [0x81, 0x26, ..] => true,
        _ => false,
    }
}

/// The CLA of an interindustry command (GET RESPONSE) on the logical
/// channel of a command whose CLA is `cla` (channels 0–3: its low bits).
pub(crate) fn channel_cla(cla: u8) -> u8 {
    cla & 0x03
}

/// How many times a first command failed by a reset is tried again.
pub(crate) const RESET_RETRIES: u32 = 10;

/// Whether `e` is the card reset by another program under this connection:
/// `SCARD_W_RESET_CARD`, or, from pcsc-lite, a protocol mismatch.
pub(crate) fn is_reset(e: &anyhow::Error) -> bool {
    matches!(
        e.downcast_ref::<CardError>(),
        Some(CardError::Pcsc {
            code: crate::errors::PcscCode::ResetCard,
            ..
        })
    ) || matches!(
        e.downcast_ref::<CardError>(),
        Some(CardError::Pcsc { code: crate::errors::PcscCode::Other(c), .. }) if c == "ProtoMismatch"
    )
}

/// How long to keep reconnecting after other programs reset the card.
const RESET_PATIENCE: std::time::Duration = std::time::Duration::from_secs(30);

// ---------------------------------------------------------------------------
// Low-level PC/SC helpers
// ---------------------------------------------------------------------------

pub(crate) const SELECT_PIV: &[u8] = &[0x00, 0xA4, 0x04, 0x00, 0x05, 0xA0, 0x00, 0x00, 0x03, 0x08];

/// SELECT PIV with the whole AID (SP 800-73-4: `A0 00 00 03 08 00 00 10 00
/// 01 00`), with Le.
pub(crate) const SELECT_PIV_FULL: &[u8] = &[
    0x00, 0xA4, 0x04, 0x00, 0x0B, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
    0x00,
];

/// The helpers that take the card lock for bounded callers, by reader.
fn card_helpers() -> &'static std::sync::Arc<super::helper::Helpers<pcsc::Card>> {
    static HELPERS: std::sync::OnceLock<std::sync::Arc<super::helper::Helpers<pcsc::Card>>> =
        std::sync::OnceLock::new();
    HELPERS.get_or_init(|| std::sync::Arc::new(super::helper::Helpers::new()))
}

/// The turn at the door of a PC/SC connection to `reader` (spec 0066
/// S3.9.2 rule 1), before the card lock.  If a holder of the turn died
/// during a touch on this token, its request is left to end first: PIV
/// traffic to an eToken during a pending touch locks it up (spec 0063).
fn door(reader: &str) -> Result<crate::runtime::turn::Ticket> {
    let turn = crate::runtime::turn::door()?;
    // A program outside the boundary holding an eToken's FIDO2 side may be
    // waiting for a touch: PIV traffic then locks the token up (spec 0066
    // S3.9.6).  Its FIDO2 node is probed first (rule 3).
    #[cfg(target_os = "linux")]
    if reader.contains("eToken") {
        if let Some(node) = crate::piv::recovery::real::etoken_fido2_node(reader) {
            if crate::fido2::probe::held_elsewhere(&node) {
                return Err(crate::runtime::Busy::Fido2Held.into());
            }
        }
    }
    if let Some(abandoned) = turn.abandoned_touch() {
        if abandoned.device == reader {
            std::thread::sleep(abandoned.remaining);
        }
    }
    Ok(turn)
}

/// Whether `e` is the card's status word `sw`.
pub(crate) fn is_status(e: &anyhow::Error, sw: u16) -> bool {
    matches!(e.downcast_ref::<CardError>(), Some(CardError::Status { sw: s, .. }) if *s == sw)
}

/// Transmit an APDU via a `&pcsc::Card` (or anything that derefs to it, like `Transaction`).
pub(crate) fn transmit_raw_card(card: &pcsc::Card, apdu: &[u8]) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; pcsc::MAX_BUFFER_SIZE_EXTENDED];
    let resp = card
        .transmit(apdu, &mut buf)
        .map_err(|e| CardError::pcsc(PcscOp::Transmit, e))?;
    Ok(resp.to_vec())
}

/// Connect to `reader`, and hold the card lock while connected (spec
/// 0048): PC/SC's transaction, which other programs' commands wait for.
/// The transaction ends when the connection closes (`SCardDisconnect`, or
/// the process ending), so its guard is not kept: a `pcsc::Transaction`
/// borrows the card, which a session must own.
pub(crate) fn connect_reader_mode(
    ctx: &pcsc::Context,
    reader: &str,
    mode: pcsc::ShareMode,
) -> Result<pcsc::Card> {
    // No reader name in errors: it can identify the device (spec 0025 §3).
    let cstring = CString::new(reader).map_err(|_| anyhow::anyhow!("invalid reader name"))?;
    // pcsc-lite's SCardConnect, too, waits while another program holds the
    // card: the notice covers both.
    crate::piv::lock::waiting(|| {
        let mut card = ctx
            .connect(&cstring, mode, pcsc::Protocols::ANY)
            .map_err(|e| match e {
                // Another program holds the reader for itself (spec 0066
                // S3.9.6).
                pcsc::Error::SharingViolation => {
                    anyhow::Error::from(crate::runtime::Busy::ExclusiveReader)
                }
                e => CardError::pcsc(PcscOp::Connect, e).into(),
            })?;
        // A program that resets the card when it closes its connection (yb
        // does, after verifying the PIN) makes the connections opened
        // before then reconnect.  Each reset means another program got its
        // turn, so keep at it for a while.
        let start = std::time::Instant::now();
        loop {
            match card.transaction().map(std::mem::forget) {
                Ok(()) => return Ok(card),
                Err(pcsc::Error::ResetCard) if start.elapsed() < RESET_PATIENCE => {
                    card.reconnect(mode, pcsc::Protocols::ANY, pcsc::Disposition::LeaveCard)
                        .map_err(|e| CardError::pcsc(PcscOp::Connect, e))?;
                }
                Err(e) => return Err(CardError::pcsc(PcscOp::Lock, e).into()),
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_commands() {
        assert!(is_read_only(&[0x00, 0xCB, 0x3F, 0xFF]));
        // The eToken admin applet's GET DATA-class and PIN-refusal reason.
        assert!(is_read_only(&[0x81, 0xCB, 0xDF, 0x39, 0x04]));
        assert!(is_read_only(&[0x81, 0x26, 0x00, 0x00, 0x00]));
        assert!(is_read_only(&[0x01, 0xA4, 0x04, 0x00]));
        // INS 26 on another CLA is not one of them.
        assert!(!is_read_only(&[0x00, 0x26, 0x00, 0x80]));
        assert!(!is_read_only(&[0x00, 0xDB, 0x3F, 0xFF]));
        assert!(!is_read_only(&[0x00, 0x87, 0x08, 0x9B]));
    }

    #[test]
    fn get_response_on_the_commands_channel() {
        assert_eq!(channel_cla(0x00), 0x00);
        assert_eq!(channel_cla(0x10), 0x00);
        assert_eq!(channel_cla(0x01), 0x01);
        assert_eq!(channel_cla(0x81), 0x01);
    }
}
