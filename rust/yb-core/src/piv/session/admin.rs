// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! The Thales eToken Fusion's admin applet (spec 0054 S2, S13.3): selected
//! on logical channel 1, it reports the version, the free memory, the lists
//! of objects and key containers, each one's metadata (state, sizes, tries,
//! PIN policy), and why a new PIN was refused.  Every command here is
//! read-only.

use super::transport::PcscSession;
use crate::errors::CardOp;
use anyhow::{bail, Result};

/// SELECT of the admin applet on logical channel 1 (no Le, as SAC sends
/// it; the channel opens implicitly).
const SELECT_ADMIN: [u8; 16] = [
    0x01, 0xA4, 0x04, 0x00, 0x0B, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x02, 0x00,
];

/// Internal tags of the PIN, the PUK and the management key (9B).
pub(crate) const TAG_PIN: u32 = 0xFF_8180;
pub(crate) const TAG_PUK: u32 = 0xFF_8181;
pub(crate) const TAG_MGMT: u32 = 0xFF_840B;

/// A data object's or key container's state (metadata tag `8A`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ObjectState {
    /// `03`: empty.
    Empty,
    /// `05`: holds data, or a key.
    Present,
    /// `04`: deactivated (e.g. after a refused GENERATE).
    Deactivated,
    Other(u8),
}

impl ObjectState {
    fn from_byte(b: u8) -> Self {
        match b {
            0x03 => Self::Empty,
            0x05 => Self::Present,
            0x04 => Self::Deactivated,
            other => Self::Other(other),
        }
    }
}

/// An object's or credential's metadata (the `E2` template).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Metadata {
    /// `84`: the object's real tag (e.g. `5FC109` for `FFF309`).
    pub real_tag: Option<u32>,
    /// `8A`: state.
    pub state: Option<u8>,
    /// `80`: maximum size (objects), or the key's algorithm (9B).
    pub max_or_algo: Option<u32>,
    /// `81`: size of the last write; meaningful only in state `05`.
    pub last_size: Option<u32>,
    /// `9A`: maximum tries.
    pub max_tries: Option<u8>,
    /// `9B`: remaining tries.
    pub tries_left: Option<u8>,
    /// `91`: PIN/PUK policy (20 bytes).
    pub policy: Option<Vec<u8>>,
}

impl Metadata {
    pub(crate) fn state(&self) -> Option<ObjectState> {
        self.state.map(ObjectState::from_byte)
    }

    /// The tries left and the maximum, when both are reported.
    pub(crate) fn tries(&self) -> Option<(u8, u8)> {
        Some((self.tries_left?, self.max_tries?))
    }
}

/// Parse a metadata reply: an `E2` template (access rules, real tag,
/// state, sizes), followed, for credentials and key containers, by sibling
/// TLVs (tries, algorithm, policy) outside the template (recorded replies).
/// Tags are one byte; lengths one byte or `81`/`82`-prefixed.
pub(crate) fn parse_metadata(data: &[u8]) -> Result<Metadata> {
    if data.first() != Some(&0xE2) {
        bail!("eToken metadata: expected template E2");
    }
    let mut md = Metadata::default();
    collect_metadata(data, &mut md)?;
    Ok(md)
}

fn collect_metadata(data: &[u8], md: &mut Metadata) -> Result<()> {
    let mut rest = data;
    while let Some((&tag, after)) = rest.split_first() {
        let (value, after) = take_length(after)?;
        let number = || value.iter().fold(0u32, |n, b| (n << 8) | u32::from(*b));
        match tag {
            0xE2 => collect_metadata(value, md)?,
            0x84 => md.real_tag = Some(number()),
            0x8A => md.state = value.first().copied(),
            0x80 => md.max_or_algo = Some(number()),
            0x81 => md.last_size = Some(number()),
            0x9A => md.max_tries = value.first().copied(),
            0x9B => md.tries_left = value.first().copied(),
            0x91 => md.policy = Some(value.to_vec()),
            _ => {}
        }
        rest = after;
    }
    Ok(())
}

/// Split a BER length (`< 80`, `81 xx` or `82 xx xx`) and its value off
/// `data`; return the value and what follows.
fn take_length(data: &[u8]) -> Result<(&[u8], &[u8])> {
    let (len, rest) = match data {
        [l, rest @ ..] if *l < 0x80 => (usize::from(*l), rest),
        [0x81, l, rest @ ..] => (usize::from(*l), rest),
        [0x82, h, l, rest @ ..] => ((usize::from(*h) << 8) | usize::from(*l), rest),
        _ => bail!("eToken metadata: bad length"),
    };
    if rest.len() < len {
        bail!("eToken metadata: truncated value");
    }
    Ok(rest.split_at(len))
}

/// A PIN or PUK policy (metadata `91`, spec 0054 "What we know").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PinPolicy {
    pub min_len: u8,
    pub max_len: u8,
    /// Allowed character sets: `01` digits, `02` upper case, `04` lower
    /// case, `08` other ASCII, `10` non-ASCII; `00`: any.
    pub charsets: u8,
}

impl PinPolicy {
    pub(crate) fn parse(raw: &[u8]) -> Option<Self> {
        match raw {
            [_, min_len, max_len, charsets, ..] => Some(Self {
                min_len: *min_len,
                max_len: *max_len,
                charsets: *charsets,
            }),
            _ => None,
        }
    }

    /// Why `value` breaks this policy, if it does: checked before sending,
    /// so that a policy refusal never costs a try (spec 0054 S8).
    pub(crate) fn violation(&self, value: &str) -> Option<String> {
        let len = value.len();
        if len < usize::from(self.min_len) || len > usize::from(self.max_len) {
            return Some(if self.min_len == self.max_len {
                format!("it must be exactly {} characters long", self.min_len)
            } else {
                format!(
                    "it must be {} to {} characters long",
                    self.min_len, self.max_len
                )
            });
        }
        if self.charsets == 0 {
            return None;
        }
        let allowed = |c: char| {
            let set = if c.is_ascii_digit() {
                0x01
            } else if c.is_ascii_uppercase() {
                0x02
            } else if c.is_ascii_lowercase() {
                0x04
            } else if c.is_ascii() {
                0x08
            } else {
                0x10
            };
            self.charsets & set != 0
        };
        if value.chars().all(allowed) {
            None
        } else if self.charsets == 0x01 {
            Some("it must have digits only".to_owned())
        } else {
            Some("it has characters this token doesn't allow".to_owned())
        }
    }
}

/// Why a new PIN was refused (`81 26` reply byte, spec 0054 S8).
pub(crate) fn pin_refusal_reason(code: u8) -> &'static str {
    match code {
        0x01 => "too short",
        0x02 => "too long",
        0x03 => "characters not allowed",
        0x04 => "a mandatory character set is missing",
        0x05 | 0x06 => "not complex enough",
        0x07 => "too many adjacent repeats",
        0x08 => "used recently (history)",
        0x09 => "a sequence that is too long",
        0x0A => "too many adjacent identical characters",
        0x0B => "try limit reached",
        _ => "refused by the token's policy",
    }
}

impl PcscSession {
    /// Select the admin applet on channel 1, once per session.  Channel 0
    /// (PIV) keeps its security state (tested).
    pub(crate) fn select_admin(&mut self) -> Result<()> {
        if !self.admin_selected {
            self.transmit_check(&SELECT_ADMIN, CardOp::Command)?;
            self.admin_selected = true;
        }
        Ok(())
    }

    /// The admin applet's version ("v4.00"); fails on a token without it.
    pub(crate) fn admin_version(&mut self) -> Result<String> {
        self.select_admin()?;
        let resp = self.transmit_check(&[0x81, 0xCB, 0xDF, 0x30, 0x08], CardOp::Command)?;
        match resp.as_slice() {
            [0xDF, 0x30, len, rest @ ..] if rest.len() >= usize::from(*len) => {
                Ok(String::from_utf8_lossy(&rest[..usize::from(*len)]).into_owned())
            }
            _ => bail!("eToken admin applet: unexpected version reply"),
        }
    }

    /// Free memory in bytes (`DF39`).
    pub(crate) fn admin_free_memory(&mut self) -> Result<usize> {
        self.select_admin()?;
        let resp = self.transmit_check(&[0x81, 0xCB, 0xDF, 0x39, 0x04], CardOp::Command)?;
        match resp.as_slice() {
            [a, b, c, d] => Ok(u32::from_be_bytes([*a, *b, *c, *d]) as usize),
            _ => bail!("eToken admin applet: unexpected free-memory reply"),
        }
    }

    /// The internal tags of the data objects (`DF34`) or key containers
    /// (`DF35`): a plain list of 3-byte tags (tested).
    pub(crate) fn admin_list(&mut self, which: u8) -> Result<Vec<u32>> {
        self.select_admin()?;
        let resp = self.transmit_check(&[0x81, 0xCB, 0xDF, which, 0x00], CardOp::Command)?;
        if resp.len() % 3 != 0 {
            bail!("eToken admin applet: list of odd length");
        }
        Ok(resp
            .chunks(3)
            .map(|t| u32::from_be_bytes([0, t[0], t[1], t[2]]))
            .collect())
    }

    /// The metadata of the object, key container or credential with
    /// internal tag `tag`.
    pub(crate) fn admin_metadata(&mut self, tag: u32) -> Result<Metadata> {
        self.select_admin()?;
        let t = tag.to_be_bytes();
        let apdu = [
            0x81, 0xCB, 0x3F, 0xFF, 0x05, 0x4D, 0x03, t[1], t[2], t[3], 0x00,
        ];
        let resp = self.transmit_check(&apdu, CardOp::Command)?;
        parse_metadata(&resp)
    }

    /// Why the token refused a new PIN (`81 26`): one byte, see
    /// [`pin_refusal_reason`].  No authentication needed.
    pub(crate) fn admin_pin_refusal(&mut self) -> Result<u8> {
        self.select_admin()?;
        let resp = self.transmit_check(&[0x81, 0x26, 0x00, 0x00, 0x00], CardOp::Command)?;
        resp.first()
            .copied()
            .ok_or_else(|| anyhow::anyhow!("eToken admin applet: empty PIN-refusal reply"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        hex::decode(s.split_whitespace().collect::<String>()).unwrap()
    }

    /// Replies recorded on the stock token (probe logs, 2026-12-18).
    #[test]
    fn parses_recorded_metadata() {
        let printed = parse_metadata(&hex(
            "E2 1F A0 09 8C 03 83 02 01 A1 02 81 09 83 02 30 01 84 03 5F C1 09 8A 01 03 80 02 7F FB 81 02 00 00",
        ))
        .unwrap();
        assert_eq!(printed.real_tag, Some(0x5F_C109));
        assert_eq!(printed.state(), Some(ObjectState::Empty));
        assert_eq!(printed.max_or_algo, Some(32_763));
        assert_eq!(printed.last_size, Some(0));

        let mgmt = parse_metadata(&hex(
            "E2 15 A0 0D 8C 05 E3 00 00 02 FF A1 04 E2 FF FF FF 83 01 9B 8A 01 05 9A 01 10 9B 01 10 99 02 FF FF 9C 02 FF FF 80 01 08",
        ))
        .unwrap();
        assert_eq!(mgmt.tries(), Some((16, 16)));
        assert_eq!(mgmt.max_or_algo, Some(0x08));

        let pin = parse_metadata(&hex(
            "E2 10 A0 0B 8C 04 F0 00 00 00 A1 03 E0 07 07 83 01 80 9A 01 05 9B 01 05 99 01 FF \
             9C 01 FF 9D 01 81 9E 01 A5 91 14 00 06 08 01 AA 00 08 08 55 00 00 08 08 00 00 00 AA \
             00 00 00",
        ))
        .unwrap();
        assert_eq!(pin.tries(), Some((5, 5)));
        let policy = PinPolicy::parse(pin.policy.as_deref().unwrap()).unwrap();
        assert_eq!((policy.min_len, policy.max_len, policy.charsets), (6, 8, 1));
    }

    #[test]
    fn pin_policy_checks_before_sending() {
        let pin = PinPolicy {
            min_len: 6,
            max_len: 8,
            charsets: 0x01,
        };
        assert_eq!(pin.violation("654321"), None);
        assert!(pin.violation("12345").is_some());
        assert!(pin.violation("123456789").is_some());
        assert_eq!(
            pin.violation("abcdef").as_deref(),
            Some("it must have digits only")
        );
        let puk = PinPolicy {
            min_len: 8,
            max_len: 8,
            charsets: 0,
        };
        assert_eq!(puk.violation("ab#dEf12"), None);
        assert_eq!(
            puk.violation("1234567").as_deref(),
            Some("it must be exactly 8 characters long")
        );
    }
}
