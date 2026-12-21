// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! A management key typed by the user, and the algorithm of a new one
//! (spec 0060): the key given sets the algorithm, Enter gets the strongest
//! the device supports, `--management-key-algorithm` forces one; all is
//! checked before anything is sent to the device.

use anyhow::Result;
use yb_core::auxiliaries::is_factory_key_bytes;
use yb_core::errors::YbError;
use yb_core::piv::DeviceFamily;
use yb_core::{Context, MgmtAlgo, Zeroizing};

use crate::cli::text::short_name;

/// `--management-key-algorithm` (spec 0060 S3).
#[derive(clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgorithmArg {
    Aes128,
    Aes192,
    Aes256,
    #[value(name = "3des")]
    Tdes,
}

impl AlgorithmArg {
    pub fn algo(self) -> MgmtAlgo {
        match self {
            Self::Aes128 => MgmtAlgo::Aes128,
            Self::Aes192 => MgmtAlgo::Aes192,
            Self::Aes256 => MgmtAlgo::Aes256,
            Self::Tdes => MgmtAlgo::Tdes,
        }
    }
}

/// The flag's spelling of `algo`, for messages.
fn flag_name(algo: MgmtAlgo) -> &'static str {
    match algo {
        MgmtAlgo::Aes128 => "aes128",
        MgmtAlgo::Aes192 => "aes192",
        MgmtAlgo::Aes256 => "aes256",
        MgmtAlgo::Tdes => "3des",
    }
}

/// "16 characters or 32 hex digits".
fn forms_of(algo: MgmtAlgo) -> String {
    format!(
        "{} characters or {} hex digits",
        algo.key_len(),
        2 * algo.key_len()
    )
}

/// What a new management key may be on one device (spec 0060 S5).
#[derive(Debug, Clone)]
pub struct KeyRules {
    pub family: DeviceFamily,
    /// The algorithms the device supports, strongest first.
    pub allowed: Vec<MgmtAlgo>,
    /// `--management-key-algorithm`, checked against `allowed`.
    pub forced: Option<MgmtAlgo>,
}

impl KeyRules {
    /// The rules of the device of `ctx`; an algorithm forced that the
    /// device doesn't support is refused here, before anything is sent
    /// (spec 0060 S3, S6).
    pub fn for_device(ctx: &Context, forced: Option<MgmtAlgo>) -> Result<Self> {
        let current = ctx.piv.management_key_algorithm(&ctx.reader)?;
        let rules = Self::new(ctx.family(), ctx.firmware(), current, forced);
        if let Some(algo) = forced {
            if !rules.allowed.contains(&algo) {
                return Err(YbError::new(format!(
                    "this {} doesn't accept {} management keys",
                    short_name(ctx.family()),
                    algo.name()
                ))
                .why(rules.accepted_text())
                .into());
            }
        }
        Ok(rules)
    }

    pub fn new(
        family: DeviceFamily,
        firmware: &str,
        current: MgmtAlgo,
        forced: Option<MgmtAlgo>,
    ) -> Self {
        Self {
            family,
            allowed: family.management_algorithms(firmware, current),
            forced,
        }
    }

    /// The algorithm of a random key: the one forced, else the strongest
    /// (spec 0060 S2).
    pub fn random_algo(&self) -> MgmtAlgo {
        self.forced.unwrap_or_else(|| {
            self.allowed
                .iter()
                .copied()
                .find(|a| *a != MgmtAlgo::Tdes)
                .unwrap_or(self.allowed[0])
        })
    }

    /// The algorithms a typed key may get: the one forced, else those the
    /// device supports but 3DES, unless it supports only 3DES.
    fn typed(&self) -> Vec<MgmtAlgo> {
        if let Some(algo) = self.forced {
            return vec![algo];
        }
        let aes: Vec<MgmtAlgo> = self
            .allowed
            .iter()
            .copied()
            .filter(|a| *a != MgmtAlgo::Tdes)
            .collect();
        if aes.is_empty() {
            self.allowed.clone()
        } else {
            aes
        }
    }

    /// The forms a typed key may take, for the prompt: "16 characters or
    /// 32 hex digits", or "16, 24 or 32 characters, or 32, 48 or 64 hex
    /// digits".
    pub fn forms(&self) -> String {
        let mut lens: Vec<usize> = self.typed().iter().map(|a| a.key_len()).collect();
        lens.sort_unstable();
        lens.dedup();
        match lens.as_slice() {
            [len] => format!("{len} characters or {} hex digits", 2 * len),
            _ => {
                let list = |values: Vec<String>| match values.split_last() {
                    Some((last, rest)) => format!("{} or {last}", rest.join(", ")),
                    None => String::new(),
                };
                format!(
                    "{} characters, or {} hex digits",
                    list(lens.iter().map(|l| l.to_string()).collect()),
                    list(lens.iter().map(|l| (2 * l).to_string()).collect())
                )
            }
        }
    }

    /// "This eToken accepts only AES-128 keys: 16 characters or 32 hex
    /// digits, or Enter for a random one." (spec 0060 S4).
    fn accepted_text(&self) -> String {
        let typed = self.typed();
        let names: Vec<&str> = typed.iter().map(|a| a.name()).collect();
        let only = if typed.len() == 1 { "only " } else { "" };
        format!(
            "This {} accepts {only}{} keys: {}, or Enter for a random one.",
            short_name(self.family),
            names.join(", "),
            self.forms()
        )
    }

    /// What a key of the wrong length hears (spec 0060 S4).
    fn length_text(&self) -> String {
        match self.forced {
            Some(algo) => format!(
                "With --management-key-algorithm {}, a new key has {}.",
                flag_name(algo),
                forms_of(algo)
            ),
            None if self.typed().len() == 3 => format!("A management key has {}.", self.forms()),
            None => format!(
                "A management key has {} on this {}.",
                self.forms(),
                short_name(self.family)
            ),
        }
    }

    /// A new key typed by the user: its bytes and algorithm, or what to
    /// tell them (nothing is sent before).  The factory key is refused in
    /// every form (spec 0059 S1).
    pub fn parse(
        &self,
        input: &str,
    ) -> std::result::Result<(Zeroizing<Vec<u8>>, MgmtAlgo), String> {
        let bytes = key_bytes(input).map_err(|e| match e {
            KeyTextError::OddHex => self.length_text(),
            KeyTextError::NonAscii => {
                "A management key has ASCII characters only (or hex digits).".to_owned()
            }
        })?;
        let typed = self.typed();
        let algo = match (self.forced, bytes.len()) {
            (Some(algo), len) if len == algo.key_len() => algo,
            (Some(_), _) => return Err(self.length_text()),
            (None, 16) => MgmtAlgo::Aes128,
            (None, 24) if typed == [MgmtAlgo::Tdes] => MgmtAlgo::Tdes,
            (None, 24) => MgmtAlgo::Aes192,
            (None, 32) => MgmtAlgo::Aes256,
            (None, _) => return Err(self.length_text()),
        };
        if !typed.contains(&algo) {
            return Err(self.accepted_text());
        }
        if is_factory_key_bytes(&bytes) {
            return Err(FACTORY_REFUSED.to_owned());
        }
        Ok((bytes, algo))
    }
}

/// What a new key equal to the factory key hears (spec 0059 S1).
pub const FACTORY_REFUSED: &str = "That is the factory key: choose another.";

/// Why a typed key has no bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyTextError {
    /// Hex with an odd number of digits: no key has that length.
    OddHex,
    /// A character outside ASCII.
    NonAscii,
}

/// A typed key's bytes (spec 0060 S1): hex when it has only hex digits and
/// spaces (spaces removed), else raw characters, each one byte (ASCII
/// only, as SafeNet Authentication Client).
pub fn key_bytes(input: &str) -> std::result::Result<Zeroizing<Vec<u8>>, KeyTextError> {
    let is_hex = input.chars().any(|c| c.is_ascii_hexdigit())
        && input.chars().all(|c| c.is_ascii_hexdigit() || c == ' ');
    if is_hex {
        let digits: Zeroizing<String> =
            Zeroizing::new(input.chars().filter(|c| *c != ' ').collect());
        return hex::decode(digits.as_bytes())
            .map(Zeroizing::new)
            .map_err(|_| KeyTextError::OddHex);
    }
    if !input.is_ascii() {
        return Err(KeyTextError::NonAscii);
    }
    Ok(Zeroizing::new(input.as_bytes().to_vec()))
}

/// The current key, typed in the device's current algorithm (spec 0060,
/// non-goals): hex, or raw characters, of that algorithm's length.
/// Returns the key as hex.
pub fn parse_current(
    input: &str,
    algo: MgmtAlgo,
) -> std::result::Result<Zeroizing<String>, String> {
    let article = if algo == MgmtAlgo::Tdes { "a" } else { "an" };
    let wrong = || {
        format!(
            "That isn't {article} {} key: {}.",
            algo.name(),
            forms_of(algo)
        )
    };
    let bytes = key_bytes(input).map_err(|_| wrong())?;
    if bytes.len() != algo.key_len() {
        return Err(wrong());
    }
    Ok(Zeroizing::new(hex::encode(&*bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use MgmtAlgo::*;

    fn etoken() -> KeyRules {
        KeyRules::new(DeviceFamily::ETokenFusion, "v4.00", Aes128, None)
    }

    fn yubikey(forced: Option<MgmtAlgo>) -> KeyRules {
        KeyRules::new(DeviceFamily::YubiKey, "5.4.3", Tdes, forced)
    }

    #[test]
    fn the_length_sets_the_algorithm() {
        let y = yubikey(None);
        assert_eq!(y.parse("sixteen chars ok").unwrap().1, Aes128);
        // 32 characters, all hex digits: hex, AES-128 (spec 0060 S1).
        assert_eq!(y.parse(&"9f".repeat(16)).unwrap().1, Aes128);
        assert_eq!(
            y.parse("a1b2c3d4e5f60718 293a4b5c6d7e8f90").unwrap().1,
            Aes128
        );
        assert_eq!(y.parse(&"ab".repeat(24)).unwrap().1, Aes192);
        assert_eq!(y.parse(&"cd".repeat(32)).unwrap().1, Aes256);
        assert_eq!(y.parse("my own 24-char key here!").unwrap().1, Aes192);
        assert_eq!(
            y.parse("this is a 32-character key text!").unwrap().1,
            Aes256
        );
        assert_eq!(y.random_algo(), Aes256);
        assert_eq!(
            y.forms(),
            "16, 24 or 32 characters, or 32, 48 or 64 hex digits"
        );
        assert_eq!(
            y.parse("short").unwrap_err(),
            "A management key has 16, 24 or 32 characters, or 32, 48 or 64 hex digits."
        );
    }

    #[test]
    fn an_etoken_keeps_its_algorithm() {
        let e = etoken();
        assert_eq!(e.forms(), "16 characters or 32 hex digits");
        assert_eq!(e.random_algo(), Aes128);
        assert_eq!(e.parse("sixteen chars ok").unwrap().1, Aes128);
        assert_eq!(
            e.parse(&"ab".repeat(24)).unwrap_err(),
            "This eToken accepts only AES-128 keys: 16 characters or 32 hex digits, or Enter \
             for a random one."
        );
        assert_eq!(
            e.parse("abc").unwrap_err(),
            "A management key has 16 characters or 32 hex digits on this eToken."
        );
        // A token personalized with AES-256: that size only.
        let e256 = KeyRules::new(DeviceFamily::ETokenFusion, "v4.00", Aes256, None);
        assert_eq!(e256.random_algo(), Aes256);
        assert!(e256.parse("0123456789abcdef").is_err());
    }

    #[test]
    fn a_forced_algorithm() {
        let y = yubikey(Some(Aes128));
        assert_eq!(y.random_algo(), Aes128);
        assert_eq!(
            y.parse(&"ab".repeat(32)).unwrap_err(),
            "With --management-key-algorithm aes128, a new key has 16 characters or 32 hex \
             digits."
        );
        let t = yubikey(Some(Tdes));
        assert_eq!(t.parse(&"ab".repeat(24)).unwrap().1, Tdes);
        let old = KeyRules::new(DeviceFamily::YubiKey, "5.2.7", Tdes, None);
        assert_eq!(old.random_algo(), Tdes);
        assert_eq!(old.parse(&"ab".repeat(24)).unwrap().1, Tdes);
    }

    #[test]
    fn the_factory_key_is_refused_in_every_form() {
        let y = yubikey(None);
        for key in [
            "010203040506070801020304050607080102030405060708",
            "0102030405060708 0102030405060708 0102030405060708",
            "01020304050607080102030405060708",
            &"0102030405060708".repeat(4),
        ] {
            assert_eq!(y.parse(key).unwrap_err(), FACTORY_REFUSED, "{key}");
        }
        assert_eq!(
            etoken()
                .parse("01020304050607080102030405060708")
                .unwrap_err(),
            FACTORY_REFUSED
        );
    }

    #[test]
    fn malformed_input() {
        assert_eq!(key_bytes("abc").unwrap_err(), KeyTextError::OddHex);
        assert_eq!(
            key_bytes("clé de seize car").unwrap_err(),
            KeyTextError::NonAscii
        );
        assert_eq!(
            parse_current("", Aes128).unwrap_err(),
            "That isn't an AES-128 key: 16 characters or 32 hex digits."
        );
        assert_eq!(
            &*parse_current("0102 0304 0506 0708 0102 0304 0506 0708", Aes128).unwrap(),
            "01020304050607080102030405060708"
        );
    }
}
