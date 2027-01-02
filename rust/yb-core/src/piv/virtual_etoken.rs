// SPDX-FileCopyrightText: 2026, 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! A virtual Thales eToken Fusion at the APDU level (spec 0054 S12,
//! S13.7): a [`CardTransport`] that answers the commands yb sends as the
//! stock token does (every behavior below was measured on it), so that
//! tier-1 tests run yb's real eToken code in `HardwarePiv` and
//! `PcscSession`, not a model of it.
//!
//! Its state is serializable: a fixture file (`family: etoken`) shares it
//! between the test process and the `yb` processes it starts, in builds
//! with the `test-fixture` feature only (invariant 0012).
//!
//! # WARNING
//! Disposable test key material only.

use crate::piv::lock::{HeldConnection, SimulatedLock};
use crate::piv::session::CardTransport;
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// The virtual token's reader name (a USB serial in parentheses, as a
/// real eToken's).
pub const VIRTUAL_ETOKEN_READER: &str = "SafeNet eToken Fusion (VIRTUAL00001 0) 00 00";

/// Free memory of a fresh token, in bytes (the stock tokens settle there).
const MEMORY: usize = 110_316;
/// The largest object the token accepts.
const MAX_OBJECT: usize = 32_763;
/// Memory a key container's curve parameters and key take (P-256).
const KEY_COST: usize = 688;

const PIN_POLICY: [u8; 20] = [
    0x00, 0x06, 0x08, 0x01, 0xAA, 0x00, 0x08, 0x08, 0x55, 0x00, 0x00, 0x08, 0x08, 0x00, 0x00, 0x00,
    0xAA, 0x00, 0x00, 0x00,
];
const PUK_POLICY: [u8; 20] = [
    0x00, 0x08, 0x08, 0x00, 0xAA, 0x00, 0x08, 0x08, 0x55, 0x00, 0x00, 0x08, 0x08, 0x00, 0x00, 0x00,
    0xAA, 0x00, 0x00, 0x00,
];

/// What persists on the token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtualETokenState {
    /// Always `etoken`: how a fixture file names this kind of token.
    pub family: String,
    /// The printed serial (`5FFF13`).
    pub serial: String,
    pub pin: String,
    pub puk: String,
    pub pin_tries: u8,
    pub puk_tries: u8,
    /// The management key, as hex (16 bytes: AES-128, the stock
    /// token's).
    pub management_key: String,
    pub management_key_tries: u8,
    /// The management key's algorithm (`08` AES-128, `0A` AES-192, `0C`
    /// AES-256): a token personalized with another one (spec 0060 S6).
    #[serde(default = "default_management_key_alg")]
    pub management_key_alg: u8,
    /// The management key container's life cycle (metadata `8A`): `05`
    /// active, `04` deactivated by a refused key write (spec 0060 S6,
    /// measured on 433RFL61 on 2026-12-21).
    #[serde(default = "default_management_key_state")]
    pub management_key_state: u8,
    /// Data objects with content, by real tag (hex), as hex.
    #[serde(default)]
    pub objects: BTreeMap<String, String>,
    /// Key containers holding a key: slot container (hex) → private
    /// scalar (hex).
    #[serde(default)]
    pub keys: BTreeMap<String, String>,
    /// Containers with curve parameters loaded: container (hex) → how many.
    #[serde(default)]
    pub params: BTreeMap<String, u8>,
    /// Bytes allocated once and for good by first uses (not modeled further).
    #[serde(default)]
    pub reserved: usize,
    /// Each object's allocation (hex tag → bytes): its largest content
    /// plus 12, kept until the object is deleted (measured).
    #[serde(default)]
    pub allocations: BTreeMap<String, usize>,
}

/// What a simulated eToken's USB bridge does with a `GetSlotStatus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimBridge {
    /// Answers it.
    #[default]
    Healthy,
    /// Doesn't accept it (wedged).
    Wedged,
    /// Accepts it, and answers when a pending FIDO2 request ends
    /// (`busy_ends_ms` after the command; 0: never).
    Busy,
    /// Answers with an older command's reply (a yb killed in its wait).
    Stale,
}

/// What pcscd shows of a simulated eToken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimPcsc {
    #[default]
    Working,
    Unavailable,
    NotListed,
    NoService,
}

fn yes() -> bool {
    true
}

fn a_minute() -> u64 {
    60_000
}

/// A simulated lock-up (spec 0064 S6, S7), and the record of what yb did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimLockUp {
    #[serde(default)]
    pub bridge: SimBridge,
    #[serde(default)]
    pub busy_ends_ms: u64,
    /// pcscd holds the CCID interface (it runs and set the token up).
    #[serde(default)]
    pub pcscd_holds: bool,
    #[serde(default)]
    pub pcsc: SimPcsc,
    /// yb may open the USB device for writing (the udev rule).
    #[serde(default = "yes")]
    pub access: bool,
    /// The reset brings the bridge back.
    #[serde(default = "yes")]
    pub reset_works: bool,
    /// After a reset, pcscd lists the token (false: a pcscd that failed to
    /// set it up never retries).
    #[serde(default = "yes")]
    pub listed_after_reset: bool,
    #[serde(default = "a_minute")]
    pub connected_ms: u64,
    /// The busy wait, in ms (35 s by default).
    #[serde(default)]
    pub busy_wait_ms: Option<u64>,
    /// Record: `GetSlotStatus` commands sent, drains, resets, read-only
    /// hidraw opens.
    #[serde(default)]
    pub commands: u32,
    #[serde(default)]
    pub drains: u32,
    #[serde(default)]
    pub resets: u32,
    #[serde(default)]
    pub hidraw_opens: u32,
}

/// A fixture file's simulated lock-up (its `lock_up:` key, beside the
/// token's state), if any.
pub fn lock_up_from_yaml(text: &str) -> Option<SimLockUp> {
    #[derive(Deserialize)]
    struct Fixture {
        #[serde(default)]
        lock_up: Option<SimLockUp>,
    }
    serde_yaml::from_str::<Fixture>(text).ok()?.lock_up
}

impl SimLockUp {
    /// Whether PC/SC lists a usable token (else discovery doesn't see it).
    pub fn visible(&self) -> bool {
        self.pcsc == SimPcsc::Working && self.bridge == SimBridge::Healthy
    }
}

impl Default for VirtualETokenState {
    fn default() -> Self {
        let mut objects = BTreeMap::new();
        objects.insert("5fff13".to_owned(), hex::encode("VIRT0001"));
        objects.insert(
            "5fff12".to_owned(),
            "ffff0006040001af7880001101".to_owned()
                + &format!("{:02x}", "eToken Fusion NFC PIV".len())
                + &hex::encode("eToken Fusion NFC PIV")
                + "800011020d"
                + &hex::encode("FUSANPIV40F21"),
        );
        Self {
            family: "etoken".to_owned(),
            serial: "VIRT0001".to_owned(),
            pin: "123456".to_owned(),
            puk: "12345678".to_owned(),
            pin_tries: 5,
            puk_tries: 5,
            management_key: "01020304050607080102030405060708".to_owned(),
            management_key_tries: 16,
            management_key_alg: default_management_key_alg(),
            management_key_state: default_management_key_state(),
            objects,
            keys: BTreeMap::new(),
            params: BTreeMap::new(),
            reserved: 0,
            allocations: BTreeMap::new(),
        }
    }
}

fn default_management_key_alg() -> u8 {
    0x08
}

fn default_management_key_state() -> u8 {
    0x05
}

/// The management key's algorithm of a virtual token (`08`, `0A`, `0C`).
fn mgmt_algo(alg: u8) -> Option<crate::piv::MgmtAlgo> {
    match crate::piv::MgmtAlgo::from_id(alg)? {
        crate::piv::MgmtAlgo::Tdes => None,
        algo => Some(algo),
    }
}

impl VirtualETokenState {
    /// Load a fixture file's state.
    pub fn from_yaml(text: &str) -> Result<Self> {
        let state: Self =
            serde_yaml::from_str(text).map_err(|e| anyhow!("parsing fixture: {e}"))?;
        if state.family != "etoken" {
            anyhow::bail!("not a virtual eToken fixture");
        }
        Ok(state)
    }

    pub fn to_yaml(&self) -> Result<String> {
        Ok(serde_yaml::to_string(self)?)
    }

    /// The state with a simulated lock-up beside it, under `lock_up:`
    /// (spec 0064 S6), as a fixture file holds them.
    pub fn to_yaml_with(&self, lock_up: Option<&SimLockUp>) -> Result<String> {
        let mut value = serde_yaml::to_value(self)?;
        if let (Some(lock_up), serde_yaml::Value::Mapping(map)) = (lock_up, &mut value) {
            map.insert("lock_up".into(), serde_yaml::to_value(lock_up)?);
        }
        Ok(serde_yaml::to_string(&value)?)
    }

    fn free_memory(&self) -> usize {
        let objects: usize = self
            .objects
            .keys()
            .map(|tag| {
                let len = self.objects[tag].len() / 2;
                self.allocations.get(tag).copied().unwrap_or(len).max(len)
            })
            .sum();
        MEMORY.saturating_sub(objects + self.keys.len() * KEY_COST + self.reserved)
    }

    fn object(&self, tag: u32) -> Option<Vec<u8>> {
        self.objects
            .get(&format!("{tag:06x}"))
            .map(|v| hex::decode(v).expect("fixture hex"))
    }

    fn key(&self, container: u32) -> Option<p256::SecretKey> {
        let hex = self.keys.get(&format!("{container:06x}"))?;
        p256::SecretKey::from_slice(&hex::decode(hex).ok()?).ok()
    }
}

/// Every data object the stock token lists (`DF34`): real tag → internal
/// tag.  The standard containers map `5FC1xx` → `FFF3xx` (PRINTED is
/// `FFF309`), `5FFF20`–`33` → `FFF360`–`73` and `5FFF40`–`44` →
/// `FFF340`–`44` (measured); the other vendor objects get internal tags of
/// this model's own.
fn data_objects() -> Vec<(u32, u32)> {
    let mut list = Vec::new();
    for low in 0x01..=0x23u32 {
        list.push((0x5F_C100 + low, 0xFF_F300 + low));
    }
    for low in 0x20..=0x33u32 {
        list.push((0x5F_FF00 + low, 0xFF_F340 + low));
    }
    for low in 0x40..=0x44u32 {
        list.push((0x5F_FF00 + low, 0xFF_F300 + low));
    }
    for low in 0x01..=0x14u32 {
        list.push((0x5F_FF00 + low, 0xFF_F380 + low));
    }
    list
}

/// Key containers (`DF35`).
fn key_containers() -> Vec<u32> {
    let mut list = vec![0xFF_900A, 0xFF_900C, 0xFF_900D, 0xFF_900E, 0xFF_9004];
    list.extend(0xFF_9010..=0xFF_9023);
    list.extend([0xFF_840B, 0xFF_840E]);
    list
}

fn slot_of_container(container: u32) -> Option<u8> {
    (0x80..=0x9F).find(|slot| crate::piv::family::etoken::key_container(*slot) == Some(container))
}

/// Objects that need the PIN to be read (`6982` without).
fn needs_pin(tag: u32) -> bool {
    matches!(tag, 0x5F_C103 | 0x5F_C108 | 0x5F_C109)
}

/// One connection's view: the persistent state, shared, and what the card
/// forgets at a reset.
pub struct VirtualETokenTransport {
    state: Arc<Mutex<VirtualETokenState>>,
    /// Every APDU received, in order (tests: what yb sent).
    log: Arc<Mutex<Vec<Vec<u8>>>>,
    pin_verified: bool,
    authenticated: bool,
    challenge: Option<Vec<u8>>,
    /// The PIV applet is selected on channel 0.
    piv_selected: bool,
    /// A chained PUT DATA's data so far.
    chain: Vec<u8>,
    /// The rest of a long reply, served by GET RESPONSE.
    pending: Vec<u8>,
    /// The last PIN-refusal reason (`81 26`).
    refusal: u8,
    /// The card's lock, held while connected, as PC/SC's transaction is
    /// (`None`: a bare connection, for unit tests).
    card: Option<(Arc<SimulatedLock>, HeldConnection)>,
}

impl VirtualETokenTransport {
    pub fn new(state: Arc<Mutex<VirtualETokenState>>) -> Self {
        Self::with_log(state, Arc::default())
    }

    /// A connection that records every APDU it receives in `log`.
    pub fn with_log(state: Arc<Mutex<VirtualETokenState>>, log: Arc<Mutex<Vec<Vec<u8>>>>) -> Self {
        Self {
            state,
            log,
            pin_verified: false,
            authenticated: false,
            challenge: None,
            piv_selected: false,
            chain: Vec::new(),
            pending: Vec::new(),
            refusal: 0,
            card: None,
        }
    }

    /// A connection that records every APDU in `log` and holds `card`'s
    /// lock while open; each command is a point where the lock's scheduler
    /// may let another client run.
    pub(crate) fn with_lock(
        state: Arc<Mutex<VirtualETokenState>>,
        log: Arc<Mutex<Vec<Vec<u8>>>>,
        card: Arc<SimulatedLock>,
    ) -> Result<Self> {
        let held = card.connection()?;
        Ok(Self {
            card: Some((card, held)),
            ..Self::with_log(state, log)
        })
    }

    /// A reply: data and status, cut at 256 bytes with `61xx` as the token
    /// does.
    fn reply(&mut self, mut data: Vec<u8>, sw: u16) -> Vec<u8> {
        if sw == 0x9000 && data.len() > 256 {
            self.pending = data.split_off(256);
            let left = self.pending.len().min(256) as u8;
            data.extend([0x61, if self.pending.len() >= 256 { 0 } else { left }]);
            return data;
        }
        data.extend(sw.to_be_bytes());
        data
    }

    fn sw(&mut self, sw: u16) -> Vec<u8> {
        self.reply(Vec::new(), sw)
    }

    fn handle(&mut self, apdu: &[u8]) -> Vec<u8> {
        let [cla, ins, p1, p2, rest @ ..] = apdu else {
            return self.sw(0x6700);
        };
        let (cla, ins, p1, p2) = (*cla, *ins, *p1, *p2);
        let data: &[u8] = match rest {
            [] | [_] => &[],
            [lc, body @ ..] => &body[..usize::from(*lc).min(body.len())],
        };
        if ins == 0xC0 {
            let take = self.pending.len().min(256);
            let mut chunk: Vec<u8> = self.pending.drain(..take).collect();
            match self.pending.len() {
                0 => chunk.extend([0x90, 0x00]),
                n => chunk.extend([0x61, if n >= 256 { 0 } else { n as u8 }]),
            }
            return chunk;
        }
        self.pending.clear();
        match (cla, ins) {
            (0x00, 0xA4) => self.select(data),
            (0x01, 0xA4)
                if data
                    == [
                        0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x02, 0x00,
                    ] =>
            {
                self.sw(0x9000)
            }
            (0x81, 0xCB) => self.admin_get(p1, p2, data),
            (0x81, 0x26) => {
                let reason = self.refusal;
                self.reply(vec![reason], 0x9000)
            }
            _ if !self.piv_selected => self.sw(0x6985),
            (0x00, 0xF7 | 0xF8 | 0xFD | 0xFB | 0xFF) => self.sw(0x6D00),
            (0x00, 0xCB) => self.get_data(data),
            (0x00 | 0x10, 0xDB) => {
                self.chain.extend_from_slice(data);
                if cla == 0x10 {
                    return self.sw(0x9000);
                }
                let field = std::mem::take(&mut self.chain);
                self.put_data(&field)
            }
            (0x00, 0x87) if p2 == 0x9B => self.mgmt_auth(p1, data),
            (0x00, 0x87) => self.general_authenticate(p2, data),
            (0x00, 0x47) => self.generate(p2),
            (0x00, 0x20) => self.verify(p1, p2, data),
            (0x00, 0x24) => self.change_reference(p2, data),
            (0x00, 0x2C) => self.reset_retry_counter(data),
            _ => self.sw(0x6D00),
        }
    }

    fn select(&mut self, aid: &[u8]) -> Vec<u8> {
        // The short AID is refused; the whole one selects PIV (measured).
        if aid
            == [
                0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
            ]
        {
            self.piv_selected = true;
            // Selecting PIV again ends the management key's authentication.
            self.authenticated = false;
            self.sw(0x9000)
        } else {
            self.sw(0x6A82)
        }
    }

    fn admin_get(&mut self, p1: u8, p2: u8, data: &[u8]) -> Vec<u8> {
        let state = self.state.lock().unwrap().clone();
        match (p1, p2) {
            (0xDF, 0x30) => self.reply(b"\xDF\x30\x05v4.00".to_vec(), 0x9000),
            (0xDF, 0x39) => {
                let free = state.free_memory() as u32;
                self.reply(free.to_be_bytes().to_vec(), 0x9000)
            }
            (0xDF, 0x34) => {
                let list = data_objects()
                    .into_iter()
                    .flat_map(|(_, i)| i.to_be_bytes()[1..].to_vec());
                self.reply(list.collect(), 0x9000)
            }
            (0xDF, 0x35) => {
                let list = key_containers()
                    .into_iter()
                    .flat_map(|t| t.to_be_bytes()[1..].to_vec());
                self.reply(list.collect(), 0x9000)
            }
            (0x3F, 0xFF) => match data {
                [0x4D, 0x03, a, b, c] => {
                    let tag = u32::from_be_bytes([0, *a, *b, *c]);
                    match metadata(&state, tag) {
                        Some(md) => self.reply(md, 0x9000),
                        None => self.sw(0x6A80),
                    }
                }
                _ => self.sw(0x6A80),
            },
            _ => self.sw(0x6A86),
        }
    }

    fn get_data(&mut self, data: &[u8]) -> Vec<u8> {
        let [0x5C, 0x03, a, b, c] = data else {
            return self.sw(0x6A80);
        };
        let tag = u32::from_be_bytes([0, *a, *b, *c]);
        let state = self.state.lock().unwrap().clone();
        if let Some(slot) = slot_of_container(tag) {
            let _ = slot;
            return match state.key(tag) {
                Some(key) => {
                    use p256::elliptic_curve::sec1::ToEncodedPoint;
                    let point = key.public_key().to_encoded_point(false);
                    let inner = crate::piv::tlv::encode_tlv(0x86, point.as_bytes());
                    let mut out = vec![0x7F];
                    out.extend(crate::piv::tlv::encode_tlv(0x49, &inner));
                    self.reply(out, 0x9000)
                }
                None => self.sw(0x6A80),
            };
        }
        if !data_objects().iter().any(|(real, _)| *real == tag) {
            return self.sw(0x6A82);
        }
        if needs_pin(tag) && !self.pin_verified {
            return self.sw(0x6982);
        }
        match state.object(tag) {
            Some(content) => {
                let out = crate::piv::tlv::encode_tlv(0x53, &content);
                self.reply(out, 0x9000)
            }
            None => self.sw(0x6A80),
        }
    }

    fn put_data(&mut self, field: &[u8]) -> Vec<u8> {
        if !self.authenticated {
            return self.sw(0x6982);
        }
        let [0x5C, 0x03, a, b, c, body @ ..] = field else {
            return self.sw(0x6A80);
        };
        let tag = u32::from_be_bytes([0, *a, *b, *c]);
        let mut state = self.state.lock().unwrap();
        // The management key: 7F4A { 80 01 <alg>, 90 <len> <key> }.  The
        // current algorithm and length only: anything else is refused
        // (6A80) and deactivates the key container for good (spec 0060
        // S6, measured).
        if tag == 0xFF_840B {
            let current_len = mgmt_algo(state.management_key_alg).map_or(16, |a| a.key_len());
            return match body {
                [0x7F, 0x4A, _, 0x80, 0x01, alg, 0x90, len, key @ ..]
                    if *alg == state.management_key_alg
                        && usize::from(*len) == current_len
                        && key.len() == current_len =>
                {
                    state.management_key = hex::encode(key);
                    drop(state);
                    self.sw(0x9000)
                }
                [0x7F, 0x4A, ..] => {
                    state.management_key_state = 0x04;
                    drop(state);
                    self.sw(0x6A80)
                }
                _ => {
                    drop(state);
                    self.sw(0x6A80)
                }
            };
        }
        if slot_of_container(tag).is_some() {
            let key = format!("{tag:06x}");
            let sw = match body {
                // Delete: 7F48 00 (private), then 7F49 00 (public).
                [0x7F, 0x48, 0x00] => {
                    state.keys.remove(&key);
                    state.params.remove(&key);
                    0x9000
                }
                [0x7F, 0x49, 0x00] => {
                    state.keys.remove(&key);
                    state.params.remove(&key);
                    0x9000
                }
                // A curve parameter: 7F49 { 80 01 11, <T> <L> <value> }.
                [0x7F, 0x49, _, 0x80, 0x01, 0x11, ..] => {
                    *state.params.entry(key).or_default() += 1;
                    0x9000
                }
                _ => 0x6A80,
            };
            drop(state);
            return self.sw(sw);
        }
        if !data_objects().iter().any(|(real, _)| *real == tag) {
            drop(state);
            return self.sw(0x6A82);
        }
        let content = match crate::piv::tlv::parse_tlv53(body) {
            Ok(c) => c,
            Err(_) => {
                drop(state);
                return self.sw(0x6A80);
            }
        };
        let name = format!("{tag:06x}");
        // Content within the object's allocation reuses it; more grows it
        // (measured).
        let allocated = state.allocations.get(&name).copied().unwrap_or(0);
        let wanted = content.len() + 12;
        // The old content goes first: a refused write leaves the object
        // empty, its memory given back (measured).
        state.objects.remove(&name);
        if content.is_empty() {
            state.allocations.remove(&name);
            drop(state);
            return self.sw(0x9000);
        }
        // The old allocation is counted free once its content is gone.
        if content.len() > MAX_OBJECT || allocated.max(wanted) > state.free_memory() {
            state.allocations.remove(&name);
            drop(state);
            return self.sw(0x6A84);
        }
        state
            .allocations
            .insert(name.clone(), allocated.max(wanted));
        state.objects.insert(name, hex::encode(&content));
        drop(state);
        self.sw(0x9000)
    }

    fn mgmt_auth(&mut self, p1: u8, data: &[u8]) -> Vec<u8> {
        let mut state = self.state.lock().unwrap();
        // A deactivated key container refuses every authentication, and
        // no try is spent (spec 0060 S6, measured).
        let Some(algo) = mgmt_algo(state.management_key_alg)
            .filter(|_| p1 == state.management_key_alg && state.management_key_state == 0x05)
        else {
            drop(state);
            return self.sw(0x6A86);
        };
        if state.management_key_tries == 0 {
            drop(state);
            return self.sw(0x6983);
        }
        match data {
            [0x7C, 0x02, 0x81, 0x00] => {
                let challenge: Vec<u8> = (0..16).map(|_| rand::random::<u8>()).collect();
                self.challenge = Some(challenge.clone());
                let mut out = vec![0x7C, 0x12, 0x81, 0x10];
                out.extend(challenge);
                drop(state);
                self.reply(out, 0x9000)
            }
            [0x7C, 0x12, 0x82, 0x10, response @ ..] if response.len() == 16 => {
                let Some(challenge) = self.challenge.take() else {
                    drop(state);
                    return self.sw(0x6985);
                };
                let key = hex::decode(&state.management_key).expect("fixture hex");
                let expected = crate::piv::tlv::crypto_ecb(
                    algo,
                    &key,
                    &challenge,
                    crate::piv::tlv::EcbDir::Encrypt,
                )
                .expect("the fixture's key fits its algorithm");
                if expected == response {
                    state.management_key_tries = 16;
                    self.authenticated = true;
                    drop(state);
                    self.sw(0x9000)
                } else {
                    state.management_key_tries -= 1;
                    self.authenticated = false;
                    drop(state);
                    self.sw(0x6985)
                }
            }
            _ => {
                drop(state);
                self.sw(0x6A80)
            }
        }
    }

    fn general_authenticate(&mut self, slot: u8, data: &[u8]) -> Vec<u8> {
        let Some(container) = crate::piv::family::etoken::key_container(slot) else {
            return self.sw(0x6A86);
        };
        let Some(key) = self.state.lock().unwrap().key(container) else {
            return self.sw(0x6A86);
        };
        if !self.pin_verified {
            return self.sw(0x6982);
        }
        let inner = match crate::auxiliaries::parse_tlv_flat(data).get(&0x7C) {
            Some(v) => crate::auxiliaries::parse_tlv_flat(v),
            None => return self.sw(0x6A80),
        };
        let result = if let Some(peer) = inner.get(&0x85) {
            let Ok(peer) = p256::PublicKey::from_sec1_bytes(peer) else {
                return self.sw(0x6A80);
            };
            let shared = p256::ecdh::diffie_hellman(key.to_nonzero_scalar(), peer.as_affine());
            shared.raw_secret_bytes().to_vec()
        } else if let Some(digest) = inner.get(&0x81) {
            use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
            let signature: Signature = match SigningKey::from(&key).sign_prehash(digest) {
                Ok(s) => s,
                Err(_) => return self.sw(0x6A80),
            };
            signature.to_der().as_bytes().to_vec()
        } else {
            return self.sw(0x6A80);
        };
        let out = crate::piv::tlv::encode_tlv(0x7C, &crate::piv::tlv::encode_tlv(0x82, &result));
        self.reply(out, 0x9000)
    }

    fn generate(&mut self, slot: u8) -> Vec<u8> {
        if !self.authenticated {
            return self.sw(0x6982);
        }
        // On-card generation only in 9A, 9C, 9D (measured: 6982 in 82).
        if !matches!(slot, 0x9A | 0x9C | 0x9D) {
            return self.sw(0x6982);
        }
        let container = crate::piv::family::etoken::key_container(slot).expect("PIV slot");
        let name = format!("{container:06x}");
        let mut state = self.state.lock().unwrap();
        // Without the six curve parameters: 6A80 (measured).
        if state.params.get(&name).copied().unwrap_or(0) < 6 {
            drop(state);
            return self.sw(0x6A80);
        }
        if state.free_memory() < KEY_COST {
            drop(state);
            return self.sw(0x6A84);
        }
        let key = p256::SecretKey::random(&mut rand::thread_rng());
        state.keys.insert(name, hex::encode(key.to_bytes()));
        drop(state);
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let point = key.public_key().to_encoded_point(false);
        let mut out = vec![0x7F];
        out.extend(crate::piv::tlv::encode_tlv(
            0x49,
            &crate::piv::tlv::encode_tlv(0x86, point.as_bytes()),
        ));
        self.reply(out, 0x9000)
    }

    fn verify(&mut self, p1: u8, p2: u8, data: &[u8]) -> Vec<u8> {
        // 00 20 FF 80: the PIN "logout" (measured).
        if p1 == 0xFF {
            self.pin_verified = false;
            return self.sw(0x9000);
        }
        if p2 != 0x80 {
            return self.sw(0x6A88);
        }
        let mut state = self.state.lock().unwrap();
        if state.pin_tries == 0 {
            drop(state);
            return self.sw(0x6983);
        }
        if data.is_empty() {
            let left = state.pin_tries;
            drop(state);
            return self.sw(0x63C0 | u16::from(left));
        }
        if unpad(data) == state.pin.as_bytes() {
            state.pin_tries = 5;
            self.pin_verified = true;
            drop(state);
            self.sw(0x9000)
        } else {
            state.pin_tries -= 1;
            self.pin_verified = false;
            let left = state.pin_tries;
            drop(state);
            self.sw(if left == 0 {
                0x6983
            } else {
                0x63C0 | u16::from(left)
            })
        }
    }

    fn change_reference(&mut self, p2: u8, data: &[u8]) -> Vec<u8> {
        if data.len() != 16 || !matches!(p2, 0x80 | 0x81) {
            return self.sw(0x6A80);
        }
        let (old, new) = (unpad(&data[..8]), unpad(&data[8..]));
        let policy = if p2 == 0x80 { PIN_POLICY } else { PUK_POLICY };
        // A policy refusal costs no try (measured), and 81 26 tells why.
        if let Some(reason) = policy_refusal(&policy, new) {
            self.refusal = reason;
            return self.sw(0x6A80);
        }
        let mut state = self.state.lock().unwrap();
        let (value, tries) = if p2 == 0x80 {
            (state.pin.clone(), state.pin_tries)
        } else {
            (state.puk.clone(), state.puk_tries)
        };
        if tries == 0 {
            drop(state);
            return self.sw(0x6983);
        }
        let new = String::from_utf8_lossy(new).into_owned();
        let sw = if old == value.as_bytes() {
            if p2 == 0x80 {
                state.pin = new;
                state.pin_tries = 5;
            } else {
                state.puk = new;
                state.puk_tries = 5;
            }
            0x9000
        } else {
            let left = tries - 1;
            if p2 == 0x80 {
                state.pin_tries = left;
            } else {
                state.puk_tries = left;
            }
            if left == 0 {
                0x6983
            } else {
                0x63C0 | u16::from(left)
            }
        };
        drop(state);
        self.sw(sw)
    }

    fn reset_retry_counter(&mut self, data: &[u8]) -> Vec<u8> {
        if data.len() != 16 {
            return self.sw(0x6A80);
        }
        let (puk, new_pin) = (unpad(&data[..8]), unpad(&data[8..]));
        if let Some(reason) = policy_refusal(&PIN_POLICY, new_pin) {
            self.refusal = reason;
            return self.sw(0x6A80);
        }
        let mut state = self.state.lock().unwrap();
        if state.puk_tries == 0 {
            drop(state);
            return self.sw(0x6983);
        }
        let sw = if puk == state.puk.as_bytes() {
            state.puk_tries = 5;
            state.pin = String::from_utf8_lossy(new_pin).into_owned();
            state.pin_tries = 5;
            0x9000
        } else {
            state.puk_tries -= 1;
            if state.puk_tries == 0 {
                0x6983
            } else {
                0x63C0 | u16::from(state.puk_tries)
            }
        };
        drop(state);
        self.sw(sw)
    }
}

impl CardTransport for VirtualETokenTransport {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
        let _command = match &self.card {
            Some((card, _)) => Some(card.command()?),
            None => None,
        };
        self.log.lock().unwrap().push(apdu.to_vec());
        Ok(self.handle(apdu))
    }

    fn close(&mut self, reset: bool) {
        if reset {
            self.pin_verified = false;
            self.authenticated = false;
            self.challenge = None;
        }
        self.chain.clear();
    }
}

/// A PIN or PUK without its `FF` padding.
fn unpad(value: &[u8]) -> &[u8] {
    let end = value.iter().position(|b| *b == 0xFF).unwrap_or(value.len());
    &value[..end]
}

/// The `81 26` reason a new value breaks `policy` (bytes 1–3 only), if it
/// does.
fn policy_refusal(policy: &[u8; 20], value: &[u8]) -> Option<u8> {
    let (min, max, sets) = (policy[1], policy[2], policy[3]);
    if value.len() < usize::from(min) {
        return Some(0x01);
    }
    if value.len() > usize::from(max) {
        return Some(0x02);
    }
    if sets == 0x01 && !value.iter().all(u8::is_ascii_digit) {
        return Some(0x03);
    }
    None
}

/// The metadata reply for internal tag `tag`, as the token builds it.
fn metadata(state: &VirtualETokenState, tag: u32) -> Option<Vec<u8>> {
    use crate::piv::tlv::encode_tlv;
    let credential = |tries: u8, max: u8, policy: Option<&[u8; 20]>| {
        let mut out = encode_tlv(0xE2, &[0xA0, 0x00, 0x83, 0x01, 0x80]);
        out.extend(encode_tlv(0x9A, &[max]));
        out.extend(encode_tlv(0x9B, &[tries]));
        if let Some(p) = policy {
            out.extend(encode_tlv(0x91, p));
        }
        out
    };
    match tag {
        0xFF_8180 => return Some(credential(state.pin_tries, 5, Some(&PIN_POLICY))),
        0xFF_8181 => return Some(credential(state.puk_tries, 5, Some(&PUK_POLICY))),
        0xFF_840B => {
            let mut out = encode_tlv(
                0xE2,
                &[
                    0xA0,
                    0x00,
                    0x83,
                    0x01,
                    0x9B,
                    0x8A,
                    0x01,
                    state.management_key_state,
                ],
            );
            out.extend(encode_tlv(0x9A, &[16]));
            out.extend(encode_tlv(0x9B, &[state.management_key_tries]));
            out.extend(encode_tlv(0x80, &[state.management_key_alg]));
            return Some(out);
        }
        _ => {}
    }
    if slot_of_container(tag).is_some() || matches!(tag, 0xFF_9004 | 0xFF_840E) {
        let present = state.keys.contains_key(&format!("{tag:06x}"));
        let mut body = vec![0xA0, 0x00, 0x8A, 0x01, if present { 0x05 } else { 0x03 }];
        body.extend([0x80, 0x01, 0x11]);
        return Some(encode_tlv(0xE2, &body));
    }
    let (real, _) = data_objects()
        .into_iter()
        .find(|(_, internal)| *internal == tag)?;
    let content = state.object(real);
    let r = real.to_be_bytes();
    let mut body = vec![0xA0, 0x00, 0x84, 0x03, r[1], r[2], r[3]];
    body.extend([0x8A, 0x01, if content.is_some() { 0x05 } else { 0x03 }]);
    body.extend([0x80, 0x02, 0x7F, 0xFB]);
    let size = content.map_or(0, |c| c.len()) as u16;
    body.push(0x81);
    body.push(0x02);
    body.extend(size.to_be_bytes());
    Some(encode_tlv(0xE2, &body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixture_round_trip() {
        let state = VirtualETokenState::default();
        let yaml = state.to_yaml().unwrap();
        let back = VirtualETokenState::from_yaml(&yaml).unwrap();
        assert_eq!(back.serial, "VIRT0001");
        assert!(VirtualETokenState::from_yaml("family: yubikey\nserial: x").is_err());
    }

    /// The model, as measured on 433RFL61 (2026-12-21, spec 0060 S6): a
    /// key write with another algorithm is refused (6A80) and deactivates
    /// the key container (`8A` 05 → 04); every 9B authentication is then
    /// refused (6A86) without spending a try.  yb must never send such a
    /// write (`virtual_etoken_tests::yb_never_writes_another_algorithm`).
    #[test]
    fn a_refused_key_write_deactivates_the_key() {
        let state = Arc::new(Mutex::new(VirtualETokenState::default()));
        let mut t = VirtualETokenTransport::new(Arc::clone(&state));
        let piv_aid = [
            0x00, 0xA4, 0x04, 0x00, 0x0B, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00,
            0x01, 0x00,
        ];
        assert_eq!(t.transmit(&piv_aid).unwrap(), [0x90, 0x00]);
        let challenge_apdu = [0x00, 0x87, 0x08, 0x9B, 0x04, 0x7C, 0x02, 0x81, 0x00, 0x00];
        let reply = t.transmit(&challenge_apdu).unwrap();
        let key = hex::decode("01020304050607080102030405060708").unwrap();
        let response = crate::piv::tlv::crypto_ecb(
            crate::piv::MgmtAlgo::Aes128,
            &key,
            &reply[4..20],
            crate::piv::tlv::EcbDir::Encrypt,
        )
        .unwrap();
        let mut apdu = vec![0x00, 0x87, 0x08, 0x9B, 0x14, 0x7C, 0x12, 0x82, 0x10];
        apdu.extend(&response);
        apdu.push(0x00);
        assert_eq!(t.transmit(&apdu).unwrap(), [0x90, 0x00]);
        // PUT DATA FF840B with alg 0A and a 24-byte key.
        let mut field = vec![
            0x5C, 0x03, 0xFF, 0x84, 0x0B, 0x7F, 0x4A, 0x1D, 0x80, 0x01, 0x0A, 0x90, 0x18,
        ];
        field.extend([0x11; 24]);
        let mut put = vec![0x00, 0xDB, 0x3F, 0xFF, field.len() as u8];
        put.extend(field);
        assert_eq!(t.transmit(&put).unwrap(), [0x6A, 0x80]);
        let s = state.lock().unwrap().clone();
        assert_eq!(s.management_key_state, 0x04, "deactivated");
        assert_eq!((s.management_key_alg, s.management_key_tries), (0x08, 16));
        let md = metadata(&s, 0xFF_840B).unwrap();
        assert!(md.windows(3).any(|w| w == [0x8A, 0x01, 0x04]), "{md:02x?}");
        // Every authentication is now refused, no try spent.
        assert_eq!(t.transmit(&challenge_apdu).unwrap(), [0x6A, 0x86]);
        assert_eq!(state.lock().unwrap().management_key_tries, 16);
    }

    #[test]
    fn the_short_aid_is_refused() {
        let mut t = VirtualETokenTransport::new(Arc::new(Mutex::new(Default::default())));
        assert_eq!(
            t.transmit(crate::piv::session::SELECT_PIV).unwrap(),
            [0x6A, 0x82]
        );
    }
}
