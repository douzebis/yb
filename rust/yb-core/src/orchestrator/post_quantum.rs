// SPDX-FileCopyrightText: 2026, 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! The protection of post-quantum stores (spec 0028): every key comes from
//! the YubiKey's FIDO2 `hmac-secret`, K2, computed on the card with the
//! FIDO2 PIN and a touch; no asymmetric cryptography (D3).
//!
//! Per blob, one assertion with two salts gives the blob's K2 and the
//! management key's K2.  The management key is unwrapped and checked
//! against the card before anything else (D11), then the blob is encrypted
//! (AES-256-GCM, its tag is the seal) or sealed (HMAC-SHA256), and its
//! checksum (SHA-256, for the checks without PIN) goes in the trailer (D5,
//! D6).  Formats: spec 0028, "Blob bytes and trailer".

use super::protection::{BlobMeta, Protected, Protection};
use super::signature::{collect_blob_chain, SigVerdict};
use crate::fido2::{self, SALT_LEN};
use crate::piv::{MgmtAlgo, PivBackend};
use crate::store::descriptor::{Descriptor, MGMT_NONCE_LEN};
use crate::store::{Object, Store};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{bail, Context, Result};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// The version byte of encrypted payloads and of trailers.
pub const PQ_VERSION: u8 = 0x03;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// What encryption adds to a payload: version, nonce, GCM tag.
pub const PQ_ENCRYPTION_OVERHEAD: usize = 1 + NONCE_LEN + TAG_LEN;
/// Trailer: version, salt, checksum; and the seal of an unencrypted blob.
pub const PQ_TRAILER_LEN_ENCRYPTED: usize = 1 + SALT_LEN + 32;
pub const PQ_TRAILER_LEN_PLAIN: usize = PQ_TRAILER_LEN_ENCRYPTED + 32;
/// `BLOB_FLAGS` bit 0: the blob is encrypted.
pub const FLAG_ENCRYPTED: u8 = 0x01;

const LABEL_CHECKSUM: &[u8] = b"yb-pq-v1 checksum\0";
const LABEL_BLOB_AD: &[u8] = b"yb-pq-v1 blob\0";
const LABEL_ENCRYPTION: &[u8] = b"yb-pq-v1 blob encryption";
const LABEL_SEAL: &[u8] = b"yb-pq-v1 blob seal";
const LABEL_MANAGEMENT_KEY: &[u8] = b"yb-pq-v1 management key";

/// A failed integrity check of a post-quantum store (spec 0028, D5, D6,
/// D11): `yb` exits with status 4.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IntegrityError {
    #[error("blob '{0}' is corrupted: its checksum does not match")]
    Corrupted(String),
    #[error(
        "blob '{0}' was not written by yb with this security key: its seal does not verify \
         (it may have been tampered with)"
    )]
    SealFailed(String),
    #[error(
        "the PIV management key does not match: the PIV application may have been reset, \
         and the store may have been tampered with.  If you changed the key yourself, run \
         `yb management-key set`"
    )]
    ManagementKeyMismatch,
}

/// HKDF-SHA256 of `ikm` with no salt, `info` = `label`, 32 bytes.
fn derive(ikm: &[u8], label: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut okm = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, ikm)
        .expand(label, okm.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 length");
    okm
}

/// `META` of spec 0028: what the checksum and the seal bind to the bytes.
fn meta_bytes(meta: &BlobMeta, salt: &[u8; SALT_LEN]) -> Vec<u8> {
    let name = meta.name.as_bytes();
    let mut m = Vec::with_capacity(1 + name.len() + 14 + SALT_LEN);
    m.push(name.len() as u8);
    m.extend_from_slice(name);
    m.push(meta.key_byte);
    m.push(u8::from(meta.compressed));
    m.extend_from_slice(&meta.plain_size.to_le_bytes());
    m.extend_from_slice(&meta.stored_size.to_le_bytes());
    m.extend_from_slice(&meta.mtime.to_le_bytes());
    m.extend_from_slice(salt);
    m
}

fn checksum(meta: &[u8], stored: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(LABEL_CHECKSUM);
    h.update(meta);
    h.update(stored);
    h.finalize().into()
}

fn seal(k2: &[u8], checksum: &[u8; 32]) -> [u8; 32] {
    let key = derive(k2, LABEL_SEAL);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key.as_ref()).expect("any key length");
    mac.update(checksum);
    mac.finalize().into_bytes().into()
}

/// A parsed post-quantum trailer.
struct Trailer {
    salt: [u8; SALT_LEN],
    checksum: [u8; 32],
    seal: Option<[u8; 32]>,
}

fn parse_trailer(trailer: &[u8], encrypted: bool) -> Option<Trailer> {
    let expected = if encrypted {
        PQ_TRAILER_LEN_ENCRYPTED
    } else {
        PQ_TRAILER_LEN_PLAIN
    };
    if trailer.len() != expected || trailer[0] != PQ_VERSION {
        return None;
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&trailer[1..1 + SALT_LEN]);
    let mut checksum = [0u8; 32];
    checksum.copy_from_slice(&trailer[1 + SALT_LEN..1 + SALT_LEN + 32]);
    let seal = (!encrypted).then(|| {
        let mut s = [0u8; 32];
        s.copy_from_slice(&trailer[PQ_TRAILER_LEN_ENCRYPTED..]);
        s
    });
    Some(Trailer {
        salt,
        checksum,
        seal,
    })
}

/// Wrap `key` (the management key) with the management key's K2: returns
/// the nonce and the wrapped key followed by its tag (spec 0028, "Store
/// descriptor").  `ad` is the descriptor's bytes before the nonce.
pub fn wrap_management_key(
    k2: &[u8],
    ad: &[u8],
    key: &[u8],
) -> Result<([u8; MGMT_NONCE_LEN], Vec<u8>)> {
    let kek = derive(k2, LABEL_MANAGEMENT_KEY);
    let nonce: [u8; MGMT_NONCE_LEN] = rand::random();
    let wrapped = Aes256Gcm::new_from_slice(kek.as_ref())
        .expect("32-byte key")
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: key, aad: ad })
        .map_err(|_| anyhow::anyhow!("wrapping the management key failed"))?;
    Ok((nonce, wrapped))
}

/// Unwrap the descriptor's management key with its K2, as hex.  A failure
/// means a K2 from another credential or a damaged descriptor.
pub fn unwrap_management_key(descriptor: &Descriptor, k2: &[u8]) -> Result<Zeroizing<String>> {
    let kek = derive(k2, LABEL_MANAGEMENT_KEY);
    let key = Zeroizing::new(
        Aes256Gcm::new_from_slice(kek.as_ref())
            .expect("32-byte key")
            .decrypt(
                Nonce::from_slice(&descriptor.mgmt_nonce),
                Payload {
                    msg: &descriptor.mgmt_wrapped,
                    aad: &descriptor.wrap_ad(),
                },
            )
            .map_err(|_| IntegrityError::ManagementKeyMismatch)?,
    );
    Ok(Zeroizing::new(hex::encode(key.as_slice())))
}

/// A blob's trailer, parsed, its checksum checked (corruption, without the
/// card).
fn checked_trailer(meta: &BlobMeta, stored: &[u8], trailer: &[u8]) -> Result<Trailer> {
    let encrypted = meta.key_byte & FLAG_ENCRYPTED != 0;
    let Some(t) = parse_trailer(trailer, encrypted) else {
        return Err(IntegrityError::Corrupted(meta.name.clone()).into());
    };
    let meta_b = meta_bytes(meta, &t.salt);
    if checksum(&meta_b, stored).ct_eq(&t.checksum).unwrap_u8() != 1 {
        return Err(IntegrityError::Corrupted(meta.name.clone()).into());
    }
    Ok(t)
}

/// A blob's content, with `k2`, the FIDO2 output of its salt: the seal of
/// an unencrypted blob checked, an encrypted one decrypted.
fn open_with(meta: &BlobMeta, stored: &[u8], t: &Trailer, k2: &[u8]) -> Result<Vec<u8>> {
    let name = &meta.name;
    if meta.key_byte & FLAG_ENCRYPTED == 0 {
        let expected = seal(k2, &t.checksum);
        let ok = t.seal.is_some_and(|s| expected.ct_eq(&s).unwrap_u8() == 1);
        if !ok {
            return Err(IntegrityError::SealFailed(name.clone()).into());
        }
        return Ok(stored.to_vec());
    }
    if stored.len() < PQ_ENCRYPTION_OVERHEAD || stored[0] != PQ_VERSION {
        return Err(IntegrityError::SealFailed(name.clone()).into());
    }
    let key = derive(k2, LABEL_ENCRYPTION);
    let mut ad = LABEL_BLOB_AD.to_vec();
    ad.extend_from_slice(&meta_bytes(meta, &t.salt));
    Aes256Gcm::new_from_slice(key.as_ref())
        .expect("32-byte key")
        .decrypt(
            Nonce::from_slice(&stored[1..1 + NONCE_LEN]),
            Payload {
                msg: &stored[1 + NONCE_LEN..],
                aad: &ad,
            },
        )
        .map_err(|_| IntegrityError::SealFailed(name.clone()).into())
}

/// A library session's management key and the FIDO2 output that unwraps
/// it (spec 0056 S5), kept so that later writes of unencrypted blobs need no
/// assertion.  Tied to one store (its credential and management-key salt);
/// zeroized when cleared or dropped; its bytes locked against swapping
/// where the platform allows.  Every use still authenticates the key to the
/// card (invariant 0015).
#[derive(Default)]
pub struct ManagementKeyCache {
    inner: std::cell::RefCell<Option<Box<Cached>>>,
}

/// The FIDO2 output that unwraps the management key, and the key.
type CachedSecrets = (Zeroizing<[u8; 32]>, Zeroizing<String>);

/// The cached secrets, in one boxed buffer so that its address is stable
/// for `mlock`.
struct Cached {
    credential_id: Vec<u8>,
    mgmt_salt: [u8; SALT_LEN],
    k2_mgmt: Zeroizing<[u8; 32]>,
    key: Zeroizing<String>,
}

impl Cached {
    fn lock(&self) {
        #[cfg(unix)]
        // SAFETY: the pointer and length cover this boxed value, alive
        // until `unlock` in `Drop`; mlock failing only leaves it unlocked.
        unsafe {
            libc::mlock((self as *const Self).cast(), std::mem::size_of::<Self>());
            libc::mlock(self.key.as_ptr().cast(), self.key.capacity());
        }
    }
}

impl Drop for Cached {
    fn drop(&mut self) {
        // The Zeroizing fields zeroize themselves; then unlock.
        #[cfg(unix)]
        // SAFETY: as in `lock`.
        unsafe {
            libc::munlock((self as *const Self).cast(), std::mem::size_of::<Self>());
            libc::munlock(self.key.as_ptr().cast(), self.key.capacity());
        }
    }
}

impl ManagementKeyCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a key is cached.
    pub fn is_filled(&self) -> bool {
        self.inner.borrow().is_some()
    }

    /// Drop the cached key, zeroized.
    pub fn clear(&self) {
        self.inner.borrow_mut().take();
    }

    /// Whether the cached key is this store's (its credential and
    /// management-key salt): then the session holds the management key
    /// (spec 0066 S3.5's PIN table).  Not checked against the card here.
    pub fn matches(&self, descriptor: &Descriptor) -> bool {
        self.get(descriptor).is_some()
    }

    fn get(&self, descriptor: &Descriptor) -> Option<CachedSecrets> {
        let cached = self.inner.borrow();
        let c = cached.as_ref()?;
        (c.credential_id == descriptor.credential_id && c.mgmt_salt == descriptor.mgmt_salt)
            .then(|| (c.k2_mgmt.clone(), c.key.clone()))
    }

    fn put(&self, descriptor: &Descriptor, k2_mgmt: &[u8], key: &Zeroizing<String>) {
        let mut k2 = Zeroizing::new([0u8; 32]);
        k2.copy_from_slice(&k2_mgmt[..32]);
        let cached = Box::new(Cached {
            credential_id: descriptor.credential_id.clone(),
            mgmt_salt: descriptor.mgmt_salt,
            k2_mgmt: k2,
            key: key.clone(),
        });
        cached.lock();
        *self.inner.borrow_mut() = Some(cached);
    }
}

/// The protection of a post-quantum store, for one command: the open FIDO2
/// device, the FIDO2 PIN, and what to do before each touch.
pub struct PostQuantumProtection<'a> {
    pub piv: &'a dyn PivBackend,
    pub reader: &'a str,
    pub descriptor: &'a Descriptor,
    pub fido2: &'a fido2::Device,
    pub pin: &'a str,
    /// Called before each assertion (the "Touch your YubiKey" message).
    pub on_touch: &'a dyn Fn(),
    /// Called when an assertion is over: the YubiKey was touched, or the
    /// touch was refused or timed out (spec 0051 S5).
    pub on_touched: &'a dyn Fn(),
    /// A library session's cache (spec 0056 S5): filled by every
    /// assertion; with it, unencrypted blobs are written and read with the
    /// management-key salt, and need no assertion.  `None`: one assertion
    /// per blob, as `yb` does.
    pub cache: Option<&'a ManagementKeyCache>,
}

impl PostQuantumProtection<'_> {
    /// One assertion (one touch): the K2 of `salt` and the management key,
    /// checked against the card (D11).
    fn assert(&self, salt: &[u8; SALT_LEN]) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<String>)> {
        self.check_not_deactivated()?;
        (self.on_touch)();
        let outputs = self.fido2.hmac_secret(
            &self.descriptor.credential_id,
            &[*salt, self.descriptor.mgmt_salt],
            self.pin,
        );
        (self.on_touched)();
        let mut outputs = outputs?;
        let k2_mgmt = outputs.pop().expect("two outputs");
        let k2 = outputs.pop().expect("two outputs");
        let management_key = self.checked_management_key(k2_mgmt.as_ref())?;
        if let Some(cache) = self.cache {
            cache.put(self.descriptor, k2_mgmt.as_ref(), &management_key);
        }
        Ok((k2, management_key))
    }

    /// An eToken's deactivated management key refuses every authentication:
    /// stop before the touch, saying so, rather than report a mismatch
    /// after it (spec 0060 S6).
    fn check_not_deactivated(&self) -> Result<()> {
        if self.piv.management_key_deactivated(self.reader) {
            return Err(crate::piv::family::etoken::deactivated_error());
        }
        Ok(())
    }

    /// The cached management key and its FIDO2 output, still accepted by
    /// the card (invariant 0015); a key the card refuses is dropped, and the
    /// error says why.
    fn cached(&self) -> Result<Option<CachedSecrets>> {
        let Some(cache) = self.cache else {
            return Ok(None);
        };
        let Some((k2_mgmt, key)) = cache.get(self.descriptor) else {
            return Ok(None);
        };
        if self
            .piv
            .authenticate_management_key(self.reader, &key)
            .is_err()
        {
            cache.clear();
            self.check_not_deactivated()?;
            return Err(IntegrityError::ManagementKeyMismatch.into());
        }
        Ok(Some((k2_mgmt, key)))
    }

    /// The management key unwrapped with `k2_mgmt`, after the card accepts
    /// it: else the PIV application was reset or the key changed (D11).
    fn checked_management_key(&self, k2_mgmt: &[u8]) -> Result<Zeroizing<String>> {
        let key = unwrap_management_key(self.descriptor, k2_mgmt)?;
        self.piv
            .authenticate_management_key(self.reader, &key)
            .map_err(|_| IntegrityError::ManagementKeyMismatch)?;
        Ok(key)
    }

    /// The management key alone (`yb rm`, `yb fsck`): one assertion, one
    /// touch, checked against the card.
    pub fn management_key(&self) -> Result<Zeroizing<String>> {
        Ok(self.management_secrets()?.1)
    }

    /// The management-key salt's FIDO2 output and the management key, from
    /// the cache or from one assertion (one touch) asking for that salt
    /// only; checked against the card, and cached when there is a cache.
    fn management_secrets(&self) -> Result<CachedSecrets> {
        if let Some(secrets) = self.cached()? {
            return Ok(secrets);
        }
        self.check_not_deactivated()?;
        (self.on_touch)();
        let outputs = self.fido2.hmac_secret(
            &self.descriptor.credential_id,
            &[self.descriptor.mgmt_salt],
            self.pin,
        );
        (self.on_touched)();
        let mut outputs = outputs?;
        let k2_mgmt = outputs.pop().expect("one output");
        let key = self.checked_management_key(k2_mgmt.as_ref())?;
        if let Some(cache) = self.cache {
            cache.put(self.descriptor, k2_mgmt.as_ref(), &key);
        }
        Ok((k2_mgmt, key))
    }

    /// Unlock the store for a session (spec 0062 S2): the management key,
    /// into the cache, from one assertion, whose second salt also opens
    /// `extra` when it needs one (an encrypted blob, or one sealed with its
    /// own salt).  Returns `extra`'s content when it was opened.
    pub fn unlock(&self, store: &Store, extra: Option<&str>) -> Result<Option<Vec<u8>>> {
        let Some(cache) = self.cache else {
            bail!("unlocking a store needs a session cache (bug)");
        };
        let names: Vec<&str> = extra.into_iter().collect();
        let opened = self.fetch_batch(store, &names)?;
        if !cache.is_filled() {
            // Everything came from a cache filled meanwhile, or nothing
            // needed an assertion: ask for the management key.
            self.management_secrets()?;
        }
        opened.into_iter().next().flatten().transpose()
    }

    /// Open the blobs `names` (each in `store`) with at most one assertion
    /// (spec 0062 S4, "two per touch"): those sealed with the
    /// management-key salt, from the cached output; of the others
    /// (encrypted, or sealed with their own salt), as many as the
    /// assertion's two salts allow, in the order given.  Without the cache,
    /// one salt goes to the management key (checked against the card,
    /// D11), which is then cached.  For each name: its content, its
    /// integrity error, or `None` when it didn't fit in this assertion.
    pub fn fetch_batch(
        &self,
        store: &Store,
        names: &[&str],
    ) -> Result<Vec<Option<Result<Vec<u8>>>>> {
        let mgmt_salt = self.descriptor.mgmt_salt;
        let mut parsed = Vec::with_capacity(names.len());
        for name in names {
            let Some(head) = store.find_head(name) else {
                bail!("blob '{name}' not found");
            };
            let meta = BlobMeta::from_head(head);
            let (stored, trailer, _) = collect_blob_chain(head, store);
            parsed.push(checked_trailer(&meta, &stored, &trailer).map(|t| (meta, stored, t)));
        }
        let needs_salt = |t: &Trailer, encrypted: bool| encrypted || t.salt != mgmt_salt;

        let cached = self.cached()?;
        let mut salts: Vec<[u8; SALT_LEN]> = Vec::with_capacity(2);
        if cached.is_none() {
            salts.push(mgmt_salt);
        }
        for (meta, _, t) in parsed.iter().flatten() {
            if salts.len() == 2 {
                break;
            }
            if needs_salt(t, meta.key_byte & FLAG_ENCRYPTED != 0) && !salts.contains(&t.salt) {
                salts.push(t.salt);
            }
        }
        // Only blobs sealed with the management-key salt, and the cache:
        // no assertion.
        let mut k2_mgmt = cached.map(|(k2, _)| k2);
        let mut outputs: Vec<([u8; SALT_LEN], Zeroizing<[u8; 32]>)> = Vec::new();
        if !(salts.is_empty() || salts == [mgmt_salt] && k2_mgmt.is_some()) {
            self.check_not_deactivated()?;
            (self.on_touch)();
            let got = self
                .fido2
                .hmac_secret(&self.descriptor.credential_id, &salts, self.pin);
            (self.on_touched)();
            let got = got?;
            outputs = salts.iter().copied().zip(got).collect();
            if k2_mgmt.is_none() {
                let k2 = outputs[0].1.clone();
                let key = self.checked_management_key(k2.as_ref())?;
                if let Some(cache) = self.cache {
                    cache.put(self.descriptor, k2.as_ref(), &key);
                }
                k2_mgmt = Some(k2);
            }
        }
        let k2_for = |salt: &[u8; SALT_LEN]| -> Option<Zeroizing<[u8; 32]>> {
            if *salt == mgmt_salt {
                return k2_mgmt.clone();
            }
            outputs
                .iter()
                .find(|(s, _)| s == salt)
                .map(|(_, k2)| k2.clone())
        };
        Ok(parsed
            .into_iter()
            .map(|p| match p {
                Err(e) => Some(Err(e)),
                Ok((meta, stored, t)) => k2_for(&t.salt).map(|k2| {
                    let payload = open_with(&meta, &stored, &t, k2.as_ref())?;
                    if meta.compressed {
                        super::compression::decompress_payload(&meta.name, &payload)
                    } else {
                        Ok(payload)
                    }
                }),
            })
            .collect())
    }
}

impl Protection for PostQuantumProtection<'_> {
    fn overhead(&self, encrypt: bool) -> (usize, usize) {
        if encrypt {
            (PQ_ENCRYPTION_OVERHEAD, PQ_TRAILER_LEN_ENCRYPTED)
        } else {
            (0, PQ_TRAILER_LEN_PLAIN)
        }
    }

    fn protect(
        &self,
        name: &str,
        payload: &[u8],
        encrypt: bool,
        compressed: bool,
        plain_size: u32,
        mtime: u32,
    ) -> Result<Protected> {
        // An unencrypted blob takes the management-key salt: its seal key
        // and the key wrapping the management key derive from the same
        // output, with separate HKDF labels (spec 0056 S5).  With the
        // session's cache, no assertion is needed; without it, one
        // assertion for that salt only (spec 0062 S9).  An encrypted blob
        // takes a fresh salt (spec 0028).
        let (salt, k2, management_key) = if encrypt {
            let salt: [u8; SALT_LEN] = rand::random();
            let (k2, key) = self.assert(&salt)?;
            (salt, k2, key)
        } else {
            let (k2_mgmt, key) = self.management_secrets()?;
            (self.descriptor.mgmt_salt, k2_mgmt, key)
        };
        build_protected(
            (name, payload, encrypt, compressed, plain_size, mtime),
            salt,
            &k2,
            management_key,
        )
    }

    fn open(&self, meta: &BlobMeta, stored: &[u8], trailer: &[u8]) -> Result<Vec<u8>> {
        let encrypted = meta.key_byte & FLAG_ENCRYPTED != 0;
        // 1. The checksum, without the card (corruption).
        let t = checked_trailer(meta, stored, trailer)?;
        // 2. The management key, then the seal (PIN, touch); a blob sealed
        // with the management-key salt, with the session's cache: no
        // assertion (spec 0056 S5).
        let k2 = if !encrypted && t.salt == self.descriptor.mgmt_salt {
            self.management_secrets()?.0
        } else {
            self.assert(&t.salt)?.0
        };
        open_with(meta, stored, &t, k2.as_ref())
    }

    fn quick_check(&self, head: &Object, store: &Store) -> SigVerdict {
        quick_check(head, store)
    }
}

/// The stored bytes and the trailer of a blob of a post-quantum store, from
/// its salt's FIDO2 output `k2` (spec 0028): encrypted, or sealed.
fn build_protected(
    blob: (&str, &[u8], bool, bool, u32, u32),
    salt: [u8; SALT_LEN],
    k2: &Zeroizing<[u8; 32]>,
    management_key: Zeroizing<String>,
) -> Result<Protected> {
    let (name, payload, encrypt, compressed, plain_size, mtime) = blob;
    let key_byte = if encrypt { FLAG_ENCRYPTED } else { 0 };
    let stored_size = if encrypt {
        payload.len() + PQ_ENCRYPTION_OVERHEAD
    } else {
        payload.len()
    };
    let meta = BlobMeta {
        name: name.to_owned(),
        key_byte,
        compressed,
        plain_size,
        stored_size: stored_size as u32,
        mtime,
    };
    let meta = meta_bytes(&meta, &salt);

    let stored = if encrypt {
        let key = derive(k2.as_ref(), LABEL_ENCRYPTION);
        let nonce: [u8; NONCE_LEN] = rand::random();
        let mut ad = LABEL_BLOB_AD.to_vec();
        ad.extend_from_slice(&meta);
        let ciphertext = Aes256Gcm::new_from_slice(key.as_ref())
            .expect("32-byte key")
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: payload,
                    aad: &ad,
                },
            )
            .map_err(|_| anyhow::anyhow!("encrypting blob '{name}' failed"))?;
        let mut stored = Vec::with_capacity(stored_size);
        stored.push(PQ_VERSION);
        stored.extend_from_slice(&nonce);
        stored.extend_from_slice(&ciphertext);
        stored
    } else {
        payload.to_vec()
    };
    debug_assert_eq!(stored.len(), stored_size);

    let sum = checksum(&meta, &stored);
    let mut trailer = Vec::with_capacity(PQ_TRAILER_LEN_PLAIN);
    trailer.push(PQ_VERSION);
    trailer.extend_from_slice(&salt);
    trailer.extend_from_slice(&sum);
    if !encrypt {
        trailer.extend_from_slice(&seal(k2.as_ref(), &sum));
    }
    Ok(Protected {
        stored,
        key_byte,
        trailer,
        management_key: Some(management_key),
    })
}

/// Whether `head`'s blob is sealed with the store's management-key salt
/// (an unencrypted blob written by yb 0.9.0 or later, spec 0056 S5): a
/// session holding the management key then opens it without FIDO2 (spec
/// 0066 S3.5's PIN table).  `false` for an encrypted blob, or a trailer
/// that doesn't parse.
pub fn sealed_with_management_salt(head: &Object, store: &Store, descriptor: &Descriptor) -> bool {
    let meta = BlobMeta::from_head(head);
    if meta.key_byte & FLAG_ENCRYPTED != 0 {
        return false;
    }
    let (_, trailer, _) = collect_blob_chain(head, store);
    parse_trailer(&trailer, false).is_some_and(|t| t.salt == descriptor.mgmt_salt)
}

/// The protection of a post-quantum store from a session's cached
/// management key alone (spec 0066 S3.11): no FIDO2 device, no PIN, no
/// touch.  It writes unencrypted blobs (sealed with the management-key
/// salt), opens those, and gives the management key, each checked against
/// the card first (invariant 0015).  Anything else needs an assertion:
/// refused, so the caller uses [`PostQuantumProtection`].
pub struct CachedKeyProtection<'a> {
    pub piv: &'a dyn PivBackend,
    pub reader: &'a str,
    pub descriptor: &'a Descriptor,
    pub cache: &'a ManagementKeyCache,
}

impl CachedKeyProtection<'_> {
    /// The cached secrets, checked against the card; a key the card
    /// refuses is dropped.
    fn secrets(&self) -> Result<CachedSecrets> {
        let Some((k2_mgmt, key)) = self.cache.get(self.descriptor) else {
            bail!("the session doesn't hold this store's management key (bug)");
        };
        if self
            .piv
            .authenticate_management_key(self.reader, &key)
            .is_err()
        {
            self.cache.clear();
            if self.piv.management_key_deactivated(self.reader) {
                return Err(crate::piv::family::etoken::deactivated_error());
            }
            return Err(IntegrityError::ManagementKeyMismatch.into());
        }
        Ok((k2_mgmt, key))
    }

    /// The management key, checked against the card.
    pub fn management_key(&self) -> Result<Zeroizing<String>> {
        Ok(self.secrets()?.1)
    }
}

impl Protection for CachedKeyProtection<'_> {
    fn overhead(&self, encrypt: bool) -> (usize, usize) {
        if encrypt {
            (PQ_ENCRYPTION_OVERHEAD, PQ_TRAILER_LEN_ENCRYPTED)
        } else {
            (0, PQ_TRAILER_LEN_PLAIN)
        }
    }

    fn protect(
        &self,
        name: &str,
        payload: &[u8],
        encrypt: bool,
        compressed: bool,
        plain_size: u32,
        mtime: u32,
    ) -> Result<Protected> {
        if encrypt {
            bail!("'{name}': an encrypted blob needs an assertion (bug)");
        }
        let (k2_mgmt, key) = self.secrets()?;
        build_protected(
            (name, payload, false, compressed, plain_size, mtime),
            self.descriptor.mgmt_salt,
            &k2_mgmt,
            key,
        )
    }

    fn open(&self, meta: &BlobMeta, stored: &[u8], trailer: &[u8]) -> Result<Vec<u8>> {
        let t = checked_trailer(meta, stored, trailer)?;
        if meta.key_byte & FLAG_ENCRYPTED != 0 || t.salt != self.descriptor.mgmt_salt {
            bail!("'{}' needs an assertion (bug)", meta.name);
        }
        let (k2_mgmt, _) = self.secrets()?;
        open_with(meta, stored, &t, k2_mgmt.as_ref())
    }

    fn quick_check(&self, head: &Object, store: &Store) -> SigVerdict {
        quick_check(head, store)
    }
}

/// The checksum of a post-quantum blob (spec 0028, D5).  Public: anyone
/// can compute it, which is why it is not a proof of authorship (the seal
/// is).
pub fn blob_checksum(meta: &BlobMeta, salt: &[u8; SALT_LEN], stored: &[u8]) -> [u8; 32] {
    checksum(&meta_bytes(meta, salt), stored)
}

/// The check without PIN of a post-quantum blob: its checksum (D5).
pub fn quick_check(head: &Object, store: &Store) -> SigVerdict {
    let meta = BlobMeta::from_head(head);
    let (stored, trailer, _) = collect_blob_chain(head, store);
    if stored.len() != meta.stored_size as usize {
        return SigVerdict::Corrupted;
    }
    let encrypted = meta.key_byte & FLAG_ENCRYPTED != 0;
    match parse_trailer(&trailer, encrypted) {
        Some(t) if checksum(&meta_bytes(&meta, &t.salt), &stored) == t.checksum => {
            SigVerdict::ChecksumOk
        }
        _ => SigVerdict::Corrupted,
    }
}

/// Opens the unencrypted blobs of a post-quantum store with their checksum
/// only (spec 0044): no FIDO2, so no PIN and no touch, and neither the seal
/// nor the management key is checked.  It detects corruption, not forgery.
/// Encrypted blobs are refused, and it never writes.
pub struct ChecksumOnly;

impl Protection for ChecksumOnly {
    fn overhead(&self, encrypt: bool) -> (usize, usize) {
        if encrypt {
            (PQ_ENCRYPTION_OVERHEAD, PQ_TRAILER_LEN_ENCRYPTED)
        } else {
            (0, PQ_TRAILER_LEN_PLAIN)
        }
    }

    fn protect(&self, name: &str, _: &[u8], _: bool, _: bool, _: u32, _: u32) -> Result<Protected> {
        bail!("'{name}': a checksum-only read cannot write (spec 0044)")
    }

    fn open(&self, meta: &BlobMeta, stored: &[u8], trailer: &[u8]) -> Result<Vec<u8>> {
        let name = &meta.name;
        if meta.key_byte & FLAG_ENCRYPTED != 0 {
            return Err(super::NoPinFetchError::Encrypted(name.clone()).into());
        }
        let Some(t) = parse_trailer(trailer, false) else {
            return Err(IntegrityError::Corrupted(name.clone()).into());
        };
        if checksum(&meta_bytes(meta, &t.salt), stored)
            .ct_eq(&t.checksum)
            .unwrap_u8()
            != 1
        {
            return Err(IntegrityError::Corrupted(name.clone()).into());
        }
        Ok(stored.to_vec())
    }

    fn quick_check(&self, head: &Object, store: &Store) -> SigVerdict {
        quick_check(head, store)
    }
}

/// Wrap a new management key into the store's descriptor (`yb
/// management-key set`, spec 0028, D7): one assertion (one touch) for the
/// management key's K2, a fresh nonce, the card's current algorithm; the
/// descriptor is rewritten with the new key, which the card must accept.
/// Returns the new descriptor.
#[allow(clippy::too_many_arguments)]
pub fn rewrap_management_key(
    piv: &dyn PivBackend,
    reader: &str,
    descriptor: &Descriptor,
    fido2: &fido2::Device,
    pin: &str,
    new_key: &str,
    algo: MgmtAlgo,
    on_touch: &dyn Fn(),
) -> Result<Descriptor> {
    piv.authenticate_management_key(reader, new_key)
        .with_context(|| format!("the {} rejects this management key", piv.family(reader)))?;
    let key_bytes = Zeroizing::new(hex::decode(new_key).context("management key hex")?);
    if key_bytes.len() != algo.key_len() {
        bail!("the management key does not fit its algorithm");
    }
    on_touch();
    let k2 = fido2.hmac_secret(&descriptor.credential_id, &[descriptor.mgmt_salt], pin)?;
    let mut updated = descriptor.clone();
    updated.mgmt_algo = algo;
    let (nonce, wrapped) = wrap_management_key(k2[0].as_ref(), &updated.wrap_ad(), &key_bytes)?;
    updated.mgmt_nonce = nonce;
    updated.mgmt_wrapped = wrapped;
    // Under the card lock, the descriptor must still be the one read
    // (spec 0048): else another program rewrote it meanwhile.
    let zero = piv.family(reader).profile().store.base;
    let _lock = piv.exclusive(reader)?;
    if piv.read_object(reader, zero)? != descriptor.to_bytes() {
        bail!("the store descriptor changed meanwhile; nothing was written");
    }
    piv.write_object(reader, zero, &updated.to_bytes(), new_key)
        .context("writing the store descriptor")?;
    Ok(updated)
}

/// Create a post-quantum store's credential and descriptor, then format
/// it (spec 0028, D13): the credential (one touch), the management key
/// wrapped by its K2 (one touch), then `Store::format_post_quantum`, which
/// writes the descriptor last.  `management_key` must be the card's
/// current key (hex), checked against the card first.
#[allow(clippy::too_many_arguments)]
pub fn create_post_quantum_store(
    piv: &dyn PivBackend,
    reader: &str,
    fido2: &fido2::Device,
    pin: &str,
    management_key: &str,
    mgmt_algo: MgmtAlgo,
    object_count: u8,
    on_touch: &dyn Fn(),
) -> Result<Store> {
    piv.authenticate_management_key(reader, management_key)
        .context("the management key is not the card's")?;
    let descriptor = prepare_post_quantum_descriptor(
        fido2,
        pin,
        management_key,
        mgmt_algo,
        object_count,
        on_touch,
    )?;
    Store::format_post_quantum(reader, piv, descriptor, management_key)
}

/// The FIDO2 half of a new store (spec 0028, D13; spec 0059 S1): the
/// credential (one touch), then `management_key` wrapped by its K2 (one
/// touch), as a descriptor ready for `Store::format_post_quantum`.  It
/// touches nothing on the PIV side, so the guided format runs it before
/// changing the PIN or the management key: a missed touch then leaves the
/// device as it was.  `management_key` is the key the store will use (hex),
/// which need not be the card's yet.
pub fn prepare_post_quantum_descriptor(
    fido2: &fido2::Device,
    pin: &str,
    management_key: &str,
    mgmt_algo: MgmtAlgo,
    object_count: u8,
    on_touch: &dyn Fn(),
) -> Result<Descriptor> {
    let key_bytes = Zeroizing::new(hex::decode(management_key).context("management key hex")?);
    if key_bytes.len() != mgmt_algo.key_len() {
        bail!("the management key does not fit its algorithm");
    }
    on_touch();
    let credential = fido2.make_credential(pin)?;
    let mut descriptor = Descriptor {
        object_count,
        mgmt_algo,
        credential_id: credential.id,
        mgmt_salt: rand::random(),
        mgmt_nonce: [0; MGMT_NONCE_LEN],
        mgmt_wrapped: Vec::new(),
    };
    on_touch();
    let k2 = fido2.hmac_secret(&descriptor.credential_id, &[descriptor.mgmt_salt], pin)?;
    let (nonce, wrapped) = wrap_management_key(k2[0].as_ref(), &descriptor.wrap_ad(), &key_bytes)?;
    descriptor.mgmt_nonce = nonce;
    descriptor.mgmt_wrapped = wrapped;
    Ok(descriptor)
}
