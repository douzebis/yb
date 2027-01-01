// SPDX-FileCopyrightText: 2026, 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! `StoreFs`: the filesystem logic of `yb mount` (spec 0062), apart from
//! FUSE, so that it runs (and is tested) on any backend: the simulated
//! YubiKey and eToken, with the FIDO2 emulator.
//!
//! One state per file, shared by its handles (S4b): its content once read
//! (lazily, kept until unmount), its **base** (the blob's version on the
//! key the content derives from), and whether it has uncommitted changes.
//! Other programs' changes are seen through the host-side change counter,
//! checked at `open` and `readdir`; commits are checked exactly against
//! the base, under the card lock.

use super::secret::SecretBuf;
use anyhow::Result;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use yb_core::fido2::{Device, Fido2Error, TouchInterrupted};
use yb_core::orchestrator::post_quantum::{
    IntegrityError, ManagementKeyCache, PostQuantumProtection, PQ_ENCRYPTION_OVERHEAD,
    PQ_TRAILER_LEN_ENCRYPTED, PQ_TRAILER_LEN_PLAIN,
};
use yb_core::orchestrator::{
    chunks_needed, remove_blobs_checked, store_blob_with_options, BlobChanged, WriteOptions,
};
use yb_core::piv::{DeviceFamily, PivBackend};
use yb_core::runtime::{Busy, Turn};
use yb_core::store::{Descriptor, Object, Store};
use yb_core::{list_blobs, BlobInfo, Compression, Zeroizing};

/// An errno for the kernel.
pub type Errno = i32;

/// The root directory's inode.
pub const ROOT: u64 = 1;

/// The largest file (a blob's plain size is a 23-bit field).
const MAX_FILE: usize = 0x7F_FFFF;

/// The largest name (spec 0062 S3).
pub const MAX_NAME: usize = 255;

/// What the filesystem works with: the security key, the FIDO2 side, the
/// PIN, and how to talk to the user.
pub struct Key<'a> {
    pub piv: &'a dyn PivBackend,
    pub reader: &'a str,
    pub family: DeviceFamily,
    /// The device's serial: an operation that reaches the key checks it
    /// first (invariant 0007).
    pub serial: &'a str,
    /// Opens the FIDO2 device for one operation (spec 0066 S3.9.2 rule 2:
    /// none is kept open): the device paired at mount, checked again.
    pub fido2: &'a dyn Fn() -> Result<Device>,
    /// The PIN given at mount; the mount keeps its own copy (S8a).
    pub pin: &'a str,
    /// Ask for the PIN again (at the terminal), after the key refused the
    /// cached one; `None`: none given.
    pub ask_pin: &'a dyn Fn() -> Option<String>,
    /// `--allow-low-pin-attempts` (invariant 0017).
    pub allow_low_pin_attempts: bool,
    /// Before each touch, with what asks for it ("cat wants notes.txt").
    pub on_touch: &'a dyn Fn(&str),
    /// A line for the terminal.
    pub say: &'a dyn Fn(&str),
    /// The device's name for its change counter (`yubikey-32283437`);
    /// `None`: no counter, changes are seen only at [`StoreFs::reload`].
    pub device: Option<String>,
}

pub struct Options {
    pub read_only: bool,
    pub compression: Compression,
}

/// A file's attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attr {
    pub ino: u64,
    pub size: u64,
    pub mtime: u32,
    pub is_dir: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statfs {
    pub block_size: u32,
    pub blocks: u64,
    pub free: u64,
    pub name_len: u32,
}

/// A blob's version on the key: its head object's index and bytes (as
/// spec 0049 compares them); `None`: absent.
type Head = Option<(u8, Vec<u8>)>;

struct FileState {
    /// The content, once read or written.
    content: Option<SecretBuf>,
    encrypted: bool,
    base: Head,
    /// Uncommitted changes.
    dirty: bool,
    /// When it was last written (a dirty file's `mtime`).
    written_at: u32,
    /// An `mtime` set by `utimensat`, for the next commit.
    mtime: Option<u32>,
    handles: u32,
    /// Removed while open: never committed again (POSIX).
    unlinked: bool,
    /// Its last commit found another program's change.
    conflict: bool,
}

impl FileState {
    fn from_key(base: Head, encrypted: bool) -> Self {
        Self {
            content: None,
            encrypted,
            base,
            dirty: false,
            written_at: 0,
            mtime: None,
            handles: 0,
            unlinked: false,
            conflict: false,
        }
    }
}

/// Names and inodes; an inode follows its file through renames.
#[derive(Default)]
struct Inodes {
    by_name: HashMap<String, u64>,
    by_ino: HashMap<u64, String>,
    next: u64,
}

impl Inodes {
    fn ino(&mut self, name: &str) -> u64 {
        if let Some(&ino) = self.by_name.get(name) {
            return ino;
        }
        self.next = self.next.max(ROOT) + 1;
        self.by_name.insert(name.to_owned(), self.next);
        self.by_ino.insert(self.next, name.to_owned());
        self.next
    }

    fn name(&self, ino: u64) -> Option<&str> {
        self.by_ino.get(&ino).map(String::as_str)
    }

    fn forget_name(&mut self, name: &str) -> Option<u64> {
        let ino = self.by_name.remove(name)?;
        self.by_ino.remove(&ino);
        Some(ino)
    }

    fn rename(&mut self, ino: u64, to: &str) {
        if let Some(old) = self.by_ino.insert(ino, to.to_owned()) {
            self.by_name.remove(&old);
        }
        self.by_name.insert(to.to_owned(), ino);
    }
}

pub struct StoreFs<'a> {
    key: Key<'a>,
    options: Options,
    descriptor: Descriptor,
    cache: ManagementKeyCache,
    store: Store,
    /// The blobs of `store`, by name.
    blobs: HashMap<String, BlobInfo>,
    /// The change counter at the last whole read.
    seen: u64,
    inodes: Inodes,
    files: HashMap<u64, FileState>,
    handles: HashMap<u64, u64>,
    next_fh: u64,
    /// Why writes are refused for the rest of the session (the management
    /// key changed under the mount).
    broken: Option<String>,
    /// The PIN, until the key refuses it (S8a).
    pin: Option<Zeroizing<String>>,
}

/// A commit's failure: the PIN refused (retried once with a new one), or
/// an errno.
enum Retry {
    PinRefused,
    Errno(Errno),
}

/// Whether the key refused the PIN.
fn pin_refused(e: &anyhow::Error) -> bool {
    e.chain()
        .any(|c| c.downcast_ref::<Fido2Error>() == Some(&Fido2Error::PinInvalid))
}

fn now() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

fn head(store: &Store, name: &str) -> Head {
    store.find_head(name).map(|h| (h.index(), h.to_bytes()))
}

/// A number with thousands separators.
pub fn grouped(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// The protection of the store, for one operation, through `fido2`.
fn protection<'b>(
    key: &'b Key<'_>,
    fido2: &'b Device,
    pin: &'b str,
    descriptor: &'b Descriptor,
    cache: &'b ManagementKeyCache,
    on_touch: &'b dyn Fn(),
) -> PostQuantumProtection<'b> {
    PostQuantumProtection {
        piv: key.piv,
        reader: key.reader,
        descriptor,
        fido2,
        pin,
        on_touch,
        on_touched: &|| {},
        cache: Some(cache),
    }
}

impl<'a> StoreFs<'a> {
    /// The filesystem of `store`, a post-quantum store read from the key.
    /// `seen` is the change counter read before the store was: a write
    /// made since then is seen at the next `open`.
    pub fn new(key: Key<'a>, store: Store, seen: u64, options: Options) -> Result<Self> {
        let Some(descriptor) = store.descriptor().cloned() else {
            anyhow::bail!("a legacy store: reformat it with `yb format` to mount it");
        };
        let key_pin = key.pin.to_owned();
        let mut fs = Self {
            key,
            options,
            descriptor,
            cache: ManagementKeyCache::new(),
            store,
            blobs: HashMap::new(),
            seen,
            inodes: Inodes::default(),
            files: HashMap::new(),
            handles: HashMap::new(),
            next_fh: 1,
            broken: None,
            pin: Some(Zeroizing::new(key_pin)),
        };
        fs.reconcile();
        Ok(fs)
    }

    /// Mounting (S2): the management key into the cache, with one touch,
    /// whose second salt also opens the most recently modified encrypted
    /// blob.  Not for a read-only mount.
    pub fn unlock(&mut self) -> Result<()> {
        let extra = self.unread_encrypted(None).into_iter().next();
        let who = "yb mount".to_owned();
        let pin = self.pin.clone().unwrap_or_default();
        let (_turn, dev) = self.device_for()?;
        let on_touch = || (self.key.on_touch)(&who);
        let p = protection(
            &self.key,
            &dev,
            &pin,
            &self.descriptor,
            &self.cache,
            &on_touch,
        );
        let opened = p.unlock(&self.store, extra.as_deref())?;
        if let (Some(name), Some(data)) = (extra, opened) {
            self.keep(&name, data);
        }
        Ok(())
    }

    /// The turn and the FIDO2 device for one operation's device work
    /// (spec 0066 S3.9.7): the turn waits as the operation says (90 s at
    /// most, then `Busy`), and the device is closed before the turn is
    /// given up.
    fn device_for(&self) -> Result<(Turn, Device)> {
        let turn = Turn::take_here()?;
        let dev = (self.key.fido2)()?;
        Ok((turn, dev))
    }

    /// The number of files and the free bytes, for the mount's message.
    pub fn summary(&self) -> (usize, usize) {
        let cap = Object::continuation_payload_capacity(self.store.layout.max_object_size);
        (self.blobs.len(), self.store.free_count() * cap)
    }

    // -----------------------------------------------------------------
    // Reading the key
    // -----------------------------------------------------------------

    /// Whether the key is still the one mounted (invariant 0007).
    fn check_present(&self) -> Result<(), Errno> {
        // It reads the key: inside a turn (spec 0066 S3.9.7).
        let devices = Turn::take_here()
            .and_then(|_turn| self.key.piv.list_devices())
            .map_err(|e| self.errno(&e, "looking for the security key"))?;
        if devices
            .iter()
            .any(|d| d.reader == self.key.reader && d.serial == self.key.serial)
        {
            Ok(())
        } else {
            Err(libc::EIO)
        }
    }

    /// A whole read of the store, under the card lock (S4b).
    pub fn reload(&mut self) -> Result<(), Errno> {
        let _turn = Turn::take_here().map_err(|e| self.errno(&e, "reading the store"))?;
        self.check_present()?;
        let counter = self
            .key
            .device
            .as_deref()
            .map(yb_core::runtime::changes)
            .unwrap_or(0);
        let store = {
            let _lock = self.key.piv.exclusive(self.key.reader).map_err(|e| {
                (self.key.say)(&format!("reading the store: {e:#}"));
                libc::EIO
            })?;
            Store::from_device(self.key.reader, self.key.piv).map_err(|e| {
                (self.key.say)(&format!("reading the store: {e:#}"));
                libc::EIO
            })?
        };
        if store.descriptor().map(Descriptor::to_bytes) != Some(self.descriptor.to_bytes()) {
            (self.key.say)("the store was formatted again: unmount");
            return Err(libc::EIO);
        }
        self.store = store;
        self.seen = counter;
        self.reconcile();
        Ok(())
    }

    /// At `open` and `readdir`: a whole read when the change counter moved.
    fn refresh_if_changed(&mut self) -> Result<(), Errno> {
        let Some(device) = self.key.device.as_deref() else {
            return Ok(());
        };
        if yb_core::runtime::changes(device) == self.seen {
            return Ok(());
        }
        self.reload()
    }

    /// After the store changed: the blobs by name, and each idle file's
    /// content dropped when its blob changed (its next `open` is a first
    /// read again).  Files with uncommitted changes or open handles keep
    /// their version.
    fn reconcile(&mut self) {
        self.blobs = list_blobs(&self.store)
            .into_iter()
            .map(|b| (b.name.clone(), b))
            .collect();
        let names: Vec<(u64, String)> = self
            .inodes
            .by_ino
            .iter()
            .map(|(&i, n)| (i, n.clone()))
            .collect();
        for (ino, name) in names {
            let current = head(&self.store, &name);
            let encrypted = self.blobs.get(&name).map(|b| b.is_encrypted);
            if let Some(f) = self.files.get_mut(&ino) {
                if f.dirty || f.handles > 0 || f.unlinked || f.base == current {
                    continue;
                }
                f.content = None;
                f.base = current;
                f.encrypted = encrypted.unwrap_or(true);
            }
        }
        // Idle files whose blob is gone: forgotten.
        let gone: Vec<u64> = self
            .files
            .iter()
            .filter(|(_, f)| !f.dirty && f.handles == 0 && f.base.is_none())
            .map(|(&i, _)| i)
            .collect();
        for ino in gone {
            self.files.remove(&ino);
        }
    }

    /// Encrypted blobs not read yet, most recently modified first, but
    /// `except`.
    fn unread_encrypted(&mut self, except: Option<&str>) -> Vec<String> {
        let mut unread: Vec<&BlobInfo> = self
            .blobs
            .values()
            .filter(|b| b.is_encrypted && Some(b.name.as_str()) != except)
            .collect();
        // Newest first; equal times by name, so the choice is stable.
        unread.sort_by(|a, b| b.mtime.cmp(&a.mtime).then_with(|| a.name.cmp(&b.name)));
        let names: Vec<String> = unread.into_iter().map(|b| b.name.clone()).collect();
        names
            .into_iter()
            .filter(|n| {
                let ino = self.inodes.by_name.get(n).copied();
                !ino.and_then(|i| self.files.get(&i))
                    .is_some_and(|f| f.content.is_some())
            })
            .collect()
    }

    /// Keep `data` as the content of the blob `name`, as it is on the key.
    fn keep(&mut self, name: &str, data: Vec<u8>) {
        let ino = self.inodes.ino(name);
        let base = head(&self.store, name);
        let encrypted = self.blobs.get(name).is_some_and(|b| b.is_encrypted);
        let f = self
            .files
            .entry(ino)
            .or_insert_with(|| FileState::from_key(base.clone(), encrypted));
        if f.content.is_none() && !f.dirty {
            f.base = base;
            f.content = Some(SecretBuf::from_vec(data));
        }
    }

    /// The PIN for the next assertion: the cached one, or, after the key
    /// refused it, a new one asked at the terminal, its attempts checked
    /// first (invariant 0017).  `EACCES` when none is given.
    fn pin(&mut self) -> Result<Zeroizing<String>, Errno> {
        if let Some(pin) = &self.pin {
            return Ok(pin.clone());
        }
        let retries = (self.key.fido2)().and_then(|dev| dev.pin_retries());
        match retries {
            Ok(0) => {
                (self.key.say)("the PIN is blocked");
                return Err(libc::EACCES);
            }
            Ok(n) if n <= 3 && !self.key.allow_low_pin_attempts => {
                (self.key.say)(&format!(
                    "only {n} PIN attempts left: not trying (--allow-low-pin-attempts)"
                ));
                return Err(libc::EACCES);
            }
            _ => {}
        }
        let Some(pin) = (self.key.ask_pin)().filter(|p| !p.is_empty()) else {
            (self.key.say)("no PIN given");
            return Err(libc::EACCES);
        };
        let pin = Zeroizing::new(pin);
        self.pin = Some(pin.clone());
        Ok(pin)
    }

    /// The key refused the cached PIN (changed by another tool): never try
    /// it again (invariant 0026); the next assertion asks for it.
    fn forget_pin(&mut self) {
        self.pin = None;
        (self.key.say)("the PIN was refused (changed by another tool?): it won't be tried again");
    }

    /// The errno of a failure, said on the terminal when the user should
    /// know.
    fn errno(&self, e: &anyhow::Error, what: &str) -> Errno {
        for c in e.chain() {
            if c.downcast_ref::<Busy>().is_some() {
                (self.key.say)(&format!("{what}: {c}"));
                return libc::EBUSY;
            }
            if c.downcast_ref::<TouchInterrupted>().is_some() {
                (self.key.say)(&format!("{what}: interrupted"));
                return libc::EACCES;
            }
            if let Some(f) = c.downcast_ref::<Fido2Error>() {
                if *f == Fido2Error::NoTouch {
                    (self.key.say)(&format!("{what}: no touch in time"));
                    return libc::EACCES;
                }
            }
            if c.downcast_ref::<IntegrityError>().is_some() {
                (self.key.say)(&format!("{what}: {e:#}"));
                return libc::EIO;
            }
        }
        (self.key.say)(&format!("{what}: {e:#}"));
        libc::EIO
    }

    /// The content of `ino`, read from the key when not in memory: one
    /// assertion, which also opens the most recently modified unread
    /// encrypted blob (two per touch, S4).
    fn ensure_loaded(&mut self, ino: u64, who: &str) -> Result<(), Errno> {
        if self.files.get(&ino).is_some_and(|f| f.content.is_some()) {
            return Ok(());
        }
        let name = self.inodes.name(ino).ok_or(libc::ENOENT)?.to_owned();
        if !self.blobs.contains_key(&name) {
            return Err(libc::ENOENT);
        }
        let mut names = vec![name.clone()];
        names.extend(self.unread_encrypted(Some(&name)).into_iter().take(1));
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let what = format!("{who} {name}");
        let mut retried = false;
        let got = loop {
            let pin = self.pin()?;
            let got = match self.device_for() {
                Ok((_turn, dev)) => {
                    let on_touch = || (self.key.on_touch)(&what);
                    let p = protection(
                        &self.key,
                        &dev,
                        &pin,
                        &self.descriptor,
                        &self.cache,
                        &on_touch,
                    );
                    p.fetch_batch(&self.store, &refs)
                }
                Err(e) => Err(e),
            };
            match got {
                Err(e) if pin_refused(&e) && !retried => {
                    retried = true;
                    self.forget_pin();
                }
                got => break got,
            }
        };
        let got = got.map_err(|e| self.errno(&e, &name))?;
        let mut result = Err(libc::EIO);
        for (n, r) in names.iter().zip(got) {
            match r {
                Some(Ok(data)) => {
                    self.keep(n, data);
                    if *n == name {
                        result = Ok(());
                    }
                }
                Some(Err(e)) if *n == name => {
                    result = Err(self.errno(&e, &name));
                }
                _ => {}
            }
        }
        result
    }

    // -----------------------------------------------------------------
    // Attributes and listing
    // -----------------------------------------------------------------

    pub fn root_attr(&self) -> Attr {
        Attr {
            ino: ROOT,
            size: 0,
            mtime: now(),
            is_dir: true,
        }
    }

    fn attr_of(&self, ino: u64) -> Option<Attr> {
        if ino == ROOT {
            return Some(self.root_attr());
        }
        if let Some(f) = self.files.get(&ino) {
            if f.dirty || f.unlinked {
                let size = f.content.as_ref().map_or(0, SecretBuf::len) as u64;
                return Some(Attr {
                    ino,
                    size,
                    mtime: f.mtime.unwrap_or(f.written_at),
                    is_dir: false,
                });
            }
        }
        let name = self.inodes.name(ino)?;
        let b = self.blobs.get(name)?;
        Some(Attr {
            ino,
            size: b.plain_size as u64,
            mtime: b.mtime,
            is_dir: false,
        })
    }

    /// Whether `name` is a file: on the key, or created and not committed.
    fn exists(&self, name: &str) -> bool {
        self.blobs.contains_key(name)
            || self
                .inodes
                .by_name
                .get(name)
                .and_then(|i| self.files.get(i))
                .is_some_and(|f| f.dirty && !f.unlinked)
    }

    pub fn lookup(&mut self, name: &str) -> Result<Attr, Errno> {
        if name.len() > MAX_NAME {
            return Err(libc::ENAMETOOLONG);
        }
        if !self.exists(name) {
            return Err(libc::ENOENT);
        }
        let ino = self.inodes.ino(name);
        self.attr_of(ino).ok_or(libc::ENOENT)
    }

    pub fn getattr(&self, ino: u64) -> Result<Attr, Errno> {
        self.attr_of(ino).ok_or(libc::ENOENT)
    }

    pub fn readdir(&mut self) -> Result<Vec<(u64, String)>, Errno> {
        self.refresh_if_changed()?;
        let mut names: Vec<String> = self.blobs.keys().cloned().collect();
        for (&ino, f) in &self.files {
            if f.dirty && !f.unlinked {
                if let Some(n) = self.inodes.name(ino) {
                    if !self.blobs.contains_key(n) {
                        names.push(n.to_owned());
                    }
                }
            }
        }
        names.sort();
        Ok(names
            .into_iter()
            .map(|n| (self.inodes.ino(&n), n))
            .collect())
    }

    pub fn statfs(&self) -> Statfs {
        let cap = Object::continuation_payload_capacity(self.store.layout.max_object_size);
        Statfs {
            block_size: cap as u32,
            blocks: self.store.object_count as u64,
            free: self.store.free_count() as u64,
            name_len: MAX_NAME as u32,
        }
    }

    // -----------------------------------------------------------------
    // Opening, reading, writing
    // -----------------------------------------------------------------

    /// `open`: `write` when opened for writing, `truncate` for `O_TRUNC`.
    pub fn open(&mut self, ino: u64, write: bool, truncate: bool, who: &str) -> Result<u64, Errno> {
        if write && self.options.read_only {
            return Err(libc::EROFS);
        }
        self.refresh_if_changed()?;
        let name = self.inodes.name(ino).ok_or(libc::ENOENT)?.to_owned();
        if !self.exists(&name) {
            return Err(libc::ENOENT);
        }
        let current = head(&self.store, &name);
        let encrypted = self.blobs.get(&name).is_some_and(|b| b.is_encrypted);
        let f = self
            .files
            .entry(ino)
            .or_insert_with(|| FileState::from_key(current.clone(), encrypted));
        // The base is set at the first open, refreshed when the file has no
        // uncommitted changes (S4b).
        if f.handles == 0 && !f.dirty && f.base != current {
            f.base = current;
            f.content = None;
            f.encrypted = encrypted;
        }
        if truncate {
            f.content = Some(SecretBuf::new());
            f.dirty = true;
            f.written_at = now();
        } else {
            self.ensure_loaded(ino, &format!("{who} wants"))?;
        }
        let f = self.files.get_mut(&ino).ok_or(libc::ENOENT)?;
        f.handles += 1;
        let fh = self.next_fh;
        self.next_fh += 1;
        self.handles.insert(fh, ino);
        Ok(fh)
    }

    /// `create`: a new file, always stored encrypted (S1).
    pub fn create(&mut self, name: &str, who: &str) -> Result<(Attr, u64), Errno> {
        if self.options.read_only {
            return Err(libc::EROFS);
        }
        if name.len() > MAX_NAME {
            return Err(libc::ENAMETOOLONG);
        }
        if name.is_empty() || name.contains('/') || name.contains('\0') {
            return Err(libc::EINVAL);
        }
        let ino = self.inodes.ino(name);
        if self.exists(name) {
            let fh = self.open(ino, true, true, who)?;
            return Ok((self.attr_of(ino).ok_or(libc::ENOENT)?, fh));
        }
        let mut f = FileState::from_key(None, true);
        f.content = Some(SecretBuf::new());
        f.dirty = true;
        f.written_at = now();
        f.handles = 1;
        self.files.insert(ino, f);
        let fh = self.next_fh;
        self.next_fh += 1;
        self.handles.insert(fh, ino);
        Ok((self.attr_of(ino).ok_or(libc::ENOENT)?, fh))
    }

    fn ino_of(&self, fh: u64) -> Result<u64, Errno> {
        self.handles.get(&fh).copied().ok_or(libc::EBADF)
    }

    pub fn read(&mut self, fh: u64, offset: u64, size: u32, who: &str) -> Result<Vec<u8>, Errno> {
        let ino = self.ino_of(fh)?;
        self.ensure_loaded(ino, &format!("{who} wants"))?;
        let content = self
            .files
            .get(&ino)
            .and_then(|f| f.content.as_ref())
            .ok_or(libc::EIO)?;
        let data = content.as_slice();
        let start = (offset as usize).min(data.len());
        let end = start.saturating_add(size as usize).min(data.len());
        Ok(data[start..end].to_vec())
    }

    /// The objects a blob of `len` plain bytes needs, its trailer included
    /// (spec 0031), uncompressed.
    fn objects_for(&self, name: &str, len: usize, encrypted: bool) -> usize {
        let (overhead, trailer) = if encrypted {
            (PQ_ENCRYPTION_OVERHEAD, PQ_TRAILER_LEN_ENCRYPTED)
        } else {
            (0, PQ_TRAILER_LEN_PLAIN)
        };
        chunks_needed(
            len + overhead + trailer,
            name.len(),
            self.store.layout.max_object_size,
        )
    }

    /// Whether `name` can grow to `len` bytes: free objects, not counting
    /// those of its current version, which stays until the new one is
    /// written (spec 0031).
    fn fits(&self, name: &str, len: usize, encrypted: bool) -> bool {
        let current = self
            .store
            .find_head(name)
            .map_or(0, |h| self.store.chunk_chain(h.index()).len());
        self.objects_for(name, len, encrypted) <= self.store.free_count() + current
    }

    pub fn write(&mut self, fh: u64, offset: u64, data: &[u8], append: bool) -> Result<u32, Errno> {
        if self.options.read_only {
            return Err(libc::EROFS);
        }
        let ino = self.ino_of(fh)?;
        let name = self.inodes.name(ino).map(str::to_owned).unwrap_or_default();
        let f = self.files.get(&ino).ok_or(libc::EBADF)?;
        let content = f.content.as_ref().ok_or(libc::EIO)?;
        let offset = if append {
            content.len()
        } else {
            offset as usize
        };
        let new_len = content.len().max(offset + data.len());
        if new_len > MAX_FILE {
            return Err(libc::EFBIG);
        }
        if !f.unlinked && !self.fits(&name, new_len, f.encrypted) {
            return Err(libc::ENOSPC);
        }
        let f = self.files.get_mut(&ino).ok_or(libc::EBADF)?;
        let content = f.content.as_mut().ok_or(libc::EIO)?;
        content.write_at(offset, data);
        f.dirty = true;
        f.written_at = now();
        Ok(data.len() as u32)
    }

    /// `setattr`: the size (truncate), the modification time, and modes
    /// that match S3 (`chmod 600`, `chown` to the user) accepted and
    /// ignored.
    pub fn setattr(
        &mut self,
        ino: u64,
        size: Option<u64>,
        mtime: Option<u32>,
        mode: Option<u32>,
        owner_ok: bool,
        who: &str,
    ) -> Result<Attr, Errno> {
        if mode.is_some_and(|m| m & 0o7777 != 0o600) || !owner_ok {
            return Err(libc::EPERM);
        }
        if let Some(size) = size {
            if self.options.read_only {
                return Err(libc::EROFS);
            }
            let size = size as usize;
            if size > MAX_FILE {
                return Err(libc::EFBIG);
            }
            if size > 0 {
                self.ensure_loaded(ino, &format!("{who} wants"))?;
            }
            let name = self.inodes.name(ino).map(str::to_owned).unwrap_or_default();
            let encrypted = self.files.get(&ino).is_none_or(|f| f.encrypted);
            if !self.fits(&name, size, encrypted) {
                return Err(libc::ENOSPC);
            }
            let current = head(&self.store, &name);
            let f = self
                .files
                .entry(ino)
                .or_insert_with(|| FileState::from_key(current, encrypted));
            let content = f.content.get_or_insert_with(SecretBuf::new);
            if content.len() != size {
                content.set_len(size);
                f.dirty = true;
                f.written_at = now();
            }
        }
        if let Some(t) = mtime {
            // Kept for the next commit; on an unmodified file, ignored (no
            // rewrite just for a time).
            if let Some(f) = self.files.get_mut(&ino) {
                if f.dirty {
                    f.mtime = Some(t);
                }
            }
        }
        self.attr_of(ino).ok_or(libc::ENOENT)
    }

    // -----------------------------------------------------------------
    // Committing
    // -----------------------------------------------------------------

    /// `flush` and `fsync`: commit the file if it has uncommitted changes.
    pub fn flush(&mut self, fh: u64, who: &str) -> Result<(), Errno> {
        let ino = self.ino_of(fh)?;
        self.commit(ino, &format!("{who} saves"))
    }

    fn check_writable(&self) -> Result<(), Errno> {
        if self.options.read_only {
            return Err(libc::EROFS);
        }
        if let Some(why) = &self.broken {
            (self.key.say)(why);
            return Err(libc::EIO);
        }
        Ok(())
    }

    /// After one of the mount's own writes: the counter it moved, so that
    /// it triggers no whole read (the write's whole read under the lock
    /// already saw every counted write before it, S4b).
    fn own_write_done(&mut self) {
        if let Some((_, after)) = yb_core::runtime::take_last_change(self.key.reader) {
            self.seen = after;
        }
    }

    /// The management key changed under the mount: writes are refused
    /// until unmount (S8a).
    fn note_key_changed(&mut self, e: &anyhow::Error) {
        if e.chain().any(|c| {
            c.downcast_ref::<IntegrityError>() == Some(&IntegrityError::ManagementKeyMismatch)
        }) {
            let why = "the management key changed: writes are refused until you unmount";
            (self.key.say)(why);
            self.broken = Some(why.to_owned());
        }
    }

    fn commit(&mut self, ino: u64, who: &str) -> Result<(), Errno> {
        let Some(f) = self.files.get(&ino) else {
            return Ok(());
        };
        if !f.dirty || f.unlinked {
            return Ok(());
        }
        self.check_writable()?;
        self.check_present()?;
        let name = self.inodes.name(ino).ok_or(libc::ENOENT)?.to_owned();
        let what = format!("{who} {name}");
        let mut retried = false;
        loop {
            let pin = self.pin()?;
            match self.commit_once(ino, &name, &what, &pin) {
                Err(Retry::PinRefused) if !retried => {
                    retried = true;
                    self.forget_pin();
                }
                Err(Retry::PinRefused) => return Err(libc::EACCES),
                Err(Retry::Errno(e)) => return Err(e),
                Ok(()) => return Ok(()),
            }
        }
    }

    fn commit_once(&mut self, ino: u64, name: &str, what: &str, pin: &str) -> Result<(), Retry> {
        let name = name.to_owned();
        let f = self.files.get(&ino).ok_or(Retry::Errno(libc::ENOENT))?;
        let base = f.base.clone();
        let encrypted = f.encrypted;
        let mtime = f.mtime;
        let content = f.content.as_ref().ok_or(Retry::Errno(libc::EIO))?;
        let check = {
            let name = name.clone();
            move |now: &Store| -> Result<()> {
                if head(now, &name) == base {
                    Ok(())
                } else {
                    Err(BlobChanged(name.clone()).into())
                }
            }
        };
        let (_turn, dev) = self
            .device_for()
            .map_err(|e| Retry::Errno(self.errno(&e, &name)))?;
        let result = {
            let on_touch = || (self.key.on_touch)(what);
            let p = protection(
                &self.key,
                &dev,
                pin,
                &self.descriptor,
                &self.cache,
                &on_touch,
            );
            store_blob_with_options(
                &mut self.store,
                self.key.piv,
                &p,
                &name,
                content.as_slice(),
                encrypted,
                self.options.compression,
                None,
                WriteOptions {
                    before_write: Some(&check),
                    mtime,
                    also_remove: &[],
                },
            )
        };
        match result {
            Ok(true) => {
                let size = content.len();
                self.own_write_done();
                let base = head(&self.store, &name);
                if let Some(f) = self.files.get_mut(&ino) {
                    f.dirty = false;
                    f.mtime = None;
                    f.conflict = false;
                    f.base = base;
                }
                self.reconcile();
                (self.key.say)(&format!("Stored {name} ({} bytes).", grouped(size)));
                Ok(())
            }
            Ok(false) => {
                (self.key.say)(&format!("{name}: the store is full; not stored"));
                Err(Retry::Errno(libc::ENOSPC))
            }
            Err(e) => {
                if pin_refused(&e) {
                    return Err(Retry::PinRefused);
                }
                if e.chain().any(|c| c.downcast_ref::<BlobChanged>().is_some()) {
                    (self.key.say)(&format!(
                        "{name} changed on the key since it was opened (another program wrote \
                         it): not stored"
                    ));
                    if let Some(f) = self.files.get_mut(&ino) {
                        f.conflict = true;
                    }
                    return Err(Retry::Errno(libc::EIO));
                }
                self.note_key_changed(&e);
                Err(Retry::Errno(self.errno(&e, &name)))
            }
        }
    }

    /// `release`: the last handle closed.
    pub fn release(&mut self, fh: u64) {
        let Some(ino) = self.handles.remove(&fh) else {
            return;
        };
        let name = self.inodes.name(ino).map(str::to_owned);
        let Some(f) = self.files.get_mut(&ino) else {
            return;
        };
        f.handles = f.handles.saturating_sub(1);
        if f.handles > 0 {
            return;
        }
        if f.unlinked {
            self.files.remove(&ino);
        } else if f.conflict {
            // The next open takes the current version (S5).
            if let Some(name) = name {
                (self.key.say)(&format!("{name}: your version, not stored, was dropped"));
            }
            self.files.remove(&ino);
            self.reconcile();
        }
    }

    // -----------------------------------------------------------------
    // Removing and renaming
    // -----------------------------------------------------------------

    pub fn unlink(&mut self, name: &str) -> Result<(), Errno> {
        if self.options.read_only {
            return Err(libc::EROFS);
        }
        if !self.exists(name) {
            return Err(libc::ENOENT);
        }
        if self.blobs.contains_key(name) {
            self.check_writable()?;
            self.check_present()?;
            let pin = self.pin()?;
            let (_turn, dev) = self.device_for().map_err(|e| self.errno(&e, name))?;
            let key = {
                let on_touch = || (self.key.on_touch)(&format!("removing {name}"));
                let p = protection(
                    &self.key,
                    &dev,
                    &pin,
                    &self.descriptor,
                    &self.cache,
                    &on_touch,
                );
                p.management_key()
            }
            .map_err(|e| self.errno(&e, name))?;
            remove_blobs_checked(&mut self.store, self.key.piv, &[name], &key, None)
                .map_err(|e| self.errno(&e, name))?;
            self.own_write_done();
            (self.key.say)(&format!("Removed {name}."));
        }
        if let Some(ino) = self.inodes.forget_name(name) {
            if let Some(f) = self.files.get_mut(&ino) {
                if f.handles > 0 {
                    f.unlinked = true;
                    f.dirty = false;
                } else {
                    self.files.remove(&ino);
                }
            }
        }
        self.reconcile();
        Ok(())
    }

    /// `rename`: the name is authenticated with the blob, so the blob is
    /// written again under the new name, with its in-memory content; over
    /// an existing file, the result keeps the target's encryption, and the
    /// old blobs are removed in the same write pass (S7).
    pub fn rename(
        &mut self,
        from: &str,
        to: &str,
        no_replace: bool,
        who: &str,
    ) -> Result<(), Errno> {
        if self.options.read_only {
            return Err(libc::EROFS);
        }
        if to.len() > MAX_NAME {
            return Err(libc::ENAMETOOLONG);
        }
        if to.is_empty() || to.contains('/') || to.contains('\0') {
            return Err(libc::EINVAL);
        }
        if !self.exists(from) {
            return Err(libc::ENOENT);
        }
        if from == to {
            return Ok(());
        }
        let target_exists = self.exists(to);
        if no_replace && target_exists {
            return Err(libc::EEXIST);
        }
        self.check_writable()?;
        let src = self.inodes.ino(from);
        self.ensure_loaded(src, &format!("{who} renames"))?;
        let pin = self.pin()?;
        let src_state = self.files.get(&src).ok_or(libc::EIO)?;
        let src_base = src_state.base.clone();
        let src_on_key = self.blobs.contains_key(from);
        let encrypted = match self.blobs.get(to) {
            Some(b) => b.is_encrypted,
            None => src_state.encrypted,
        };
        let mtime = src_state.mtime;
        let content = src_state.content.as_ref().ok_or(libc::EIO)?;
        let dst_base = head(&self.store, to);
        self.check_present()?;
        let what = format!("{who} renames {from}");
        let check = {
            let (from, to) = (from.to_owned(), to.to_owned());
            let src_base = src_base.clone();
            let dst_base = dst_base.clone();
            move |now: &Store| -> Result<()> {
                if src_on_key && head(now, &from) != src_base {
                    return Err(BlobChanged(from.clone()).into());
                }
                if head(now, &to) != dst_base {
                    return Err(BlobChanged(to.clone()).into());
                }
                Ok(())
            }
        };
        let also: Vec<&str> = if src_on_key { vec![from] } else { vec![] };
        let (_turn, dev) = self.device_for().map_err(|e| self.errno(&e, to))?;
        let result = {
            let on_touch = || (self.key.on_touch)(&what);
            let p = protection(
                &self.key,
                &dev,
                &pin,
                &self.descriptor,
                &self.cache,
                &on_touch,
            );
            store_blob_with_options(
                &mut self.store,
                self.key.piv,
                &p,
                to,
                content.as_slice(),
                encrypted,
                self.options.compression,
                None,
                WriteOptions {
                    before_write: Some(&check),
                    mtime,
                    also_remove: &also,
                },
            )
        };
        match result {
            Ok(true) => {}
            Ok(false) => return Err(libc::ENOSPC),
            Err(e) => {
                if pin_refused(&e) {
                    // Not retried: the next rename asks for the PIN again.
                    self.forget_pin();
                    return Err(libc::EACCES);
                }
                if e.chain().any(|c| c.downcast_ref::<BlobChanged>().is_some()) {
                    (self.key.say)(&format!(
                        "{from}: changed on the key meanwhile (another program): not renamed"
                    ));
                    return Err(libc::EIO);
                }
                self.note_key_changed(&e);
                return Err(self.errno(&e, from));
            }
        }
        self.own_write_done();
        // The target's old file, if open elsewhere, is now unlinked.
        if let Some(old) = self.inodes.forget_name(to) {
            if let Some(f) = self.files.get_mut(&old) {
                if f.handles > 0 {
                    f.unlinked = true;
                    f.dirty = false;
                } else {
                    self.files.remove(&old);
                }
            }
        }
        self.inodes.rename(src, to);
        let base = head(&self.store, to);
        if let Some(f) = self.files.get_mut(&src) {
            f.dirty = false;
            f.mtime = None;
            f.encrypted = encrypted;
            f.base = base;
        }
        self.reconcile();
        (self.key.say)(&format!("Renamed {from} to {to}."));
        Ok(())
    }

    // -----------------------------------------------------------------
    // Unmounting
    // -----------------------------------------------------------------

    /// The files with uncommitted changes.
    pub fn dirty_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .files
            .iter()
            .filter(|(_, f)| f.dirty && !f.unlinked)
            .filter_map(|(&i, _)| self.inodes.name(i).map(str::to_owned))
            .collect();
        names.sort();
        names
    }

    /// At a normal unmount (S8): commit every file with uncommitted
    /// changes; the names of those that failed.
    pub fn commit_all(&mut self) -> Vec<String> {
        let inos: Vec<u64> = self
            .files
            .iter()
            .filter(|(_, f)| f.dirty && !f.unlinked)
            .map(|(&i, _)| i)
            .collect();
        let mut failed = Vec::new();
        for ino in inos {
            if self.commit(ino, "unmounting saves").is_err() {
                if let Some(n) = self.inodes.name(ino) {
                    failed.push(n.to_owned());
                }
            }
        }
        failed.sort();
        failed
    }

    /// Drop every cached secret and content (unmount, removal).
    pub fn forget_everything(&mut self) {
        self.files.clear();
        self.cache.clear();
    }

    /// The inode of `name`, if known (the FUSE layer's lookups).
    pub fn ino_of_name(&mut self, name: &str) -> u64 {
        self.inodes.ino(name)
    }
}
