// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! The card lock of a simulated device described by `YB_FIXTURE`, shared
//! by several processes at once (spec 0066 S3.11).
//!
//! Each process has the device in memory; the fixture file is the card.
//! The lock is re-entrant for the thread that holds it, as
//! [`ThreadLock`](super::lock::ThreadLock), and the outermost hold also
//! takes an exclusive `flock` on the file: it reloads the device's state
//! from the file, unless the file is still what this process last saved,
//! and saves the state back when it is released, if it changed (a read
//! writes nothing, invariant 0002).  So a process sees the
//! changes of another as a real card shows them, at its next connection,
//! and a reload looks like the card reset by another program (a verified
//! PIN is forgotten), as yb's connections leave it.
//!
//! The processes of the tests take the lock for every command, as yb's
//! connections take PC/SC's transaction; they no longer save the fixture
//! when they exit.

use super::lock::CardScheduler;
use super::PivBackend;
use anyhow::Result;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::thread::ThreadId;

pub(crate) struct FixtureLock {
    path: PathBuf,
    /// The backend whose state the file holds (set once it is built).
    piv: OnceLock<Weak<dyn PivBackend>>,
    owner: Mutex<(Option<ThreadId>, usize)>,
    free: Condvar,
    /// The file, locked, while the outermost hold lasts.
    file: Mutex<Option<File>>,
    /// What this process knows of the file and of its state.
    seen: Mutex<Seen>,
}

/// The file as this process last loaded or wrote it (another process's
/// write changes it), and the state's serialization then (this process's
/// change changes it).  Two things: a fixture written by hand (comments,
/// another order) is loaded, never rewritten by a read.
struct Seen {
    file: Option<Vec<u8>>,
    state: Option<Vec<u8>>,
}

impl FixtureLock {
    pub(crate) fn new(path: &Path) -> Arc<Self> {
        Arc::new(Self {
            path: path.to_owned(),
            piv: OnceLock::new(),
            owner: Mutex::new((None, 0)),
            free: Condvar::new(),
            file: Mutex::new(None),
            // The backend was just built from the file.
            seen: Mutex::new(Seen {
                file: std::fs::read(path).ok(),
                state: None,
            }),
        })
    }

    /// The backend whose state the file holds.
    pub(crate) fn attach(&self, piv: &Arc<dyn PivBackend>) {
        let _ = self.piv.set(Arc::downgrade(piv));
    }

    fn backend(&self) -> Option<Arc<dyn PivBackend>> {
        self.piv.get().and_then(Weak::upgrade)
    }

    /// The backend's state, serialized as `save_fixture` writes it.
    fn serialize(&self, piv: &dyn PivBackend) -> Result<Vec<u8>> {
        let mut saving = self.path.clone().into_os_string();
        saving.push(".saving");
        let saving = PathBuf::from(saving);
        piv.save_fixture(&saving)?;
        let bytes =
            std::fs::read(&saving).map_err(|e| anyhow::anyhow!("reading {saving:?}: {e}"))?;
        let _ = std::fs::remove_file(&saving);
        Ok(bytes)
    }

    /// The outermost hold begins: lock the file, and load it if another
    /// process changed it.
    fn acquire(&self) -> Result<()> {
        let file = File::options()
            .read(true)
            .write(true)
            .open(&self.path)
            .map_err(|e| anyhow::anyhow!("opening fixture {:?}: {e}", self.path))?;
        loop {
            // SAFETY: a valid descriptor, owned by `file`.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
                break;
            }
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::Interrupted {
                anyhow::bail!("locking fixture {:?}: {e}", self.path);
            }
        }
        *self.file.lock().unwrap() = Some(file);
        let Some(piv) = self.backend() else {
            return Ok(());
        };
        let now = std::fs::read(&self.path)
            .map_err(|e| anyhow::anyhow!("reading fixture {:?}: {e}", self.path))?;
        let mut seen = self.seen.lock().unwrap();
        if seen.file.as_deref() != Some(&now[..]) {
            piv.load_fixture(&self.path)?;
            seen.file = Some(now);
            seen.state = None;
        }
        if seen.state.is_none() {
            seen.state = Some(self.serialize(&*piv)?);
        }
        Ok(())
    }

    /// The outermost hold ends: save if the state changed, then unlock the
    /// file.  The file is rewritten in place, never replaced: the other
    /// processes lock it, not its name.
    fn release(&self) -> Result<()> {
        let file = self.file.lock().unwrap().take();
        if let Some(piv) = self.backend() {
            let now = self.serialize(&*piv)?;
            let mut seen = self.seen.lock().unwrap();
            if seen.state.as_deref() != Some(&now[..]) {
                std::fs::write(&self.path, &now)
                    .map_err(|e| anyhow::anyhow!("writing fixture {:?}: {e}", self.path))?;
                seen.file = Some(now.clone());
                seen.state = Some(now);
            }
        }
        // Closing the file releases its lock.
        drop(file);
        Ok(())
    }
}

impl CardScheduler for FixtureLock {
    fn lock(&self) {
        let me = std::thread::current().id();
        let mut owner = self.owner.lock().unwrap();
        while owner.0.is_some_and(|t| t != me) {
            owner = self.free.wait(owner).unwrap();
        }
        owner.0 = Some(me);
        owner.1 += 1;
        if owner.1 == 1 {
            drop(owner);
            if let Err(e) = self.acquire() {
                panic!("the shared fixture: {e:#}");
            }
        }
    }

    fn unlock(&self) {
        let mut owner = self.owner.lock().unwrap();
        if owner.1 == 1 {
            if let Err(e) = self.release() {
                panic!("the shared fixture: {e:#}");
            }
        }
        owner.1 -= 1;
        if owner.1 == 0 {
            owner.0 = None;
            self.free.notify_all();
        }
    }

    fn command(&self) -> Result<()> {
        Ok(())
    }
}
