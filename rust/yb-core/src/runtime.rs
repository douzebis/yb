// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! The host-side files of a security key (spec 0062 S4b, S8a), in
//! `$XDG_RUNTIME_DIR/yb/`, named by the device's family and serial
//! (`yubikey-32283437`, `etoken-605NBN60`):
//!
//! - `<device>.mount`: held with an exclusive `flock` by a running
//!   `yb mount` for its whole life; it records the mount point and the
//!   process ID.  The kernel releases the lock when the process ends, so a
//!   crash never leaves a stale "mounted".
//! - `<device>.changes`: the change counter, a 64-bit little-endian
//!   integer, incremented under a short `flock` after every write to the
//!   store by a front end that registered the device
//!   ([`register_device`]); a mount compares it to know whether to read
//!   the store again.
//!
//! Without `$XDG_RUNTIME_DIR`, writers skip the counter, and there is no
//! mount to find.

use crate::piv::DeviceFamily;
use anyhow::{bail, Context as _, Result};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::sync::Mutex;

/// The name of a device's files: its family and its serial (a YubiKey and
/// an eToken could share a serial), with any character other than a
/// letter, a digit, `-` or `_` replaced by `_`.
pub fn device_name(family: DeviceFamily, serial: &str) -> String {
    let family = match family {
        DeviceFamily::YubiKey => "yubikey",
        DeviceFamily::ETokenFusion => "etoken",
    };
    let serial: String = serial
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{family}-{serial}")
}

/// `$XDG_RUNTIME_DIR/yb`, created (mode 0700) when missing; `None` without
/// `$XDG_RUNTIME_DIR`.
pub fn runtime_dir() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty())?;
    let dir = PathBuf::from(base).join("yb");
    if !dir.is_dir() {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&dir)
            .ok()?;
    }
    Some(dir)
}

fn open_file(path: &PathBuf) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC)
        .open(path)
}

fn flock(file: &File, op: libc::c_int) -> std::io::Result<()> {
    loop {
        // SAFETY: a valid open file descriptor.
        if unsafe { libc::flock(file.as_raw_fd(), op) } == 0 {
            return Ok(());
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

// ---------------------------------------------------------------------------
// The change counter
// ---------------------------------------------------------------------------

fn changes_path(device: &str) -> Option<PathBuf> {
    runtime_dir().map(|d| d.join(format!("{device}.changes")))
}

fn read_counter(file: &mut File) -> std::io::Result<u64> {
    let mut buf = [0u8; 8];
    file.seek(SeekFrom::Start(0))?;
    let mut got = 0;
    while got < 8 {
        let n = file.read(&mut buf[got..])?;
        if n == 0 {
            // A missing or short file reads as 0.
            return Ok(0);
        }
        got += n;
    }
    Ok(u64::from_le_bytes(buf))
}

/// The device's change counter: 0 when there is none.
pub fn changes(device: &str) -> u64 {
    let Some(path) = changes_path(device) else {
        return 0;
    };
    let Ok(mut file) = open_file(&path) else {
        return 0;
    };
    if flock(&file, libc::LOCK_SH).is_err() {
        return 0;
    }
    read_counter(&mut file).unwrap_or(0)
}

/// Increment the device's change counter; its values before and after.
/// `None` when there is no runtime directory or the file can't be used.
pub fn bump_changes(device: &str) -> Option<(u64, u64)> {
    let path = changes_path(device)?;
    let mut file = open_file(&path).ok()?;
    flock(&file, libc::LOCK_EX).ok()?;
    let before = read_counter(&mut file).ok()?;
    let after = before.wrapping_add(1);
    file.seek(SeekFrom::Start(0)).ok()?;
    file.write_all(&after.to_le_bytes()).ok()?;
    Some((before, after))
}

/// A device a front end registered: its reader, its files' name, and the
/// counter's values around this process's last write to it.
struct Registered {
    reader: String,
    device: String,
    last: Option<(u64, u64)>,
}

static REGISTERED: Mutex<Vec<Registered>> = Mutex::new(Vec::new());

/// Count this process's writes to the store of `reader` in the device's
/// change counter (the CLI and libyubiblob do; simulated devices in tests
/// don't, unless a test asks).  Registering a reader again replaces it.
pub fn register_device(reader: &str, family: DeviceFamily, serial: &str) {
    let device = device_name(family, serial);
    let mut all = REGISTERED.lock().unwrap_or_else(|e| e.into_inner());
    all.retain(|r| r.reader != reader);
    all.push(Registered {
        reader: reader.to_owned(),
        device,
        last: None,
    });
}

/// After a write to the store of `reader`: increment its device's change
/// counter, if a front end registered it.  Called by the orchestrator.
pub(crate) fn note_change(reader: &str) {
    let mut all = REGISTERED.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(r) = all.iter_mut().find(|r| r.reader == reader) {
        r.last = bump_changes(&r.device);
    }
}

/// The counter's values before and after this process's last write to the
/// store of `reader`, and forget them: a mount compares them with what it
/// last saw, so that its own writes trigger no whole read.
pub fn take_last_change(reader: &str) -> Option<(u64, u64)> {
    let mut all = REGISTERED.lock().unwrap_or_else(|e| e.into_inner());
    all.iter_mut()
        .find(|r| r.reader == reader)
        .and_then(|r| r.last.take())
}

// ---------------------------------------------------------------------------
// The mount's lock
// ---------------------------------------------------------------------------

/// A running mount of a device, as its lock file records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mounted {
    pub mount_point: String,
    pub pid: u32,
}

fn mount_path(device: &str) -> Option<PathBuf> {
    runtime_dir().map(|d| d.join(format!("{device}.mount")))
}

/// The lock a running `yb mount` holds; released when dropped or when the
/// process ends.
pub struct MountLock {
    _file: File,
}

impl MountLock {
    /// Take the device's mount lock, recording `mount_point` and this
    /// process's ID.  Fails if another mount holds it, or without
    /// `$XDG_RUNTIME_DIR`.
    pub fn acquire(device: &str, mount_point: &str) -> Result<MountLock> {
        let Some(path) = mount_path(device) else {
            bail!("XDG_RUNTIME_DIR is not set: yb mount needs it for its lock and change counter");
        };
        let mut file = open_file(&path).with_context(|| format!("opening {}", path.display()))?;
        if flock(&file, libc::LOCK_EX | libc::LOCK_NB).is_err() {
            if let Some(m) = read_mounted(&mut file) {
                bail!(
                    "this security key is already mounted at {} (yb mount, process {})",
                    m.mount_point,
                    m.pid
                );
            }
            bail!("this security key is already mounted");
        }
        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        writeln!(file, "{}\n{}", std::process::id(), mount_point)?;
        file.flush()?;
        Ok(MountLock { _file: file })
    }
}

fn read_mounted(file: &mut File) -> Option<Mounted> {
    let mut text = String::new();
    file.seek(SeekFrom::Start(0)).ok()?;
    file.read_to_string(&mut text).ok()?;
    let mut lines = text.lines();
    let pid = lines.next()?.trim().parse().ok()?;
    let mount_point = lines.next()?.to_owned();
    Some(Mounted { mount_point, pid })
}

/// Whether a running `yb mount` holds the device's lock, and where: tries
/// the lock without waiting.  `None` when no mount runs (or without
/// `$XDG_RUNTIME_DIR`).
pub fn mounted(device: &str) -> Option<Mounted> {
    let path = mount_path(device)?;
    if !path.exists() {
        return None;
    }
    let mut file = open_file(&path).ok()?;
    // SAFETY: a valid open file descriptor.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0 {
        // Free: nobody holds it (the descriptor's lock goes with `file`).
        return None;
    }
    Some(read_mounted(&mut file).unwrap_or(Mounted {
        mount_point: "?".to_owned(),
        pid: 0,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_names_keep_the_family_and_a_safe_serial() {
        assert_eq!(
            device_name(DeviceFamily::YubiKey, "32283437"),
            "yubikey-32283437"
        );
        assert_eq!(
            device_name(DeviceFamily::ETokenFusion, "605N/B N60"),
            "etoken-605N_B_N60"
        );
    }
}
