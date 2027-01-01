// SPDX-FileCopyrightText: 2026, 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! yb's runtime directory and the host-side files of a security key
//! (spec 0062 S4b, S8a; spec 0066 S3.9.2), named by the device's family
//! and serial (`yubikey-32283437`, `etoken-605NBN60`):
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
//! The directory is one per user ([`runtime_dir`]); every program of the
//! user that follows this protocol finds the same one.

use crate::piv::DeviceFamily;
use anyhow::{bail, Context as _, Result};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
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

/// yb's runtime directory is missing and can't be made safe: no device
/// call that needs a lock can run (spec 0066 S3.9.2).  The message names
/// the path, never a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unavailable {
    pub path: PathBuf,
    pub reason: String,
}

impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "yb's runtime directory {} can't be used: {}",
            self.path.display(),
            self.reason
        )
    }
}

impl std::error::Error for Unavailable {}

/// What the rules of [`runtime_dir`] look at.
#[derive(Debug, Clone, Default)]
pub struct DirInputs {
    pub xdg_runtime_dir: Option<PathBuf>,
    /// `$SNAP_INSTANCE_NAME`, inside a snap.
    pub snap_instance: Option<String>,
    pub uid: u32,
    /// Whether `/run/user/<uid>` exists and belongs to the user.
    pub run_user: bool,
    /// The home directory from the password database.
    pub home: Option<PathBuf>,
    pub macos: bool,
}

/// Where the runtime directory is, by the four rules of spec 0066 S3.9.2,
/// in order of preference; `Err` when a confined snap has no way to
/// coordinate.
pub fn dir_candidates(i: &DirInputs) -> std::result::Result<Vec<PathBuf>, Unavailable> {
    let run_user = PathBuf::from(format!("/run/user/{}", i.uid)).join("yb");
    let mut out = Vec::new();
    if let Some(xdg) = &i.xdg_runtime_dir {
        // A strict or devmode snap's own directory: use its parent's.
        let confined = i.snap_instance.as_deref().is_some_and(|name| {
            xdg.file_name()
                .is_some_and(|f| f.to_string_lossy() == format!("snap.{name}"))
        });
        if confined {
            return if i.run_user {
                Ok(vec![run_user])
            } else {
                Err(Unavailable {
                    path: run_user,
                    reason: "security keys aren't supported in this snap".to_owned(),
                })
            };
        }
        out.push(xdg.join("yb"));
        return Ok(out);
    }
    if i.run_user {
        out.push(run_user);
    }
    if let Some(home) = &i.home {
        out.push(if i.macos {
            home.join("Library/Application Support/yb/run")
        } else {
            home.join(".local/state/yb/run")
        });
    }
    out.push(PathBuf::from(format!("/tmp/yb-{}", i.uid)));
    Ok(out)
}

fn real_inputs() -> DirInputs {
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    let run_user = {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(format!("/run/user/{uid}"))
            .is_ok_and(|m| m.is_dir() && m.uid() == uid)
    };
    DirInputs {
        xdg_runtime_dir: std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from),
        snap_instance: std::env::var("SNAP_INSTANCE_NAME")
            .ok()
            .filter(|v| !v.is_empty()),
        uid,
        run_user,
        home: password_home(uid),
        macos: cfg!(target_os = "macos"),
    }
}

/// The user's home directory from the password database (not `$HOME`,
/// which snaps and builds override).
fn password_home(uid: u32) -> Option<PathBuf> {
    use std::ffi::CStr;
    use std::os::unix::ffi::OsStrExt;
    let mut buf = vec![0u8; 16384];
    // SAFETY: a zeroed passwd to fill.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: buffers valid for their lengths; `result` tells success.
    let r = unsafe {
        libc::getpwuid_r(
            uid,
            &mut pwd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut result,
        )
    };
    if r != 0 || result.is_null() || pwd.pw_dir.is_null() {
        return None;
    }
    // SAFETY: pw_dir points into `buf`, NUL-terminated.
    let dir = unsafe { CStr::from_ptr(pwd.pw_dir) };
    let dir = PathBuf::from(std::ffi::OsStr::from_bytes(dir.to_bytes()));
    (dir.is_absolute() && dir.is_dir()).then_some(dir)
}

/// Make `dir` a directory of the user's, closed to others, not a symbolic
/// link: create it (mode 0700) when missing, close it when open to others.
pub fn ensure_private_dir(dir: &Path) -> std::result::Result<(), Unavailable> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let fail = |reason: String| Unavailable {
        path: dir.to_owned(),
        reason,
    };
    if std::fs::symlink_metadata(dir).is_err() {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(dir)
            .map_err(|e| fail(format!("can't create it: {e}")))?;
    }
    let meta = std::fs::symlink_metadata(dir).map_err(|e| fail(e.to_string()))?;
    if meta.file_type().is_symlink() {
        return Err(fail("it is a symbolic link".to_owned()));
    }
    if !meta.is_dir() {
        return Err(fail("it is not a directory".to_owned()));
    }
    // SAFETY: getuid has no preconditions.
    if meta.uid() != unsafe { libc::getuid() } {
        return Err(fail("it belongs to another user".to_owned()));
    }
    if meta.mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| fail(format!("it is open to others and can't be closed: {e}")))?;
    }
    Ok(())
}

/// yb's runtime directory (spec 0066 S3.9.2): `$XDG_RUNTIME_DIR/yb`, or in
/// a confined snap its parent's; else `/run/user/<uid>/yb`; else under the
/// home directory from the password database; else `/tmp/yb-<uid>`.  It
/// is created (mode 0700) when missing, and must belong to the user,
/// closed to others, not a symbolic link; the first rule that gives such a
/// directory is used.  [`Unavailable`] when none does.
pub fn runtime_dir() -> std::result::Result<PathBuf, Unavailable> {
    let candidates = dir_candidates(&real_inputs())?;
    let mut last = None;
    for dir in candidates {
        match ensure_private_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) => last = Some(e),
        }
    }
    Err(last.expect("at least one candidate"))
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
    runtime_dir()
        .ok()
        .map(|d| d.join(format!("{device}.changes")))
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

fn mount_path(device: &str) -> std::result::Result<PathBuf, Unavailable> {
    runtime_dir().map(|d| d.join(format!("{device}.mount")))
}

/// The lock a running `yb mount` holds; released when dropped or when the
/// process ends.
pub struct MountLock {
    _file: File,
}

impl MountLock {
    /// Take the device's mount lock, recording `mount_point` and this
    /// process's ID.  Fails if another mount holds it, or without a
    /// runtime directory.
    pub fn acquire(device: &str, mount_point: &str) -> Result<MountLock> {
        let path = mount_path(device)?;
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
/// the lock without waiting.  `None` when no mount runs (or without a
/// runtime directory).
pub fn mounted(device: &str) -> Option<Mounted> {
    let path = mount_path(device).ok()?;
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

    fn inputs() -> DirInputs {
        DirInputs {
            uid: 1000,
            run_user: true,
            home: Some("/home/u".into()),
            ..DirInputs::default()
        }
    }

    #[test]
    fn the_runtime_directory_s_four_rules() {
        let p = |s: &str| PathBuf::from(s);
        // 1. XDG_RUNTIME_DIR, alone.
        let i = DirInputs {
            xdg_runtime_dir: Some(p("/run/user/1000")),
            ..inputs()
        };
        assert_eq!(dir_candidates(&i).unwrap(), [p("/run/user/1000/yb")]);
        // 2, 3, 4 without it: /run/user, the home, /tmp.
        assert_eq!(
            dir_candidates(&inputs()).unwrap(),
            [
                p("/run/user/1000/yb"),
                p("/home/u/.local/state/yb/run"),
                p("/tmp/yb-1000")
            ]
        );
        let i = DirInputs {
            run_user: false,
            macos: true,
            ..inputs()
        };
        assert_eq!(
            dir_candidates(&i).unwrap(),
            [
                p("/home/u/Library/Application Support/yb/run"),
                p("/tmp/yb-1000")
            ]
        );
        let i = DirInputs {
            run_user: false,
            home: None,
            ..inputs()
        };
        assert_eq!(dir_candidates(&i).unwrap(), [p("/tmp/yb-1000")]);
    }

    #[test]
    fn a_confined_snap_uses_its_parent_s_directory_or_nothing() {
        let p = |s: &str| PathBuf::from(s);
        let snap = DirInputs {
            xdg_runtime_dir: Some(p("/run/user/1000/snap.keepassyb")),
            snap_instance: Some("keepassyb".into()),
            ..inputs()
        };
        assert_eq!(dir_candidates(&snap).unwrap(), [p("/run/user/1000/yb")]);
        let refused = DirInputs {
            run_user: false,
            ..snap.clone()
        };
        let e = dir_candidates(&refused).unwrap_err();
        assert!(
            e.to_string().contains("aren't supported in this snap"),
            "{e}"
        );
        // A classic snap keeps the user's directory.
        let classic = DirInputs {
            xdg_runtime_dir: Some(p("/run/user/1000")),
            ..snap
        };
        assert_eq!(dir_candidates(&classic).unwrap(), [p("/run/user/1000/yb")]);
    }

    #[test]
    fn the_directory_is_made_private_or_refused() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("yb-rt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        // Created, mode 0700.
        let dir = base.join("a/yb");
        ensure_private_dir(&dir).unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        // Open to others: closed.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&dir).unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        // A symbolic link, or a file: refused, naming the path.
        let link = base.join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        let e = ensure_private_dir(&link).unwrap_err();
        assert!(e.to_string().contains("symbolic link"), "{e}");
        assert!(e.to_string().contains(&link.display().to_string()), "{e}");
        let file = base.join("file");
        std::fs::write(&file, b"").unwrap();
        assert!(ensure_private_dir(&file).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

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
