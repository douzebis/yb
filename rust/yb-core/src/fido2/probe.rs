// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! libfido2's own lock on a FIDO2 node (spec 0066 S3.9.2 rule 3, Linux):
//! libfido2 1.17 takes an exclusive `flock` on the node when it opens it,
//! retries for about 21 s, and keeps it until it closes the device
//! (checked on 2026-12-31).  yb tries that lock, without waiting, before it
//! opens a node, and releases it at once, so libfido2 never waits on yb's
//! probe: a program outside the boundary that holds the FIDO2 side (ssh,
//! pam-u2f, an older yb) gives `Busy` instead of a 21 s wait and a wrong
//! error.  The nodes this process has open are not probed: their lock is
//! its own.

use std::sync::{Mutex, PoisonError};

static OPEN: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// This process opened the node `path`.
pub(crate) fn opened(path: &str) {
    OPEN.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(path.to_owned());
}

/// This process closed the node `path`.
pub(crate) fn closed(path: &str) {
    let mut open = OPEN.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(i) = open.iter().position(|p| p == path) {
        open.swap_remove(i);
    }
}

/// Whether another program holds libfido2's lock on the node `path`.
/// `false` when it can't be told (no permission, no such node, not Linux).
pub(crate) fn held_elsewhere(path: &str) -> bool {
    if OPEN
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .any(|p| p == path)
    {
        return false;
    }
    held(path)
}

#[cfg(target_os = "linux")]
fn held(path: &str) -> bool {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    else {
        return false;
    };
    loop {
        // SAFETY: a valid descriptor; closing it releases the probe.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return false;
        }
        match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EWOULDBLOCK) => return true,
            _ => return false,
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn held(_path: &str) -> bool {
    false
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::io::AsRawFd;

    #[test]
    fn a_lock_held_elsewhere_is_seen_and_the_probe_takes_nothing() {
        let path = std::env::temp_dir().join(format!("yb-probe-{}", std::process::id()));
        std::fs::write(&path, b"").unwrap();
        let p = path.to_str().unwrap();
        assert!(!held_elsewhere(p));
        // The probe released its lock: another taker gets it.
        let other = std::fs::File::open(&path).unwrap();
        // SAFETY: a valid descriptor.
        assert_eq!(
            unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        assert!(held_elsewhere(p));
        // This process's own open node is not probed.
        opened(p);
        assert!(!held_elsewhere(p));
        closed(p);
        assert!(held_elsewhere(p));
        drop(other);
        assert!(!held_elsewhere(p));
        let _ = std::fs::remove_file(&path);
    }
}
