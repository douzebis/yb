// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! The use lock (spec 0066 S3.9.2): `<device>.use` in yb's runtime
//! directory.  Sessions, a mount, yb's data commands and `yb fsck` hold it
//! shared for their life; the admin commands (`yb format`,
//! `rotate-management-key`, `management-key set`, `yb self-test`'s own
//! device work) hold it alone for their device work.  Neither side waits:
//! admin that finds a user refuses ([`InUse`]); a user that finds admin
//! gets [`Busy::Admin`](super::Busy::Admin).  A program that dies releases
//! it.
//!
//! On Windows there is no use lock (spec 0066 S3.9.8).

use crate::trace::{event, Event};

/// Admin found the key in use by a session, a mount or a yb command.
/// The message names the mount point when there is one, and never the
/// device (invariant 0011).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InUse {
    pub mount_point: Option<String>,
}

impl std::fmt::Display for InUse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.mount_point {
            Some(m) => write!(
                f,
                "this security key is in use by another program (mounted at {m}): \
                 unmount it first"
            ),
            None => f.write_str(
                "this security key is in use by another program (an application, or a yb \
                 command): close it first",
            ),
        }
    }
}

impl std::error::Error for InUse {}

/// The use lock, held until dropped.
pub struct Use {
    #[cfg(unix)]
    _file: Option<std::fs::File>,
    /// Held through a test's scheduler instead: the device and the mode.
    hooked: Option<(String, bool)>,
}

impl Use {
    /// The use lock shared, for a session, a mount, a yb data command or
    /// `yb fsck` on `device` (its name in the runtime directory).
    /// [`Busy::Admin`](super::Busy::Admin) while admin runs on it.
    pub fn shared(device: &str) -> anyhow::Result<Use> {
        Self::hooked(device, false).unwrap_or_else(|| Self::take(device, false))
    }

    /// The use lock alone, for admin on `device`.  [`InUse`] while a
    /// session, a mount or a yb data command uses it.
    pub fn alone(device: &str) -> anyhow::Result<Use> {
        Self::hooked(device, true).unwrap_or_else(|| Self::take(device, true))
    }

    /// Through a test's scheduler, when one orders the turn (spec 0066
    /// S3.13.1).
    fn hooked(device: &str, alone: bool) -> Option<anyhow::Result<Use>> {
        let hook = super::turn::test_hook()?;
        Some(hook.use_take(device, alone).map(|()| {
            event(if alone {
                Event::UseAlone
            } else {
                Event::UseShared
            });
            Use {
                #[cfg(unix)]
                _file: None,
                hooked: Some((device.to_owned(), alone)),
            }
        }))
    }

    #[cfg(unix)]
    fn take(device: &str, alone: bool) -> anyhow::Result<Use> {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        let path = super::runtime_dir()?.join(format!("{device}.use"));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|e| super::Unavailable {
                path: path.clone(),
                reason: e.to_string(),
            })?;
        let op = if alone { libc::LOCK_EX } else { libc::LOCK_SH };
        loop {
            // SAFETY: a valid open file descriptor.
            if unsafe { libc::flock(file.as_raw_fd(), op | libc::LOCK_NB) } == 0 {
                break;
            }
            let e = std::io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EWOULDBLOCK) if alone => {
                    return Err(InUse {
                        mount_point: super::mounted(device).map(|m| m.mount_point),
                    }
                    .into())
                }
                Some(libc::EWOULDBLOCK) => return Err(super::Busy::Admin.into()),
                _ => return Err(e.into()),
            }
        }
        event(if alone {
            Event::UseAlone
        } else {
            Event::UseShared
        });
        Ok(Use {
            _file: Some(file),
            hooked: None,
        })
    }

    #[cfg(not(unix))]
    fn take(_device: &str, alone: bool) -> anyhow::Result<Use> {
        event(if alone {
            Event::UseAlone
        } else {
            Event::UseShared
        });
        Ok(Use { hooked: None })
    }
}

impl Drop for Use {
    fn drop(&mut self) {
        // "Released" is written before the lock is released.
        event(Event::UseReleased);
        if let Some((device, alone)) = self.hooked.take() {
            if let Some(hook) = super::turn::test_hook() {
                hook.use_release(&device, alone);
            }
        }
    }
}
