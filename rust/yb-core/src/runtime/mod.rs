// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! yb's runtime directory and its locks (spec 0062 S4b, S8a; spec 0066
//! S3.9.2): the files of a security key (the mount's lock, the change
//! counter), the turn, and the use lock.
//!
//! The files are Unix only; on Windows the turn is a mutex inside the
//! process and there is no use lock (spec 0066 S3.9.8).

#[cfg(unix)]
mod files;
#[cfg(unix)]
pub use files::*;

pub mod turn;
pub mod use_lock;

use std::path::PathBuf;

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

pub use turn::{set_default_wait, with_wait, Busy, Turn, Wait};

/// The variable by which a test build's processes on a simulated device
/// (`YB_FIXTURE`) take the use lock, with a private `XDG_RUNTIME_DIR`.
pub const FIXTURE_LOCKS_ENV: &str = "YB_FIXTURE_LOCKS";

/// Whether this process's commands take the use lock: always on real
/// devices; on a simulated one only when a test asks, since the suites
/// run in parallel on one simulated serial, in the developer's own
/// directory (spec 0066 S3.11).
pub fn real_locks() -> bool {
    crate::piv::fixture_path().is_none() || std::env::var_os(FIXTURE_LOCKS_ENV).is_some()
}

/// Whether this process is on a simulated device and a test asks it for
/// the locks: the device's commands then take the turn, as a real
/// device's connections do (spec 0066 S3.13.3).
pub(crate) fn fixture_locks() -> bool {
    crate::piv::fixture_path().is_some() && std::env::var_os(FIXTURE_LOCKS_ENV).is_some()
}

/// The variable by which a test build's processes on a simulated device
/// say that they take the turn without taking it: the negative run of
/// `yb self-test --jobs`, in which the trace checker must find a violation
/// (spec 0066 S3.13.3).  Ignored without the `test-fixture` feature.
pub const FIXTURE_NO_TURN_ENV: &str = "YB_FIXTURE_NO_TURN";

pub(crate) fn turn_switched_off() -> bool {
    fixture_locks() && std::env::var_os(FIXTURE_NO_TURN_ENV).is_some()
}

pub use use_lock::{InUse, Use};
