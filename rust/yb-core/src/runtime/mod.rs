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

pub use turn::{set_default_wait, with_wait, Busy, Turn, Wait};
pub use use_lock::{InUse, Use};
