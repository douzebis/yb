// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Cancel tokens (spec 0066 S3.8): one per operation.  The application
//! makes one, gives it to a call, and keeps a clone for its Cancel button.
//! A canceled token stays canceled, and never affects another call.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// A cancel token; clones share it.  Canceled from any thread.
#[derive(Clone, Debug, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
    pub fn new() -> Self {
        Self::default()
    }

    /// Cancel the operation this token was given to.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_canceled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// `Err(Canceled)` if `token` is canceled.
    pub fn check(token: Option<&Cancel>) -> Result<(), Canceled> {
        match token {
            Some(t) if t.is_canceled() => Err(Canceled),
            _ => Ok(()),
        }
    }
}

/// The call's token was canceled: nothing was written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Canceled;

impl std::fmt::Display for Canceled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("canceled: nothing was changed")
    }
}

impl std::error::Error for Canceled {}
