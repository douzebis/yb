// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! The touch observer of a session (spec 0066 S3.8): told before each touch
//! request what the touch is for, and after it, whatever the outcome, that
//! it is over.  It runs on the calling thread, inside the turn: a device
//! call from inside it is refused.

use super::{refused, Kind};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// What a touch is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TouchReason {
    /// To tell the session's key from the others connected.
    Select,
    /// To read or write the store.
    Confirm,
}

/// Told of a session's touches.
pub trait TouchObserver {
    /// The key waits for a touch.
    fn waiting(&mut self, reason: TouchReason);
    /// It no longer does: touched, refused, timed out or canceled.
    fn done(&mut self);
}

type Shared = Arc<Mutex<Option<Box<dyn TouchObserver + Send>>>>;

/// The session's observer, if any, shared with its context's callbacks,
/// and how many touches it asked to confirm.
#[derive(Clone, Default)]
pub(super) struct Observer(Shared, Arc<AtomicUsize>);

thread_local! {
    static INSIDE: Cell<bool> = const { Cell::new(false) };
}

impl Observer {
    pub(super) fn set(&self, observer: Option<Box<dyn TouchObserver + Send>>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = observer;
    }

    pub(super) fn confirmations(&self) -> usize {
        self.1.load(Ordering::Relaxed)
    }

    pub(super) fn waiting(&self, reason: TouchReason) {
        if reason == TouchReason::Confirm {
            self.1.fetch_add(1, Ordering::Relaxed);
        }
        self.tell(|o| o.waiting(reason));
    }

    pub(super) fn done(&self) {
        self.tell(|o| o.done());
    }

    /// The mark goes even when the observer panics (its panic is the
    /// caller's).
    fn tell(&self, f: impl FnOnce(&mut dyn TouchObserver)) {
        struct Inside;
        impl Drop for Inside {
            fn drop(&mut self) {
                INSIDE.with(|i| i.set(false));
            }
        }
        let mut observer = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(o) = observer.as_mut() {
            INSIDE.with(|i| i.set(true));
            let _inside = Inside;
            f(o.as_mut());
        }
    }
}

/// A device call from inside an observer is refused, before any wait.
pub(super) fn refuse_inside_an_observer() -> anyhow::Result<()> {
    if INSIDE.with(Cell::get) {
        return Err(refused(
            Kind::InvalidArgument,
            "a device call from inside a touch observer",
        ));
    }
    Ok(())
}
