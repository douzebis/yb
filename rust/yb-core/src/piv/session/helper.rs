// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! The card lock, bounded (spec 0066 S3.9.2): PC/SC has no timed
//! transaction, so a library call or a mount's operation begins its
//! transaction on a helper thread, one per reader, and waits for it with
//! the rest of its bound and its token.  If the caller gives up, the
//! helper ends the transaction once it gets it (dropping the connection
//! ends it); a later call on that reader adopts a pending helper.

use crate::cancel::{Cancel, Canceled};
use crate::runtime::Busy;
use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

struct Slot<T> {
    result: Option<anyhow::Result<T>>,
    /// The caller gave up: the helper drops what it gets.
    abandoned: bool,
}

struct Pending<T> {
    slot: Mutex<Slot<T>>,
    ready: Condvar,
}

/// The helpers of a kind of connection, by reader.
pub(crate) struct Helpers<T> {
    pending: Mutex<HashMap<String, Arc<Pending<T>>>>,
}

impl<T: Send + 'static> Helpers<T> {
    pub(crate) fn new() -> Self {
        Self {
            pending: Mutex::new(HashMap::new()),
        }
    }

    /// `connect` on a helper thread for `key` (or the pending helper's
    /// result), waited for until `deadline`: then [`Busy::Card`], or
    /// [`Canceled`] by `cancel`.
    pub(crate) fn wait(
        self: &Arc<Self>,
        key: &str,
        connect: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
        deadline: Instant,
        cancel: Option<&Cancel>,
    ) -> anyhow::Result<T> {
        let pending = {
            let mut all = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            let pending = all
                .entry(key.to_owned())
                .or_insert_with(|| {
                    let pending = Arc::new(Pending {
                        slot: Mutex::new(Slot {
                            result: None,
                            abandoned: false,
                        }),
                        ready: Condvar::new(),
                    });
                    let (helpers, key, p) =
                        (Arc::clone(self), key.to_owned(), Arc::clone(&pending));
                    std::thread::spawn(move || helpers.help(&key, &p, connect));
                    pending
                })
                .clone();
            // Adopted: the helper's result is this call's.
            pending
                .slot
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .abandoned = false;
            pending
        };
        let mut slot = pending.slot.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if let Some(result) = slot.result.take() {
                drop(slot);
                let mut all = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
                if all.get(key).is_some_and(|p| Arc::ptr_eq(p, &pending)) {
                    all.remove(key);
                }
                return result;
            }
            let now = Instant::now();
            if cancel.is_some_and(Cancel::is_canceled) {
                slot.abandoned = true;
                return Err(Canceled.into());
            }
            if now >= deadline {
                slot.abandoned = true;
                return Err(Busy::Card.into());
            }
            let wait = (deadline - now).min(Duration::from_millis(10));
            slot = pending
                .ready
                .wait_timeout(slot, wait)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    fn help(
        &self,
        key: &str,
        pending: &Arc<Pending<T>>,
        connect: impl FnOnce() -> anyhow::Result<T>,
    ) {
        let result = connect();
        let mut all = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        let mut slot = pending.slot.lock().unwrap_or_else(PoisonError::into_inner);
        if slot.abandoned {
            // Nobody waits: end the transaction at once.
            drop(result);
            if all.get(key).is_some_and(|p| Arc::ptr_eq(p, pending)) {
                all.remove(key);
            }
            return;
        }
        slot.result = Some(result);
        pending.ready.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn slow(ms: u64, value: u32) -> impl FnOnce() -> anyhow::Result<u32> + Send {
        move || {
            std::thread::sleep(Duration::from_millis(ms));
            Ok(value)
        }
    }

    #[test]
    fn a_free_card_comes_at_once() {
        let h = Arc::new(Helpers::new());
        let deadline = Instant::now() + Duration::from_secs(5);
        assert_eq!(h.wait("r", slow(0, 7), deadline, None).unwrap(), 7);
    }

    #[test]
    fn a_held_card_gives_busy_then_a_later_call_adopts_the_helper() {
        let h = Arc::new(Helpers::new());
        let deadline = Instant::now() + Duration::from_millis(50);
        let e = h.wait("r", slow(300, 1), deadline, None).unwrap_err();
        assert_eq!(e.downcast_ref::<Busy>(), Some(&Busy::Card));
        // The second call's own connect is never run: it adopts the first.
        let deadline = Instant::now() + Duration::from_secs(5);
        let got = h.wait("r", slow(0, 2), deadline, None).unwrap();
        assert_eq!(got, 1);
    }

    #[test]
    fn an_abandoned_helper_drops_what_it_gets() {
        struct Counted(Arc<AtomicUsize>);
        impl Drop for Counted {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let dropped = Arc::new(AtomicUsize::new(0));
        let h: Arc<Helpers<Counted>> = Arc::new(Helpers::new());
        let cancel = Cancel::new();
        cancel.cancel();
        let d = Arc::clone(&dropped);
        let deadline = Instant::now() + Duration::from_secs(5);
        let e = h
            .wait(
                "r",
                move || {
                    std::thread::sleep(Duration::from_millis(50));
                    Ok(Counted(d))
                },
                deadline,
                Some(&cancel),
            )
            .err()
            .unwrap();
        assert!(e.downcast_ref::<Canceled>().is_some());
        let start = Instant::now();
        while dropped.load(Ordering::SeqCst) == 0 {
            assert!(start.elapsed() < Duration::from_secs(5), "never dropped");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(h.pending.lock().unwrap().is_empty());
    }
}
