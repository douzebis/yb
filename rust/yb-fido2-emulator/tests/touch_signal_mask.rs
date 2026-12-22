// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0063 S2, invariant 0028: during a touch request, the calling
//! thread blocks every signal but the synchronous ones; with the opt-in,
//! the timer thread takes SIGINT, SIGTERM and SIGHUP, and a handler there
//! ends the request with `cancel_touch_by_signal`.  Signals are sent to the
//! whole process, as a terminal does: this test has its own process
//! (`harness = false`).

// The signal block is Linux-only (spec 0063).
#[cfg(target_os = "linux")]
mod linux {
    use std::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering::SeqCst};
    use std::time::{Duration, Instant};
    use yb_core::fido2::ffi::FidoDevIo;
    use yb_core::fido2::{
        cancel_touch_by_signal, cancel_touch_on_signals, touch_pending, Device, TouchInterrupted,
    };
    use yb_fido2_emulator::{self as emulator, Touch};

    const IO: FidoDevIo = FidoDevIo {
        open: emulator::io_open,
        close: emulator::io_close,
        read: emulator::io_read,
        write: emulator::io_write,
    };
    const PIN: &str = "654321";

    /// The thread that ran the last SIGWINCH / SIGINT handler, and the
    /// handlers' count.
    static WINCH_TID: AtomicI32 = AtomicI32::new(0);
    static WINCHES: AtomicUsize = AtomicUsize::new(0);
    static INT_TID: AtomicI32 = AtomicI32::new(0);
    /// When the SIGWINCH handler ran (monotonic, ms).
    static WINCH_AT_MS: AtomicU64 = AtomicU64::new(0);

    /// The monotonic clock in ms (`clock_gettime` is async-signal-safe).
    fn now_ms() -> u64 {
        // SAFETY: a local timespec.
        unsafe {
            let mut t: libc::timespec = std::mem::zeroed();
            libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t);
            t.tv_sec as u64 * 1000 + t.tv_nsec as u64 / 1_000_000
        }
    }

    fn tid() -> i32 {
        // SAFETY: gettid has no preconditions.
        unsafe { libc::syscall(libc::SYS_gettid) as i32 }
    }

    fn kill_self_after(sig: i32, after: Duration) -> std::thread::JoinHandle<()> {
        // SAFETY: getpid has no preconditions.
        let pid = unsafe { libc::getpid() };
        std::thread::spawn(move || {
            // The sender takes no signal itself: only the calling thread and the
            // timer thread could.
            // SAFETY: plain signal-set calls on a local set.
            unsafe {
                let mut all: libc::sigset_t = std::mem::zeroed();
                libc::sigfillset(&mut all);
                libc::pthread_sigmask(libc::SIG_BLOCK, &all, std::ptr::null_mut());
            }
            std::thread::sleep(after);
            // SAFETY: a signal to this process, whose handlers are installed.
            unsafe { libc::kill(pid, sig) };
        })
    }

    fn device() -> Device {
        emulator::power_on(None);
        let dev = Device::open_with_io(&IO).unwrap();
        dev.set_pin(PIN).unwrap();
        dev.as_etoken_for_tests(
            Duration::from_millis(300),
            Duration::from_millis(100),
            Duration::from_secs(5),
            Duration::from_secs(3),
        );
        dev
    }

    /// A SIGWINCH during the request waits: its handler runs on the calling
    /// thread only once the request is over.
    fn a_held_signal_waits_for_the_end(main_tid: i32) {
        let dev = device();
        emulator::set_touch_mode(Touch::At(Instant::now() + Duration::from_millis(700)));
        let start = now_ms();
        let sender = kill_self_after(libc::SIGWINCH, Duration::from_millis(250));
        dev.make_credential(PIN).unwrap();
        let end = now_ms();
        sender.join().unwrap();
        std::thread::sleep(Duration::from_millis(50));
        // Sent 250 ms in, held, delivered to this thread when its mask was
        // restored at the end of the request (the touch, 700 ms in).
        assert_eq!(WINCHES.load(SeqCst), 1, "SIGWINCH was delivered");
        let at = WINCH_AT_MS.load(SeqCst) - start;
        assert!(
            at >= 650,
            "SIGWINCH ran {at} ms in, during the touch request"
        );
        assert!(WINCH_AT_MS.load(SeqCst) <= end + 5, "SIGWINCH ran late");
        assert_eq!(WINCH_TID.load(SeqCst), main_tid, "on the calling thread");
        assert!(!touch_pending());
    }

    /// With the opt-in, SIGINT runs its handler on the timer thread, which
    /// cancels the request.
    fn sigint_cancels_on_the_timer_thread(main_tid: i32) {
        let dev = device();
        emulator::set_touch_mode(Touch::Never);
        let started = Instant::now();
        let sender = kill_self_after(libc::SIGINT, Duration::from_millis(400));
        let err = dev.make_credential(PIN).unwrap_err();
        // Ended right after the signal (the cycle's cancel, at most 100 ms
        // into its cycle, the hold), not at the limit.
        assert!(
            started.elapsed() < Duration::from_millis(400 + 300),
            "{:?}",
            started.elapsed()
        );
        sender.join().unwrap();
        assert_eq!(
            err.downcast_ref::<TouchInterrupted>(),
            Some(&TouchInterrupted {
                signal: Some(libc::SIGINT)
            }),
            "{err:#}"
        );
        let handler = INT_TID.load(SeqCst);
        assert_ne!(handler, 0, "the SIGINT handler ran");
        assert_ne!(handler, main_tid, "not on the calling thread");
        // The cycles before the signal, then the interrupted one: each cancel
        // was read.
        assert!(emulator::record().cancelled >= 1);
    }

    pub fn main() {
        // SAFETY: the handlers only store to atomics and call
        // cancel_touch_by_signal, which is async-signal-safe.
        unsafe {
            signal_hook::low_level::register(libc::SIGWINCH, || {
                WINCH_TID.store(tid(), SeqCst);
                WINCH_AT_MS.store(now_ms(), SeqCst);
                WINCHES.fetch_add(1, SeqCst);
            })
            .unwrap();
            signal_hook::low_level::register(libc::SIGINT, || {
                INT_TID.store(tid(), SeqCst);
                cancel_touch_by_signal(libc::SIGINT);
            })
            .unwrap();
        }
        cancel_touch_on_signals();
        let main_tid = tid();
        a_held_signal_waits_for_the_end(main_tid);
        println!("a_held_signal_waits_for_the_end ... ok");
        sigint_cancels_on_the_timer_thread(main_tid);
        println!("sigint_cancels_on_the_timer_thread ... ok");
        println!("test result: ok. 2 passed");
    }
}

fn main() {
    #[cfg(target_os = "linux")]
    linux::main();
    #[cfg(not(target_os = "linux"))]
    println!("test result: ok. 0 passed (Linux only)");
}
