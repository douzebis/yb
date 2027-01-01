// SPDX-FileCopyrightText: 2026, 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Recovering a locked-up Thales eToken Fusion at discovery (spec 0064).
//!
//! A FIDO2 request left waiting for a touch by another program (or a
//! process killed during one) can wedge the eToken's USB bridge: pcscd then
//! shows the reader unavailable, or not at all, and yb would only say "no
//! connected security key".  Before the first PC/SC call of a discovery,
//! yb looks at each eToken in sysfs:
//!
//! - when pcscd doesn't hold its CCID interface, yb asks the bridge
//!   directly (one `GetSlotStatus` over usbfs, never a second one):
//!   healthy, wedged (not accepted, or another command's reply), or busy
//!   (accepted, unanswered: a FIDO2 request is pending; yb opens `hidraw`
//!   read-only, writes nothing, and waits up to 35 s for the reply);
//! - when pcscd holds it, yb asks pcscd (`UNAVAILABLE` or `MUTE`: wedged);
//! - a wedged token is drained (two CTAPHID `INIT`s on `hidraw`) and reset
//!   (`USBDEVFS_RESET`), with yb's udev rule;
//! - what can't be fixed is remembered, so the command says why
//!   ([`EtokenUnavailable`]) instead of "no connected security key".
//!
//! The decisions are here; the operations are behind [`Ops`], real
//! ([`real`], Linux) or simulated (the virtual eToken's fixture).

use std::time::{Duration, Instant};

/// Why an eToken yb found in USB can't be used (spec 0064 S4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EtokenUnavailable {
    /// Locked up, and yb may not reset it (no udev rule).
    NoAccess,
    /// Reset, but it didn't come back.
    NotBack,
    /// It answers, but pcscd doesn't list it.
    NotListed,
}

impl EtokenUnavailable {
    /// What to do, for the error's fix line.
    pub fn fix(self) -> &'static str {
        match self {
            Self::NoAccess => {
                "replug it, or run 'sudo usbreset 08e6:34d2' (a replug is surer); to let \
                 yb fix it itself, install yb's udev rule (see docs/etoken.md)"
            }
            Self::NotBack => "replug it",
            Self::NotListed => "replug it, or run 'sudo systemctl restart pcscd'",
        }
    }

    /// The error as yb reports it: the catalog's message and fix, with
    /// this value in the chain (libyubiblob looks for it).
    pub fn into_error(self) -> anyhow::Error {
        anyhow::Error::new(self)
            .context(crate::errors::YbError::new(self.to_string()).fix(self.fix()))
    }
}

impl std::fmt::Display for EtokenUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoAccess => {
                "the eToken stopped answering (a known eToken defect, often after a touch \
                 left waiting by another program)"
            }
            Self::NotBack => "the eToken stopped answering and yb couldn't reset it",
            Self::NotListed => "pcscd doesn't see the eToken",
        })
    }
}

impl std::error::Error for EtokenUnavailable {}

/// The recovery's notice callback.
type RecoveryNotice = Box<dyn Fn(&str) + Send + Sync>;

static RECOVERY_NOTICE: std::sync::OnceLock<RecoveryNotice> = std::sync::OnceLock::new();

/// Tell the user what the recovery does while it runs (spec 0064 S1): the
/// yb command prints the line; a library sets none.  Set once per process.
pub fn set_recovery_notice(notice: impl Fn(&str) + Send + Sync + 'static) {
    let _ = RECOVERY_NOTICE.set(Box::new(notice));
}

fn notice(text: &str) {
    if let Some(n) = RECOVERY_NOTICE.get() {
        n(text);
    }
}

/// An eToken found in USB.
#[derive(Debug, Clone)]
pub(crate) struct UsbToken {
    /// The USB serial, as in its PC/SC reader's name.
    pub serial: String,
    /// How long it has been connected.
    pub connected: Duration,
    /// Opaque to the decisions: what the operations need to find it.
    #[cfg(target_os = "linux")]
    pub handle: String,
}

/// The outcome of opening and claiming the CCID interface.
pub(crate) enum Claim {
    /// yb holds the interface (pcscd doesn't).
    Claimed,
    /// pcscd (or another program) holds it.
    Busy,
    /// No write access (no udev rule).
    NoAccess,
}

/// pcscd's view of the eToken's reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PcscView {
    Working,
    Unavailable,
    NotListed,
    /// pcscd unreachable: not a lock-up.
    NoService,
}

/// The operations, real or simulated.  One token at a time; the claim
/// lasts from [`Ops::claim`] to [`Ops::release`].
pub(crate) trait Ops {
    fn tokens(&self) -> Vec<UsbToken>;
    fn claim(&self, t: &UsbToken) -> Claim;
    /// Send `GetSlotStatus` with sequence number `seq`: whether the bridge
    /// accepted it within 1 s.
    fn send_status(&self, t: &UsbToken, seq: u8) -> bool;
    /// A reply's sequence number, waiting up to `wait`.
    fn read_status(&self, t: &UsbToken, wait: Duration) -> Option<u8>;
    /// Open the token's `hidraw` read-only, for as long as the busy wait
    /// lasts (the kernel then reads the HID interface again).
    fn open_hidraw_read_only(&self, t: &UsbToken);
    fn release(&self, t: &UsbToken);
    fn pcsc_view(&self, t: &UsbToken) -> PcscView;
    /// Two CTAPHID `INIT`s on `hidraw` (the first one's reply ignored).
    fn drain(&self, t: &UsbToken);
    /// `USBDEVFS_RESET`; `Err(true)` when access was refused.
    fn reset(&self, t: &UsbToken) -> Result<(), bool>;
    /// How long the busy wait lasts (35 s; shorter in tests).
    fn busy_wait(&self) -> Duration {
        Duration::from_secs(35)
    }
    /// Block the signals around the busy wait (spec 0064 S2), as during a
    /// touch request.
    fn hold_signals<T>(&self, f: impl FnOnce() -> T) -> T {
        f()
    }
}

/// What the direct probe found.
enum Direct {
    Healthy,
    Wedged,
}

/// The direct probe, on a claimed interface: one command, never a second.
fn direct_probe(ops: &impl Ops, t: &UsbToken, seq: u8) -> Direct {
    if !ops.send_status(t, seq) {
        return Direct::Wedged;
    }
    match ops.read_status(t, Duration::from_secs(1)) {
        Some(s) if s == seq => return Direct::Healthy,
        // Another command's reply: the bridge held an older one.
        Some(_) => return Direct::Wedged,
        None => {}
    }
    // Busy: a FIDO2 request is pending, live or abandoned.  Read-only
    // hidraw, the same command's reply, up to the wait.
    notice("the eToken is busy (another program may be waiting for a touch on it)…");
    ops.hold_signals(|| {
        ops.open_hidraw_read_only(t);
        let start = Instant::now();
        while start.elapsed() < ops.busy_wait() {
            match ops.read_status(t, Duration::from_millis(500)) {
                Some(s) if s == seq => return Direct::Healthy,
                Some(_) => return Direct::Wedged,
                None => {}
            }
        }
        // Past the token's own 30 s timeout.
        Direct::Wedged
    })
}

/// What the check of one token concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Usable (or nothing to do); `probed` when the direct probe ran.
    Fine {
        probed: bool,
    },
    Unavailable(EtokenUnavailable),
}

fn drain_and_reset(ops: &impl Ops, t: &UsbToken) -> Result<(), EtokenUnavailable> {
    notice("the eToken stopped answering (a known eToken defect); resetting it…");
    ops.drain(t);
    ops.reset(t).map_err(|refused| {
        if refused {
            EtokenUnavailable::NoAccess
        } else {
            EtokenUnavailable::NotBack
        }
    })
}

/// The direct path: probe, and recover if wedged.
fn direct_path(ops: &impl Ops, t: &UsbToken, seq: &mut u8) -> Verdict {
    *seq = seq.wrapping_add(1);
    let found = direct_probe(ops, t, *seq);
    ops.release(t);
    if let Direct::Healthy = found {
        return Verdict::Fine { probed: true };
    }
    if let Err(e) = drain_and_reset(ops, t) {
        return Verdict::Unavailable(e);
    }
    // Back?  A fresh probe (the reset cleared the bridge).
    std::thread::sleep(Duration::from_millis(300));
    if !matches!(ops.claim(t), Claim::Claimed) {
        return Verdict::Unavailable(EtokenUnavailable::NotBack);
    }
    *seq = seq.wrapping_add(1);
    let again = if ops.send_status(t, *seq) {
        ops.read_status(t, Duration::from_secs(1)) == Some(*seq)
    } else {
        false
    };
    ops.release(t);
    if again {
        Verdict::Fine { probed: true }
    } else {
        Verdict::Unavailable(EtokenUnavailable::NotBack)
    }
}

/// The check of one token (spec 0064 S2, S3).
pub(crate) fn check(ops: &impl Ops, t: &UsbToken, seq: &mut u8) -> Verdict {
    match ops.claim(t) {
        Claim::Claimed => direct_path(ops, t, seq),
        Claim::Busy => match ops.pcsc_view(t) {
            PcscView::Unavailable => {
                if let Err(e) = drain_and_reset(ops, t) {
                    return Verdict::Unavailable(e);
                }
                let start = Instant::now();
                while start.elapsed() < Duration::from_secs(5) {
                    std::thread::sleep(Duration::from_millis(250));
                    if ops.pcsc_view(t) == PcscView::Working {
                        return Verdict::Fine { probed: false };
                    }
                }
                Verdict::Unavailable(EtokenUnavailable::NotBack)
            }
            // pcscd was setting it up (the listing waited for it): it may
            // have given up and freed the interface.
            PcscView::NotListed => match ops.claim(t) {
                Claim::Claimed => direct_path(ops, t, seq),
                _ => Verdict::Fine { probed: false },
            },
            PcscView::Working | PcscView::NoService => Verdict::Fine { probed: false },
        },
        Claim::NoAccess => match ops.pcsc_view(t) {
            PcscView::Unavailable => Verdict::Unavailable(EtokenUnavailable::NoAccess),
            PcscView::NotListed if t.connected >= Duration::from_secs(3) => {
                Verdict::Unavailable(EtokenUnavailable::NoAccess)
            }
            _ => Verdict::Fine { probed: false },
        },
    }
}

/// Check every eToken in USB; what stays unusable, by USB serial.  After
/// the check, an eToken that got the direct probe but has no reader in
/// `readers` (PC/SC's list, taken after) is "not listed" (spec 0064 S2.3):
/// see [`not_listed`].
pub(crate) fn check_all(ops: &impl Ops) -> (Vec<(String, EtokenUnavailable)>, Vec<String>) {
    let mut seq = 0x40u8;
    let mut unavailable = Vec::new();
    let mut probed = Vec::new();
    for t in ops.tokens() {
        match check(ops, &t, &mut seq) {
            Verdict::Fine { probed: true } => probed.push(t.serial.clone()),
            Verdict::Fine { probed: false } => {}
            Verdict::Unavailable(e) => unavailable.push((t.serial.clone(), e)),
        }
    }
    (unavailable, probed)
}

/// The probed eTokens that PC/SC doesn't list.
pub(crate) fn not_listed(
    probed: &[String],
    readers: &[String],
) -> Vec<(String, EtokenUnavailable)> {
    probed
        .iter()
        .filter(|s| !readers.iter().any(|r| r.contains(s.as_str())))
        .map(|s| (s.clone(), EtokenUnavailable::NotListed))
        .collect()
}

/// The real operations: sysfs, usbfs, hidraw and PC/SC (Linux).
#[cfg(target_os = "linux")]
pub(crate) mod real {
    use super::{Claim, PcscView, UsbToken};
    use std::fs;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::path::Path;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    const VENDOR: &str = "08e6";
    const PRODUCT: &str = "34d2";
    const USBDEVFS_BULK: libc::c_ulong = 0xC018_5502; // _IOWR('U', 2, 24 bytes)
    const USBDEVFS_CLAIMINTERFACE: libc::c_ulong = 0x8004_550f; // _IOR('U', 15, u32)
    const USBDEVFS_RELEASEINTERFACE: libc::c_ulong = 0x8004_5510; // _IOR('U', 16, u32)
    const USBDEVFS_RESET: libc::c_ulong = 0x5514; // _IO('U', 20)

    #[repr(C)]
    struct BulkTransfer {
        ep: u32,
        len: u32,
        timeout: u32,
        data: *mut libc::c_void,
    }

    /// What sysfs says of one token.
    struct Device {
        node: String,
        iface: u32,
        ep_out: u32,
        ep_in: u32,
        hidraw: Option<String>,
    }

    /// The operations, holding the claimed interface's file meanwhile.
    #[derive(Default)]
    pub struct RealOps {
        open: Mutex<Option<(fs::File, u32)>>,
        hidraw: Mutex<Option<fs::File>>,
    }

    fn read(p: &Path) -> Option<String> {
        fs::read_to_string(p).ok().map(|s| s.trim().to_owned())
    }

    fn device(dir: &Path) -> Option<Device> {
        let bus: u32 = read(&dir.join("busnum"))?.parse().ok()?;
        let dev: u32 = read(&dir.join("devnum"))?.parse().ok()?;
        let real = fs::canonicalize(dir).ok()?;
        let mut ccid = None;
        for e in fs::read_dir(dir).ok()?.flatten() {
            let d = e.path();
            if read(&d.join("bInterfaceClass")).as_deref() != Some("0b") {
                continue;
            }
            let num = u32::from_str_radix(&read(&d.join("bInterfaceNumber"))?, 16).ok()?;
            let (mut out, mut inp) = (None, None);
            for ep in fs::read_dir(&d).ok()?.flatten() {
                let ed = ep.path();
                if read(&ed.join("type")).as_deref() != Some("Bulk") {
                    continue;
                }
                let addr = u32::from_str_radix(&read(&ed.join("bEndpointAddress"))?, 16).ok()?;
                match read(&ed.join("direction")).as_deref() {
                    Some("out") => out = Some(addr),
                    Some("in") => inp = Some(addr),
                    _ => {}
                }
            }
            ccid = Some((num, out?, inp?));
        }
        let (iface, ep_out, ep_in) = ccid?;
        let hidraw = fs::read_dir("/sys/class/hidraw").ok().and_then(|it| {
            it.flatten().find_map(|h| {
                let target = fs::canonicalize(h.path().join("device")).ok()?;
                target
                    .starts_with(&real)
                    .then(|| format!("/dev/{}", h.file_name().to_string_lossy()))
            })
        });
        Some(Device {
            node: format!("/dev/bus/usb/{bus:03}/{dev:03}"),
            iface,
            ep_out,
            ep_in,
            hidraw,
        })
    }

    fn bulk(fd: i32, ep: u32, buf: &mut [u8], timeout_ms: u32) -> bool {
        let mut t = BulkTransfer {
            ep,
            len: buf.len() as u32,
            timeout: timeout_ms,
            data: buf.as_mut_ptr().cast(),
        };
        // SAFETY: `t` points to a live buffer of `len` bytes.
        unsafe { libc::ioctl(fd, USBDEVFS_BULK as _, &mut t) >= 0 }
    }

    fn poll_read(f: &fs::File, ms: i32) -> Option<[u8; 64]> {
        let mut p = libc::pollfd {
            fd: f.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one pollfd.
        if unsafe { libc::poll(&mut p, 1, ms) } <= 0 {
            return None;
        }
        let mut b = [0u8; 64];
        (&*f).read(&mut b).ok().filter(|&n| n > 0).map(|_| b)
    }

    fn init_frame(nonce: [u8; 8]) -> [u8; 65] {
        let mut f = [0u8; 65];
        f[1..5].copy_from_slice(&[0xff; 4]);
        f[5] = 0x86;
        f[7] = 8;
        f[8..16].copy_from_slice(&nonce);
        f
    }

    impl RealOps {
        fn dev(t: &UsbToken) -> Option<Device> {
            device(Path::new(&t.handle))
        }
    }

    /// The FIDO2 node (`hidraw`) of the eToken whose USB serial is in
    /// `reader`'s name, if one is plugged in.
    pub(crate) fn etoken_fido2_node(reader: &str) -> Option<String> {
        use super::Ops;
        RealOps::default()
            .tokens()
            .into_iter()
            .find(|t| reader.contains(&t.serial))
            .and_then(|t| RealOps::dev(&t))
            .and_then(|d| d.hidraw)
    }

    impl super::Ops for RealOps {
        fn tokens(&self) -> Vec<UsbToken> {
            let Ok(dirs) = fs::read_dir("/sys/bus/usb/devices") else {
                return Vec::new();
            };
            dirs.flatten()
                .filter_map(|e| {
                    let d = e.path();
                    (read(&d.join("idVendor")).as_deref() == Some(VENDOR)
                        && read(&d.join("idProduct")).as_deref() == Some(PRODUCT))
                    .then_some(())?;
                    let serial = read(&d.join("serial"))?;
                    let ms: u64 = read(&d.join("power/connected_duration"))
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    Some(UsbToken {
                        serial,
                        connected: Duration::from_millis(ms),
                        #[cfg(target_os = "linux")]
                        handle: d.to_string_lossy().into_owned(),
                    })
                })
                .collect()
        }

        fn claim(&self, t: &UsbToken) -> Claim {
            let Some(d) = Self::dev(t) else {
                return Claim::Busy;
            };
            let f = match fs::OpenOptions::new().read(true).write(true).open(&d.node) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    return Claim::NoAccess
                }
                Err(_) => return Claim::Busy,
            };
            let mut n = d.iface;
            // SAFETY: claims an interface on our own file.
            if unsafe { libc::ioctl(f.as_raw_fd(), USBDEVFS_CLAIMINTERFACE as _, &mut n) } < 0 {
                return Claim::Busy;
            }
            *self.open.lock().unwrap() = Some((f, d.iface));
            Claim::Claimed
        }

        fn send_status(&self, t: &UsbToken, seq: u8) -> bool {
            let (Some(d), Some((f, _))) = (Self::dev(t), &*self.open.lock().unwrap()) else {
                return false;
            };
            let mut cmd = [0x65u8, 0, 0, 0, 0, 0, seq, 0, 0, 0];
            bulk(f.as_raw_fd(), d.ep_out, &mut cmd, 1000)
        }

        fn read_status(&self, t: &UsbToken, wait: Duration) -> Option<u8> {
            let d = Self::dev(t)?;
            let guard = self.open.lock().unwrap();
            let (f, _) = guard.as_ref()?;
            let mut rsp = [0u8; 64];
            let ms = wait.as_millis().min(u32::MAX as u128) as u32;
            (bulk(f.as_raw_fd(), d.ep_in, &mut rsp, ms) && rsp[0] == 0x81).then_some(rsp[6])
        }

        fn open_hidraw_read_only(&self, t: &UsbToken) {
            if let Some(h) = Self::dev(t).and_then(|d| d.hidraw) {
                *self.hidraw.lock().unwrap() = fs::File::open(h).ok();
            }
        }

        fn release(&self, _t: &UsbToken) {
            *self.hidraw.lock().unwrap() = None;
            if let Some((f, iface)) = self.open.lock().unwrap().take() {
                let mut n = iface;
                // SAFETY: releases the interface claimed on this file.
                unsafe { libc::ioctl(f.as_raw_fd(), USBDEVFS_RELEASEINTERFACE as _, &mut n) };
            }
        }

        fn pcsc_view(&self, t: &UsbToken) -> PcscView {
            use crate::pcsc::{Context, Protocols, ReaderState, Scope, ShareMode, State};
            let Ok(ctx) = Context::establish(Scope::User) else {
                return PcscView::NoService;
            };
            let mut buf = vec![0u8; 65536];
            let readers: Vec<std::ffi::CString> = match ctx.list_readers(&mut buf) {
                Ok(r) => r.map(|c| c.to_owned()).collect(),
                Err(crate::pcsc::Error::NoReadersAvailable) => Vec::new(),
                Err(_) => return PcscView::NoService,
            };
            let Some(reader) = readers
                .into_iter()
                .find(|r| r.to_string_lossy().contains(t.serial.as_str()))
            else {
                return PcscView::NotListed;
            };
            let mut rs = [ReaderState::new(reader.clone(), State::UNAWARE)];
            if ctx.get_status_change(Duration::ZERO, &mut rs).is_err() {
                return PcscView::NoService;
            }
            let st = rs[0].event_state();
            if st.intersects(State::UNAVAILABLE | State::MUTE) {
                return PcscView::Unavailable;
            }
            if st.contains(State::UNKNOWN) {
                return PcscView::NotListed;
            }
            // A connect that fails the way a locked-up card does.
            match ctx.connect(&reader, ShareMode::Shared, Protocols::ANY) {
                Ok(card) => {
                    let _ = card.disconnect(crate::pcsc::Disposition::LeaveCard);
                    PcscView::Working
                }
                Err(
                    crate::pcsc::Error::ReaderUnavailable
                    | crate::pcsc::Error::UnpoweredCard
                    | crate::pcsc::Error::UnresponsiveCard
                    | crate::pcsc::Error::NotTransacted,
                ) => PcscView::Unavailable,
                Err(_) => PcscView::Working,
            }
        }

        fn drain(&self, t: &UsbToken) {
            let Some(h) = Self::dev(t).and_then(|d| d.hidraw) else {
                return;
            };
            let Ok(f) = fs::OpenOptions::new().read(true).write(true).open(h) else {
                return;
            };
            if (&f)
                .write_all(&init_frame([1, 2, 3, 4, 5, 6, 7, 8]))
                .is_err()
            {
                return;
            }
            let start = Instant::now();
            while start.elapsed() < Duration::from_millis(500) {
                let _ = poll_read(&f, 100);
            }
            let nonce = [9, 8, 7, 6, 5, 4, 3, 2];
            if (&f).write_all(&init_frame(nonce)).is_err() {
                return;
            }
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(1) {
                if let Some(b) = poll_read(&f, 100) {
                    if b[4] == 0x86 && b[7..15] == nonce {
                        return;
                    }
                }
            }
        }

        fn reset(&self, t: &UsbToken) -> Result<(), bool> {
            let d = Self::dev(t).ok_or(false)?;
            let f = fs::OpenOptions::new()
                .write(true)
                .open(&d.node)
                .map_err(|e| e.kind() == std::io::ErrorKind::PermissionDenied)?;
            // SAFETY: an ioctl without argument on our own file.
            if unsafe { libc::ioctl(f.as_raw_fd(), USBDEVFS_RESET as _, 0) } < 0 {
                let e = std::io::Error::last_os_error();
                return Err(matches!(e.raw_os_error(), Some(libc::EACCES | libc::EPERM)));
            }
            Ok(())
        }

        fn hold_signals<T>(&self, f: impl FnOnce() -> T) -> T {
            let _block = crate::fido2::SignalBlock::all();
            f()
        }
    }
}

/// The simulated operations: the virtual eToken's [`SimLockUp`]
/// (spec 0064 S6, S7).
pub(crate) mod sim {
    use super::{Claim, PcscView, UsbToken};
    use crate::piv::virtual_etoken::{SimBridge, SimLockUp, SimPcsc};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    /// The USB serial of the virtual eToken's reader.
    pub const SERIAL: &str = "VIRTUAL00001 0";

    pub struct SimOps {
        state: Arc<Mutex<SimLockUp>>,
        sent: Mutex<Option<(u8, Instant)>>,
    }

    impl SimOps {
        pub fn new(state: Arc<Mutex<SimLockUp>>) -> Self {
            Self {
                state,
                sent: Mutex::new(None),
            }
        }

        fn with<T>(&self, f: impl FnOnce(&mut SimLockUp) -> T) -> T {
            f(&mut self.state.lock().unwrap())
        }
    }

    impl super::Ops for SimOps {
        fn tokens(&self) -> Vec<UsbToken> {
            let ms = self.with(|l| l.connected_ms);
            vec![UsbToken {
                serial: SERIAL.to_owned(),
                connected: Duration::from_millis(ms),
                #[cfg(target_os = "linux")]
                handle: String::new(),
            }]
        }

        fn claim(&self, _t: &UsbToken) -> Claim {
            self.with(|l| {
                if !l.access {
                    Claim::NoAccess
                } else if l.pcscd_holds {
                    Claim::Busy
                } else {
                    Claim::Claimed
                }
            })
        }

        fn send_status(&self, _t: &UsbToken, seq: u8) -> bool {
            let accepted = self.with(|l| {
                l.commands += 1;
                l.bridge != SimBridge::Wedged
            });
            if accepted {
                *self.sent.lock().unwrap() = Some((seq, Instant::now()));
            }
            accepted
        }

        fn read_status(&self, _t: &UsbToken, wait: Duration) -> Option<u8> {
            let (seq, at) = (*self.sent.lock().unwrap())?;
            let (bridge, ends) = self.with(|l| (l.bridge, l.busy_ends_ms));
            match bridge {
                SimBridge::Healthy => Some(seq),
                SimBridge::Stale => {
                    // The older reply, then wedged (spec 0063, H.2).
                    self.with(|l| l.bridge = SimBridge::Wedged);
                    Some(seq.wrapping_sub(1))
                }
                SimBridge::Busy => {
                    let end = (ends > 0).then(|| at + Duration::from_millis(ends));
                    if end.is_some_and(|e| Instant::now() >= e) {
                        self.with(|l| l.bridge = SimBridge::Healthy);
                        return Some(seq);
                    }
                    let left = end.map_or(wait, |e| {
                        wait.min(e.saturating_duration_since(Instant::now()))
                    });
                    std::thread::sleep(left);
                    if end.is_some_and(|e| Instant::now() >= e) {
                        self.with(|l| l.bridge = SimBridge::Healthy);
                        Some(seq)
                    } else {
                        None
                    }
                }
                SimBridge::Wedged => {
                    std::thread::sleep(wait.min(Duration::from_millis(20)));
                    None
                }
            }
        }

        fn open_hidraw_read_only(&self, _t: &UsbToken) {
            self.with(|l| l.hidraw_opens += 1);
        }

        fn release(&self, _t: &UsbToken) {
            *self.sent.lock().unwrap() = None;
        }

        fn pcsc_view(&self, _t: &UsbToken) -> PcscView {
            self.with(|l| match l.pcsc {
                SimPcsc::Working => PcscView::Working,
                SimPcsc::Unavailable => PcscView::Unavailable,
                SimPcsc::NotListed => PcscView::NotListed,
                SimPcsc::NoService => PcscView::NoService,
            })
        }

        fn drain(&self, _t: &UsbToken) {
            self.with(|l| l.drains += 1);
        }

        fn reset(&self, _t: &UsbToken) -> Result<(), bool> {
            self.with(|l| {
                if !l.access {
                    return Err(true);
                }
                l.resets += 1;
                if l.reset_works {
                    l.bridge = SimBridge::Healthy;
                    if l.listed_after_reset {
                        l.pcsc = SimPcsc::Working;
                    } else {
                        l.pcsc = SimPcsc::NotListed;
                        l.pcscd_holds = false;
                    }
                }
                Ok(())
            })
        }

        fn busy_wait(&self) -> Duration {
            Duration::from_millis(self.with(|l| l.busy_wait_ms.unwrap_or(35_000)))
        }
    }
}
