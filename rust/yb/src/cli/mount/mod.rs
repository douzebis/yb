// SPDX-FileCopyrightText: 2026, 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! `yb mount` (spec 0062): the store as a directory, through FUSE, in the
//! foreground.
//!
//! The main thread owns every key object and runs [`fs::StoreFs`], one
//! request at a time.  The FUSE callbacks, on fuser's thread, forward each
//! request and its reply object to it over a channel and return; signals
//! (a thread of their own) and the key's removal (checked while idle) are
//! events on the same channel.

pub mod fs;
mod secret;

use anyhow::{bail, Context as _, Result};
use clap::Args;
use std::ffi::OsStr;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use yb_core::runtime::turn::BOUND;
use yb_core::runtime::{with_wait, Wait};
use yb_core::store::Store;
use yb_core::{Compression, Context};

use fs::{Attr, Errno, Key, Options, StoreFs, ROOT};

#[derive(Args, Debug)]
pub struct MountArgs {
    /// An existing empty directory of yours, where the store appears.
    pub mountpoint: PathBuf,

    /// Mount read-only: nothing can be written, and no touch at mount (the
    /// first read of a file then takes one).
    #[arg(long)]
    pub read_only: bool,

    /// Store files uncompressed (as `yb store --no-compress`).
    #[arg(long)]
    pub no_compress: bool,
}

/// How long the kernel keeps entries and attributes (S4b): the mount
/// answers them from memory, so a short time costs nothing.
const TTL: Duration = Duration::from_secs(1);

// ---------------------------------------------------------------------------
// The FUSE adapter: requests to the main thread
// ---------------------------------------------------------------------------

enum Op {
    Lookup {
        name: String,
        reply: fuser::ReplyEntry,
    },
    GetAttr {
        ino: u64,
        reply: fuser::ReplyAttr,
    },
    SetAttr {
        ino: u64,
        size: Option<u64>,
        mtime: Option<u32>,
        mode: Option<u32>,
        owner_ok: bool,
        pid: u32,
        reply: fuser::ReplyAttr,
    },
    ReadDir {
        offset: u64,
        reply: fuser::ReplyDirectory,
    },
    Open {
        ino: u64,
        write: bool,
        truncate: bool,
        pid: u32,
        reply: fuser::ReplyOpen,
    },
    Create {
        name: String,
        pid: u32,
        reply: fuser::ReplyCreate,
    },
    Read {
        fh: u64,
        offset: u64,
        size: u32,
        pid: u32,
        reply: fuser::ReplyData,
    },
    Write {
        fh: u64,
        offset: u64,
        data: Vec<u8>,
        append: bool,
        reply: fuser::ReplyWrite,
    },
    Flush {
        fh: u64,
        pid: u32,
        reply: fuser::ReplyEmpty,
    },
    Release {
        fh: u64,
        reply: fuser::ReplyEmpty,
    },
    Unlink {
        name: String,
        reply: fuser::ReplyEmpty,
    },
    Rename {
        from: String,
        to: String,
        no_replace: bool,
        pid: u32,
        reply: fuser::ReplyEmpty,
    },
    Statfs {
        reply: fuser::ReplyStatfs,
    },
}

enum Event {
    Op(Op),
    Signal(i32),
    /// The FUSE session ended (`fusermount3 -u`, or our own unmount).
    Ended,
}

struct Adapter {
    tx: Mutex<Sender<Event>>,
}

impl Adapter {
    fn send(&self, op: Op) {
        let tx = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        // The main loop gone: the reply, dropped, answers with an error.
        let _ = tx.send(Event::Op(op));
    }
}

fn utf8(name: &OsStr) -> Option<String> {
    name.to_str().map(str::to_owned)
}

fn errno(e: Errno) -> fuser::Errno {
    fuser::Errno::from_i32(e)
}

fn secs(t: fuser::TimeOrNow) -> u32 {
    let t = match t {
        fuser::TimeOrNow::SpecificTime(t) => t,
        fuser::TimeOrNow::Now => SystemTime::now(),
    };
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

impl fuser::Filesystem for Adapter {
    fn destroy(&self) {
        let tx = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        let _ = tx.send(Event::Ended);
    }

    fn lookup(
        &self,
        _req: &fuser::Request,
        parent: fuser::INodeNo,
        name: &OsStr,
        reply: fuser::ReplyEntry,
    ) {
        match utf8(name) {
            Some(name) if parent.0 == ROOT => self.send(Op::Lookup { name, reply }),
            _ => reply.error(fuser::Errno::ENOENT),
        }
    }

    fn getattr(
        &self,
        _req: &fuser::Request,
        ino: fuser::INodeNo,
        _fh: Option<fuser::FileHandle>,
        reply: fuser::ReplyAttr,
    ) {
        self.send(Op::GetAttr { ino: ino.0, reply });
    }

    fn setattr(
        &self,
        req: &fuser::Request,
        ino: fuser::INodeNo,
        changes: fuser::SetAttr,
        _fh: Option<fuser::FileHandle>,
        _kill_suid_gid: bool,
        reply: fuser::ReplyAttr,
    ) {
        // SAFETY: getuid and getgid can't fail.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let owner_ok = changes.uid.is_none_or(|u| u == uid) && changes.gid.is_none_or(|g| g == gid);
        self.send(Op::SetAttr {
            ino: ino.0,
            size: changes.size,
            mtime: changes.mtime.map(secs),
            mode: changes.mode.map(|m| u32::from(m.bits())),
            owner_ok,
            pid: req.pid(),
            reply,
        });
    }

    fn opendir(
        &self,
        _req: &fuser::Request,
        _ino: fuser::INodeNo,
        _flags: fuser::OpenFlags,
        reply: fuser::ReplyOpen,
    ) {
        reply.opened(fuser::FileHandle(0), fuser::FopenFlags::empty());
    }

    fn readdir(
        &self,
        _req: &fuser::Request,
        ino: fuser::INodeNo,
        _fh: fuser::FileHandle,
        offset: u64,
        reply: fuser::ReplyDirectory,
    ) {
        if ino.0 != ROOT {
            reply.error(fuser::Errno::ENOTDIR);
            return;
        }
        self.send(Op::ReadDir { offset, reply });
    }

    fn open(
        &self,
        req: &fuser::Request,
        ino: fuser::INodeNo,
        flags: fuser::OpenFlags,
        _kill_suid_gid: bool,
        reply: fuser::ReplyOpen,
    ) {
        let write = !matches!(flags.acc_mode(), fuser::OpenAccMode::O_RDONLY);
        let truncate = flags.0 & libc::O_TRUNC != 0;
        self.send(Op::Open {
            ino: ino.0,
            write,
            truncate,
            pid: req.pid(),
            reply,
        });
    }

    fn create(
        &self,
        req: &fuser::Request,
        parent: fuser::INodeNo,
        name: &OsStr,
        _mode: fuser::Mode,
        _umask: fuser::Mode,
        _flags: fuser::OpenFlags,
        _kill_suid_gid: bool,
        _owner: fuser::Owner,
        _security_contexts: &[fuser::SecurityContext<'_>],
        reply: fuser::ReplyCreate,
    ) {
        match utf8(name) {
            Some(name) if parent.0 == ROOT => self.send(Op::Create {
                name,
                pid: req.pid(),
                reply,
            }),
            _ => reply.error(fuser::Errno::EINVAL),
        }
    }

    fn read(
        &self,
        req: &fuser::Request,
        _ino: fuser::INodeNo,
        fh: fuser::FileHandle,
        offset: u64,
        size: u32,
        _flags: fuser::OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        reply: fuser::ReplyData,
    ) {
        self.send(Op::Read {
            fh: fh.0,
            offset,
            size,
            pid: req.pid(),
            reply,
        });
    }

    fn write(
        &self,
        _req: &fuser::Request,
        _ino: fuser::INodeNo,
        fh: fuser::FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: fuser::WriteFlags,
        flags: fuser::OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        reply: fuser::ReplyWrite,
    ) {
        self.send(Op::Write {
            fh: fh.0,
            offset,
            data: data.to_vec(),
            append: flags.0 & libc::O_APPEND != 0,
            reply,
        });
    }

    fn flush(
        &self,
        req: &fuser::Request,
        _ino: fuser::INodeNo,
        fh: fuser::FileHandle,
        _lock_owner: fuser::LockOwner,
        reply: fuser::ReplyEmpty,
    ) {
        self.send(Op::Flush {
            fh: fh.0,
            pid: req.pid(),
            reply,
        });
    }

    fn fsync(
        &self,
        req: &fuser::Request,
        _ino: fuser::INodeNo,
        fh: fuser::FileHandle,
        _datasync: bool,
        reply: fuser::ReplyEmpty,
    ) {
        self.send(Op::Flush {
            fh: fh.0,
            pid: req.pid(),
            reply,
        });
    }

    fn release(
        &self,
        _req: &fuser::Request,
        _ino: fuser::INodeNo,
        fh: fuser::FileHandle,
        _flags: fuser::OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        _flush: bool,
        reply: fuser::ReplyEmpty,
    ) {
        self.send(Op::Release { fh: fh.0, reply });
    }

    fn unlink(
        &self,
        _req: &fuser::Request,
        parent: fuser::INodeNo,
        name: &OsStr,
        reply: fuser::ReplyEmpty,
    ) {
        match utf8(name) {
            Some(name) if parent.0 == ROOT => self.send(Op::Unlink { name, reply }),
            _ => reply.error(fuser::Errno::ENOENT),
        }
    }

    fn rename(
        &self,
        req: &fuser::Request,
        parent: fuser::INodeNo,
        name: &OsStr,
        newparent: fuser::INodeNo,
        newname: &OsStr,
        flags: fuser::RenameFlags,
        _owner: Option<fuser::Owner>,
        reply: fuser::ReplyEmpty,
    ) {
        if flags.contains(fuser::RenameFlags::RENAME_EXCHANGE)
            || flags.contains(fuser::RenameFlags::RENAME_WHITEOUT)
        {
            reply.error(fuser::Errno::EINVAL);
            return;
        }
        match (utf8(name), utf8(newname)) {
            (Some(from), Some(to)) if parent.0 == ROOT && newparent.0 == ROOT => {
                self.send(Op::Rename {
                    from,
                    to,
                    no_replace: flags.contains(fuser::RenameFlags::RENAME_NOREPLACE),
                    pid: req.pid(),
                    reply,
                })
            }
            _ => reply.error(fuser::Errno::EINVAL),
        }
    }

    fn statfs(&self, _req: &fuser::Request, _ino: fuser::INodeNo, reply: fuser::ReplyStatfs) {
        self.send(Op::Statfs { reply });
    }

    fn mkdir(
        &self,
        _req: &fuser::Request,
        _parent: fuser::INodeNo,
        _name: &OsStr,
        _mode: fuser::Mode,
        _umask: fuser::Mode,
        _owner: fuser::Owner,
        _security_contexts: &[fuser::SecurityContext<'_>],
        reply: fuser::ReplyEntry,
    ) {
        reply.error(fuser::Errno::EPERM);
    }

    fn mknod(
        &self,
        _req: &fuser::Request,
        _parent: fuser::INodeNo,
        _name: &OsStr,
        _kind: fuser::FileType,
        _mode: fuser::Mode,
        _umask: fuser::Mode,
        _rdev: u32,
        _owner: fuser::Owner,
        _security_contexts: &[fuser::SecurityContext<'_>],
        reply: fuser::ReplyEntry,
    ) {
        reply.error(fuser::Errno::EPERM);
    }

    fn symlink(
        &self,
        _req: &fuser::Request,
        _parent: fuser::INodeNo,
        _link_name: &OsStr,
        _target: &std::path::Path,
        _owner: fuser::Owner,
        _security_contexts: &[fuser::SecurityContext<'_>],
        reply: fuser::ReplyEntry,
    ) {
        reply.error(fuser::Errno::EPERM);
    }

    fn link(
        &self,
        _req: &fuser::Request,
        _ino: fuser::INodeNo,
        _newparent: fuser::INodeNo,
        _newname: &OsStr,
        reply: fuser::ReplyEntry,
    ) {
        reply.error(fuser::Errno::EPERM);
    }
}

// ---------------------------------------------------------------------------
// Serving requests
// ---------------------------------------------------------------------------

fn file_attr(a: &Attr) -> fuser::FileAttr {
    let t = UNIX_EPOCH + Duration::from_secs(u64::from(a.mtime));
    // SAFETY: getuid and getgid can't fail.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    fuser::FileAttr {
        ino: fuser::INodeNo(a.ino),
        size: a.size,
        blocks: a.size.div_ceil(512),
        atime: t,
        mtime: t,
        ctime: t,
        crtime: t,
        kind: if a.is_dir {
            fuser::FileType::Directory
        } else {
            fuser::FileType::RegularFile
        },
        perm: if a.is_dir { 0o700 } else { 0o600 },
        nlink: if a.is_dir { 2 } else { 1 },
        uid,
        gid,
        rdev: 0,
        blksize: 4096,
        flags: 0,
    }
}

/// The program behind a request, by its process ID.
fn program(pid: u32) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|s| s.trim().to_owned())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "a program".to_owned())
}

fn serve(fs: &mut StoreFs<'_>, op: Op) {
    match op {
        Op::Lookup { name, reply } => match fs.lookup(&name) {
            Ok(a) => reply.entry(&TTL, &file_attr(&a), fuser::Generation(0)),
            Err(e) => reply.error(errno(e)),
        },
        Op::GetAttr { ino, reply } => match fs.getattr(ino) {
            Ok(a) => reply.attr(&TTL, &file_attr(&a)),
            Err(e) => reply.error(errno(e)),
        },
        Op::SetAttr {
            ino,
            size,
            mtime,
            mode,
            owner_ok,
            pid,
            reply,
        } => match fs.setattr(ino, size, mtime, mode, owner_ok, &program(pid)) {
            Ok(a) => reply.attr(&TTL, &file_attr(&a)),
            Err(e) => reply.error(errno(e)),
        },
        Op::ReadDir { offset, mut reply } => match fs.readdir() {
            Ok(files) => {
                let mut entries: Vec<(u64, fuser::FileType, String)> = vec![
                    (ROOT, fuser::FileType::Directory, ".".to_owned()),
                    (ROOT, fuser::FileType::Directory, "..".to_owned()),
                ];
                entries.extend(
                    files
                        .into_iter()
                        .map(|(ino, name)| (ino, fuser::FileType::RegularFile, name)),
                );
                for (i, (ino, kind, name)) in entries.into_iter().enumerate().skip(offset as usize)
                {
                    if reply.add(fuser::INodeNo(ino), (i + 1) as u64, kind, &name) {
                        break;
                    }
                }
                reply.ok();
            }
            Err(e) => reply.error(errno(e)),
        },
        Op::Open {
            ino,
            write,
            truncate,
            pid,
            reply,
        } => match fs.open(ino, write, truncate, &program(pid)) {
            Ok(fh) => reply.opened(fuser::FileHandle(fh), fuser::FopenFlags::FOPEN_DIRECT_IO),
            Err(e) => reply.error(errno(e)),
        },
        Op::Create { name, pid, reply } => match fs.create(&name, &program(pid)) {
            Ok((a, fh)) => reply.created(
                &TTL,
                &file_attr(&a),
                fuser::Generation(0),
                fuser::FileHandle(fh),
                fuser::FopenFlags::FOPEN_DIRECT_IO,
            ),
            Err(e) => reply.error(errno(e)),
        },
        Op::Read {
            fh,
            offset,
            size,
            pid,
            reply,
        } => match fs.read(fh, offset, size, &program(pid)) {
            Ok(mut data) => {
                reply.data(&data);
                zeroize::Zeroize::zeroize(&mut data);
            }
            Err(e) => reply.error(errno(e)),
        },
        Op::Write {
            fh,
            offset,
            mut data,
            append,
            reply,
        } => {
            let r = fs.write(fh, offset, &data, append);
            zeroize::Zeroize::zeroize(&mut data);
            match r {
                Ok(n) => reply.written(n),
                Err(e) => reply.error(errno(e)),
            }
        }
        Op::Flush { fh, pid, reply } => match fs.flush(fh, &program(pid)) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(errno(e)),
        },
        Op::Release { fh, reply } => {
            fs.release(fh);
            reply.ok();
        }
        Op::Unlink { name, reply } => match fs.unlink(&name) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(errno(e)),
        },
        Op::Rename {
            from,
            to,
            no_replace,
            pid,
            reply,
        } => match fs.rename(&from, &to, no_replace, &program(pid)) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(errno(e)),
        },
        Op::Statfs { reply } => {
            let s = fs.statfs();
            reply.statfs(
                s.blocks,
                s.free,
                s.free,
                s.blocks,
                s.free,
                s.block_size,
                s.name_len,
                s.block_size,
            );
        }
    }
}

// ---------------------------------------------------------------------------
// The command
// ---------------------------------------------------------------------------

/// The mount point: an existing empty directory owned by the user.
fn check_mount_point(path: &std::path::Path) -> Result<PathBuf> {
    let path = path
        .canonicalize()
        .with_context(|| format!("{}: no such directory", path.display()))?;
    let meta = std::fs::metadata(&path)?;
    if !meta.is_dir() {
        bail!("{}: not a directory", path.display());
    }
    // SAFETY: getuid can't fail.
    if meta.uid() != unsafe { libc::getuid() } {
        bail!("{}: not your directory", path.display());
    }
    if std::fs::read_dir(&path)?.next().is_some() {
        bail!("{}: not empty", path.display());
    }
    Ok(path)
}

/// Signals (S8): SIGINT, SIGTERM and SIGHUP end a pending touch request
/// and start the unmount; a second one exits at once, naming the files
/// whose changes are lost; SIGUSR1 asks for a whole read.
fn watch_signals(tx: Sender<Event>, dirty: Arc<Mutex<Vec<String>>>) -> Result<()> {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM, SIGUSR1};
    let mut signals = signal_hook::iterator::Signals::new([SIGINT, SIGTERM, SIGHUP, SIGUSR1])?;
    std::thread::Builder::new()
        .name("yb-mount-signals".to_owned())
        .spawn(move || {
            let mut ending = false;
            for sig in signals.forever() {
                if sig != SIGUSR1 {
                    yb_core::fido2::cancel_touch_by_signal(sig);
                    if ending {
                        let lost = dirty.lock().map(|d| d.clone()).unwrap_or_default();
                        if lost.is_empty() {
                            eprintln!("\nyb: unmounting interrupted");
                        } else {
                            eprintln!(
                                "\nyb: unmounting interrupted; changes lost: {}",
                                lost.join(", ")
                            );
                        }
                        std::process::exit(128 + sig);
                    }
                    ending = true;
                }
                if tx.send(Event::Signal(sig)).is_err() {
                    break;
                }
            }
        })?;
    Ok(())
}

/// Mount with `options`; without `auto_unmount` when the helper is too
/// old for it (it then leaves a killed mount in place, S8).
fn spawn(
    adapter: Adapter,
    mount_point: &std::path::Path,
    mut options: Vec<fuser::MountOption>,
) -> Result<fuser::BackgroundSession> {
    let config = |options: Vec<fuser::MountOption>| {
        let mut c = fuser::Config::default();
        c.mount_options = options;
        c
    };
    options.push(fuser::MountOption::AutoUnmount);
    let tx = adapter.tx.lock().unwrap_or_else(|e| e.into_inner()).clone();
    match fuser::spawn_mount(adapter, mount_point, &config(options.clone())) {
        Ok(s) => Ok(s),
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {
            options.retain(|o| *o != fuser::MountOption::AutoUnmount);
            let adapter = Adapter { tx: Mutex::new(tx) };
            fuser::spawn_mount(adapter, mount_point, &config(options)).map_err(mount_error)
        }
        Err(e) => Err(mount_error(e)),
    }
}

fn mount_error(e: std::io::Error) -> anyhow::Error {
    if e.kind() == std::io::ErrorKind::NotFound {
        anyhow::anyhow!("mounting needs fusermount3 (the fuse3 package): {e}")
    } else {
        anyhow::anyhow!("mounting failed: {e}")
    }
}

pub fn run(ctx: &Context, args: &MountArgs) -> Result<()> {
    let mount_point = check_mount_point(&args.mountpoint)?;
    let family = ctx.family();
    let serial = ctx.device.serial.clone();
    let device = yb_core::runtime::device_name(family, &serial);
    let _lock = yb_core::runtime::MountLock::acquire(&device, &mount_point.to_string_lossy())?;
    // The use lock, shared, for the mount's life (spec 0066 S3.9.7): the
    // admin commands refuse meanwhile, and the mount starts only when no
    // admin runs.
    let _use = yb_core::runtime::real_locks()
        .then(|| yb_core::runtime::Use::shared(&device))
        .transpose()?;

    // Read under the use lock, so that no admin command changes the store
    // since; the change counter first, so that no write made from here on
    // is missed.
    let seen = yb_core::runtime::changes(&device);
    let store = Store::from_device(&ctx.reader, ctx.piv.as_ref())
        .context("reading the store (set one up with `yb format`)")?;
    if !store.kind.is_post_quantum() {
        bail!("a legacy store: reformat it with `yb format` to mount it");
    }

    // Its start-up is a yb command's: it waits for its turn without bound.
    let (session, paired) = ctx.post_quantum_session_remembered()?;
    if args.read_only {
        // A wrong PIN mounts nothing, read-only too (S2); no touch.
        session.device.verify_pin(session.pin())?;
    }
    // The FIDO2 device is opened for each assertion, not kept (spec 0066
    // S3.9.2 rule 2): the device paired now, its serial checked again.
    let pin = session.into_pin();
    let reopen = || yb_core::fido2::pairing::open_again(&paired);
    let quiet = ctx.quiet;
    let on_touch = move |who: &str| {
        if quiet {
            return;
        }
        if let Some(hint) = crate::cli::text::touch_hint_once(family) {
            eprintln!("{hint}");
        }
        eprintln!("{} ({who})", crate::cli::text::touch_prompt(family, None));
    };
    let ask_pin = || -> Option<String> {
        crate::cli::secret::read_secret("PIN: ")
            .ok()
            .map(|p| p.to_string())
    };
    let say = move |line: &str| {
        if !quiet {
            eprintln!("{line}");
        }
    };
    let key = Key {
        piv: ctx.piv.as_ref(),
        reader: &ctx.reader,
        family,
        serial: &serial,
        fido2: &reopen,
        pin: &pin,
        ask_pin: &ask_pin,
        allow_low_pin_attempts: ctx.allow_low_pin_attempts,
        on_touch: &on_touch,
        say: &say,
        device: yb_core::fixture_path().is_none().then(|| device.clone()),
    };
    let mut fs = StoreFs::new(
        key,
        store,
        seen,
        Options {
            read_only: args.read_only,
            compression: if args.no_compress {
                Compression::None
            } else {
                Compression::Auto
            },
        },
    )?;
    if !args.read_only {
        fs.unlock()?;
    }

    // No core dump, no ptrace by the user's other processes (S2).
    // SAFETY: prctl with these arguments has no memory effect.
    unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };

    let (tx, rx) = mpsc::channel();
    let dirty = Arc::new(Mutex::new(Vec::new()));
    watch_signals(tx.clone(), Arc::clone(&dirty))?;
    let mut options = vec![
        fuser::MountOption::FSName(format!("yb:{device}")),
        fuser::MountOption::Subtype("yb".to_owned()),
        fuser::MountOption::DefaultPermissions,
        fuser::MountOption::NoDev,
        fuser::MountOption::NoSuid,
        fuser::MountOption::NoAtime,
    ];
    if args.read_only {
        options.push(fuser::MountOption::RO);
    }
    let adapter = Adapter { tx: Mutex::new(tx) };
    let session_fuse = spawn(adapter, &mount_point, options)?;

    let (files, free) = fs.summary();
    say(&format!(
        "Mounted {} {serial} on {} ({} file{}, {} bytes free).",
        crate::cli::text::short_name(family),
        mount_point.display(),
        files,
        if files == 1 { "" } else { "s" },
        fs::grouped(free),
    ));
    say("Ctrl-C to unmount.");

    let ending = main_loop(ctx, &mut fs, &rx, &dirty);
    // Commit what is left, then unmount (requests arriving meanwhile wait
    // in the channel; dropped, their replies answer with an error).
    let failed = match ending {
        Ending::Removed => fs.dirty_names(),
        _ => {
            let dirty_now = fs.dirty_names();
            if !dirty_now.is_empty() {
                say(&format!(
                    "Saving before unmounting: {}",
                    dirty_now.join(", ")
                ));
            }
            fs.commit_all()
        }
    };
    drop(session_fuse);
    while rx.try_recv().is_ok() {}
    fs.forget_everything();
    if !failed.is_empty() {
        say(&format!("Not saved: {}", failed.join(", ")));
    }
    match ending {
        Ending::Removed => bail!(
            "the {} was removed: unmounted{}",
            crate::cli::text::short_name(family),
            if failed.is_empty() {
                String::new()
            } else {
                format!("; changes lost: {}", failed.join(", "))
            }
        ),
        _ => {
            say("Unmounted.");
            Ok(())
        }
    }
}

enum Ending {
    Asked,
    External,
    Removed,
}

fn main_loop(
    ctx: &Context,
    fs: &mut StoreFs<'_>,
    rx: &Receiver<Event>,
    dirty: &Arc<Mutex<Vec<String>>>,
) -> Ending {
    loop {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(Event::Op(op)) => {
                // Each operation's device work waits 90 s at most for the
                // turn and the card, then EBUSY (spec 0066 S3.9.7).
                with_wait(Wait::Bounded(BOUND), None, || serve(fs, op));
                if let Ok(mut d) = dirty.lock() {
                    *d = fs.dirty_names();
                }
            }
            Ok(Event::Signal(sig)) if sig == libc::SIGUSR1 => {
                let _ = with_wait(Wait::Bounded(BOUND), None, || fs.reload());
            }
            Ok(Event::Signal(_)) => return Ending::Asked,
            Ok(Event::Ended) => return Ending::External,
            Err(RecvTimeoutError::Timeout) => {
                // Idle: is the key still there (S8)?  Listing readers sends
                // nothing to the key.
                let present = ctx
                    .piv
                    .list_readers()
                    .map(|r| r.contains(&ctx.reader))
                    .unwrap_or(false);
                if !present {
                    return Ending::Removed;
                }
            }
            Err(RecvTimeoutError::Disconnected) => return Ending::External,
        }
    }
}
