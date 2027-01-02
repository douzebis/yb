// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0062 S10: a real `yb mount`, on a simulated eToken (`YB_FIXTURE`)
//! whose FIDO2 side is the emulator served on a socket, used through the
//! filesystem: create, read, list, rename, remove, `df`, Ctrl-C.  Skipped
//! without `/dev/fuse` and `fusermount3` (CI sandboxes often lack them),
//! or failed if `YB_REQUIRE_FUSE` is set.

#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};
use yb_core::fido2::socket::{SOCKET_ENV, SOCKET_IO, TOUCH_TIMING_ENV};
use yb_core::fido2::Device;
use yb_core::orchestrator::post_quantum::create_post_quantum_store;
use yb_core::piv::hardware::HardwarePiv;
use yb_core::piv::virtual_etoken::{VirtualETokenState, VIRTUAL_ETOKEN_READER as READER};
use yb_core::piv::{MgmtAlgo, PivBackend};
use yb_fido2_emulator::server::Server;

const PIN: &str = "654321";
const FACTORY: &str = "01020304050607080102030405060708";
const MGMT: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
const TIMING: &str = "300,100,8000,5000";

fn fuse_available() -> bool {
    let available = Path::new("/dev/fuse").exists()
        && Command::new("fusermount3")
            .arg("-V")
            .output()
            .is_ok_and(|o| o.status.success());
    // The CI job that has them: a skipped test would hide a failure.
    assert!(
        available || std::env::var_os("YB_REQUIRE_FUSE").is_none(),
        "YB_REQUIRE_FUSE is set, and /dev/fuse or fusermount3 is missing"
    );
    available
}

struct Token {
    dir: tempfile::TempDir,
    server: Server,
}

impl Token {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let server = Server::start(&dir.path().join("fido2.sock"), None).unwrap();
        let piv = HardwarePiv::virtual_etoken(VirtualETokenState::default());
        piv.set_management_key(READER, FACTORY, MGMT, MgmtAlgo::Aes128)
            .unwrap();
        let dev = Device::open_with_io_path(server.path.to_str().unwrap(), &SOCKET_IO).unwrap();
        dev.set_pin(PIN).unwrap();
        create_post_quantum_store(&piv, READER, &dev, PIN, MGMT, MgmtAlgo::Aes128, 19, &|| {})
            .unwrap();
        drop(dev);
        piv.save_fixture(&dir.path().join("card.yaml")).unwrap();
        std::fs::create_dir(dir.path().join("mnt")).unwrap();
        std::fs::create_dir(dir.path().join("run")).unwrap();
        Self { dir, server }
    }

    fn mount_point(&self) -> PathBuf {
        self.dir.path().join("mnt")
    }

    fn yb(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_yb"));
        cmd.env("YB_FIXTURE", self.dir.path().join("card.yaml"))
            .env(SOCKET_ENV, &self.server.path)
            .env(TOUCH_TIMING_ENV, TIMING)
            .env("YB_PIN", PIN)
            .env("XDG_RUNTIME_DIR", self.dir.path().join("run"))
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }

    /// `yb mount`, once the directory is mounted.
    fn mount(&self, extra: &[&str]) -> Child {
        let mp = self.mount_point();
        let mut args = vec!["mount", mp.to_str().unwrap()];
        args.extend_from_slice(extra);
        let mut child = self.yb(&args).spawn().unwrap();
        let start = Instant::now();
        loop {
            let mounts = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
            if mounts.contains(mp.to_str().unwrap()) {
                return child;
            }
            if let Ok(Some(_)) = child.try_wait() {
                let out = child.wait_with_output().unwrap();
                panic!("yb mount exited: {}", String::from_utf8_lossy(&out.stderr));
            }
            assert!(start.elapsed() < Duration::from_secs(20), "not mounted");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn stop(child: Child, sig: i32) -> Output {
    // SAFETY: a signal to our own child process.
    unsafe { libc::kill(child.id() as i32, sig) };
    child.wait_with_output().unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn files_through_a_real_mount() {
    if !fuse_available() {
        eprintln!("skipped: no /dev/fuse or fusermount3");
        return;
    }
    let token = Token::new();
    let child = token.mount(&[]);
    let mp = token.mount_point();

    // Create, then read back: one commit, encrypted (S1).
    std::fs::write(mp.join("notes.txt"), b"hello, mount").unwrap();
    assert_eq!(
        std::fs::read(mp.join("notes.txt")).unwrap(),
        b"hello, mount"
    );
    let meta = std::fs::metadata(mp.join("notes.txt")).unwrap();
    assert_eq!(meta.len(), 12);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);

    // Append and overwrite.
    use std::io::Write as _;
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(mp.join("notes.txt"))
        .unwrap();
    f.write_all(b"!").unwrap();
    drop(f);
    assert_eq!(
        std::fs::read(mp.join("notes.txt")).unwrap(),
        b"hello, mount!"
    );

    // A safe save: write a temporary file, rename it over.
    std::fs::write(mp.join("notes.txt.tmp"), b"saved safely").unwrap();
    std::fs::rename(mp.join("notes.txt.tmp"), mp.join("notes.txt")).unwrap();
    let mut names: Vec<String> = std::fs::read_dir(&mp)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["notes.txt"]);
    assert_eq!(
        std::fs::read(mp.join("notes.txt")).unwrap(),
        b"saved safely"
    );

    // Remove; directories refused; df works.
    std::fs::write(mp.join("gone"), b"x").unwrap();
    std::fs::remove_file(mp.join("gone")).unwrap();
    assert!(!mp.join("gone").exists());
    assert!(std::fs::create_dir(mp.join("dir")).is_err());
    let c = std::ffi::CString::new(mp.to_str().unwrap()).unwrap();
    // SAFETY: a valid path and a zeroed out-structure.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::statvfs(c.as_ptr(), &mut st) }, 0);
    assert_eq!(st.f_blocks, 19);
    assert!(st.f_bfree > 0 && st.f_bfree < 19);

    // Format is refused while mounted.
    let out = token.yb(&["format"]).output().unwrap();
    assert!(
        stderr(&out).contains("unmount it first"),
        "{}",
        stderr(&out)
    );

    // Ctrl-C unmounts and exits.
    let out = stop(child, libc::SIGINT);
    let err = stderr(&out);
    assert!(out.status.success(), "{err}");
    assert!(err.contains("Unmounted."), "{err}");
    assert!(
        !std::fs::read_to_string("/proc/self/mountinfo")
            .unwrap()
            .contains(mp.to_str().unwrap()),
        "still mounted"
    );

    // What the mount wrote is on the key.
    let out = token.yb(&["ls"]).output().unwrap();
    let listing = String::from_utf8_lossy(&out.stdout);
    assert!(listing.contains("notes.txt"), "{listing}");
    let out = token
        .yb(&["fetch", "--stdout", "notes.txt"])
        .output()
        .unwrap();
    assert_eq!(out.stdout, b"saved safely", "{}", stderr(&out));
}

#[test]
fn a_read_only_mount_refuses_writes() {
    if !fuse_available() {
        eprintln!("skipped: no /dev/fuse or fusermount3");
        return;
    }
    let token = Token::new();
    let child = token.mount(&["--read-only"]);
    let mp = token.mount_point();
    let e = std::fs::write(mp.join("x"), b"x").unwrap_err();
    assert_eq!(e.raw_os_error(), Some(libc::EROFS));
    let out = stop(child, libc::SIGTERM);
    assert!(out.status.success(), "{}", stderr(&out));
    // No touch at mount, none since.
    assert_eq!(token.server.record().pending.len(), 0);
}

#[test]
fn files_are_served_in_direct_io() {
    // Invariant 0030: the kernel keeps no copy of a mounted file in its
    // page cache.  With direct I/O, a shared memory map, which needs the
    // page cache, is refused.
    if !fuse_available() {
        eprintln!("skipped: no /dev/fuse or fusermount3");
        return;
    }
    let token = Token::new();
    let child = token.mount(&[]);
    let mp = token.mount_point();
    std::fs::write(mp.join("f"), b"some plaintext").unwrap();
    let file = std::fs::File::open(mp.join("f")).unwrap();
    use std::os::unix::io::AsRawFd;
    // SAFETY: a map request on our own open file, checked and unmapped.
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            14,
            libc::PROT_READ,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    let refused = p == libc::MAP_FAILED;
    if !refused {
        // SAFETY: the mapping just made.
        unsafe { libc::munmap(p, 14) };
    }
    drop(file);
    let out = stop(child, libc::SIGINT);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(refused, "a shared map of a mounted file went through");
}
