// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0066 S3.13.1, S3.9.5, S3.9.7: a mount (`StoreFs`) beside a session
//! that keeps rewriting a blob, ordered by the seeded scheduler.  Once a
//! write has returned, a file opened later shows that version or a newer
//! one, by the change counter; nothing crosses a touch, and everything is
//! sent inside the turn.  Without the counter, some seed serves old
//! content: the check can fail.  (One test: the variables are
//! process-wide.)

#![cfg(target_os = "linux")]

mod held;

use held::ServerTouches;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use yb::cli::mount::fs::{Key, Options, StoreFs};
use yb_core::fido2::socket::{set_io_hooks, SOCKET_ENV, SOCKET_IO};
use yb_core::fido2::Device;
use yb_core::orchestrator::post_quantum::create_post_quantum_store;
use yb_core::piv::lock::ThreadLock;
use yb_core::piv::{DeviceFamily, MgmtAlgo, PivBackend, VirtualPiv};
use yb_core::runtime::turn::set_test_hook;
use yb_core::runtime::{device_name, register_device, Use};
use yb_core::session::{PutOptions, SessionOptions, StoreSession};
use yb_core::store::Store;
use yb_core::test_utils::fuzz::Scheduler;
use yb_core::Compression;
use yb_fido2_emulator::server::Server;
use yb_fido2_emulator::Touch;

const PIN: &str = "654321";
const SERIAL: &str = "88888888";
const FACTORY_MGMT: &str = "010203040506070801020304050607080102030405060708";
const MGMT: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718";

fn session(piv: &Arc<VirtualPiv>) -> anyhow::Result<StoreSession> {
    StoreSession::with_backend(
        piv.clone() as Arc<dyn PivBackend>,
        SessionOptions {
            cache_management_key: true,
            ..SessionOptions::default()
        },
    )
}

/// What the mount saw: the files it read, and those older than a write
/// that had returned before they were opened.
#[derive(Default, Debug, PartialEq)]
struct Seen {
    reads: usize,
    stale: Vec<String>,
}

fn mount(piv: &VirtualPiv, socket: &str, written: &AtomicUsize) -> anyhow::Result<Seen> {
    let device = device_name(DeviceFamily::YubiKey, SERIAL);
    let _use = Use::shared(&device)?;
    let reader = piv.reader_name();
    let seen_changes = yb_core::runtime::changes(&device);
    let store = {
        let _turn = yb_core::runtime::Turn::take_here()?;
        Store::from_device(&reader, piv)?
    };
    let open_fido2 = || Device::open_with_io_path(socket, &SOCKET_IO);
    let mut fs = StoreFs::new(
        Key {
            piv,
            reader: &reader,
            family: DeviceFamily::YubiKey,
            serial: SERIAL,
            fido2: &open_fido2,
            pin: PIN,
            ask_pin: &|| None,
            allow_low_pin_attempts: false,
            on_touch: &|_| {},
            say: &|_| {},
            device: Some(device),
        },
        store,
        seen_changes,
        Options {
            read_only: false,
            compression: Compression::None,
        },
    )?;
    let mut seen = Seen::default();
    for i in 0..6 {
        // The mount's own write in between, which moves the counter too.
        if i == 3 {
            if let Ok((_, fh)) = fs.create("mine", "test") {
                let _ = fs.write(fh, 0, b"from the mount", false);
                let _ = fs.flush(fh, "test");
                fs.release(fh);
            }
        }
        let at_least = written.load(Ordering::SeqCst);
        let ino = fs.ino_of_name("counted");
        let Ok(fh) = fs.open(ino, false, false, "test") else {
            continue;
        };
        if let Ok(data) = fs.read(fh, 0, 100, "test") {
            let version: usize = String::from_utf8(data)?.parse()?;
            seen.reads += 1;
            if version < at_least {
                let what = format!("read {i}: version {version}, {at_least} was written");
                seen.stale.push(what);
            }
        }
        fs.release(fh);
    }
    Ok(seen)
}

fn run(piv: &Arc<VirtualPiv>, server: &Arc<Server>, seed: u64) -> (Scheduled, Seen) {
    // Every seed starts from version 0.
    server.set_touch_mode(Touch::Now(true));
    let mut s = session(piv).unwrap();
    s.put("counted", b"0", Some(PIN), PutOptions::default(), None)
        .unwrap();
    drop(s);
    let written = AtomicUsize::new(0);
    let sched = Scheduler::with_touches(
        seed,
        2,
        0.001,
        true,
        Arc::new(ServerTouches(Arc::clone(server))),
    );
    sched.use_turn(true);
    server.set_touch_mode(Touch::Never);
    piv.set_scheduler(sched.clone());
    set_test_hook(Some(sched.clone()));
    set_io_hooks(Some(sched.clone()));
    let socket = server.path.to_str().unwrap();
    let seen = std::thread::scope(|scope| {
        let (sched, written) = (&sched, &written);
        let mounted = scope
            .spawn(move || sched.run_client(0, || mount(piv, socket, written).unwrap_or_default()));
        scope.spawn(move || {
            sched.run_client(1, || {
                let Ok(mut s) = session(piv) else { return };
                for v in 1..=6usize {
                    let data = v.to_string();
                    let put = PutOptions::default();
                    if s.put("counted", data.as_bytes(), Some(PIN), put, None)
                        .is_ok()
                    {
                        written.store(v, Ordering::SeqCst);
                    }
                    sched.idle(1, 20);
                }
            })
        });
        sched.release(2);
        mounted.join().unwrap()
    });
    set_io_hooks(None);
    set_test_hook(None);
    piv.set_scheduler(Arc::new(ThreadLock::default()));
    let done = Scheduled {
        trace: sched.trace(),
        violations: sched.violations(),
    };
    (done, seen)
}

struct Scheduled {
    trace: Vec<String>,
    violations: Vec<String>,
}

#[test]
fn a_mount_shows_every_write_that_returned_before_the_open() {
    let dir = tempfile::tempdir().unwrap();
    std::env::set_var("XDG_RUNTIME_DIR", dir.path());
    let server = Arc::new(Server::start(&dir.path().join("fido2"), Some(88_888_888)).unwrap());
    std::env::set_var(SOCKET_ENV, &server.path);
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../yb-core/tests/fixtures/with_key.yaml");
    let piv = VirtualPiv::from_fixture(&fixture).unwrap();
    let reader = piv.reader_name();
    piv.set_management_key(&reader, FACTORY_MGMT, MGMT, MgmtAlgo::Tdes)
        .unwrap();
    {
        let dev = Device::open_with_io_path(server.path.to_str().unwrap(), &SOCKET_IO).unwrap();
        dev.set_pin(PIN).unwrap();
        create_post_quantum_store(&piv, &reader, &dev, PIN, MGMT, MgmtAlgo::Tdes, 8, &|| {})
            .unwrap();
    }
    let piv = Arc::new(piv);

    // First without the counter (nobody registered the device): some seed
    // serves old content.
    let stale = (0..10)
        .filter(|&seed| !run(&piv, &server, seed).1.stale.is_empty())
        .count();
    assert!(stale > 0, "without the counter, the mount never lagged");

    register_device(&reader, DeviceFamily::YubiKey, SERIAL);
    let mut reads = 0;
    for seed in 0..20 {
        let (first, seen) = run(&piv, &server, seed);
        let mut kinds: Vec<&String> = first.violations.iter().collect();
        kinds.dedup();
        assert!(kinds.is_empty(), "seed {seed}: {kinds:#?}");
        assert!(seen.stale.is_empty(), "seed {seed}: {seen:#?}");
        let (second, again) = run(&piv, &server, seed);
        assert_eq!(first.trace, second.trace, "seed {seed}: the trace differs");
        assert_eq!(seen, again, "seed {seed}: the reads differ");
        reads += seen.reads;
    }
    assert!(reads > 20, "only {reads} reads: the seeds cover too little");
}
