// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0062 S9 — yb-core's entry points for `yb mount`: unencrypted blobs
//! sealed with the management-key salt by every front end, unlocking a
//! session, two blobs per assertion, a write's modification time, and the
//! blobs a write removes in the same pass.

use anyhow::Result;
use std::path::Path;
use yb_core::fido2::ffi::FidoDevIo;
use yb_core::fido2::Device;
use yb_core::orchestrator::post_quantum::{
    create_post_quantum_store, ManagementKeyCache, PostQuantumProtection,
};
use yb_core::orchestrator::{store_blob_with_options, WriteOptions};
use yb_core::piv::{Fault, MgmtAlgo, PivBackend, VirtualPiv};
use yb_core::store::Store;
use yb_core::{list_blobs, Compression};
use yb_fido2_emulator as emulator;

const IO: FidoDevIo = FidoDevIo {
    open: emulator::io_open,
    close: emulator::io_close,
    read: emulator::io_read,
    write: emulator::io_write,
};
const PIN: &str = "654321";
const FACTORY_MGMT: &str = "010203040506070801020304050607080102030405060708";
const MGMT: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718";

struct Setup {
    piv: VirtualPiv,
    reader: String,
    dev: Device,
    store: Store,
}

impl Setup {
    fn new() -> Self {
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../yb-core/tests/fixtures/with_key.yaml");
        let piv = VirtualPiv::from_fixture(&fixture).unwrap();
        let reader = piv.reader_name();
        piv.set_management_key(&reader, FACTORY_MGMT, MGMT, MgmtAlgo::Tdes)
            .unwrap();
        emulator::power_on(Some(77_777_777));
        emulator::set_touch(true);
        let dev = Device::open_with_io(&IO).unwrap();
        dev.set_pin(PIN).unwrap();
        let store =
            create_post_quantum_store(&piv, &reader, &dev, PIN, MGMT, MgmtAlgo::Tdes, 16, &|| {})
                .unwrap();
        Self {
            piv,
            reader,
            dev,
            store,
        }
    }

    fn protection<'a>(
        &'a self,
        cache: Option<&'a ManagementKeyCache>,
    ) -> PostQuantumProtection<'a> {
        PostQuantumProtection {
            piv: &self.piv,
            reader: &self.reader,
            descriptor: self.store.descriptor().unwrap(),
            fido2: &self.dev,
            pin: PIN,
            on_touch: &|| {},
            on_touched: &|| {},
            cache,
        }
    }

    /// Store `data` as `name`, without a session cache (as `yb store`).
    fn store(&mut self, name: &str, data: &[u8], encrypt: bool) -> Result<bool> {
        self.store_with(name, data, encrypt, None, WriteOptions::default())
    }

    fn store_with(
        &mut self,
        name: &str,
        data: &[u8],
        encrypt: bool,
        cache: Option<&ManagementKeyCache>,
        options: WriteOptions<'_>,
    ) -> Result<bool> {
        let mut store = Store::from_device(&self.reader, &self.piv)?;
        let r = store_blob_with_options(
            &mut store,
            &self.piv,
            &self.protection(cache),
            name,
            data,
            encrypt,
            Compression::Auto,
            None,
            options,
        );
        self.store = store;
        r
    }

    fn fresh(&self) -> Store {
        Store::from_device(&self.reader, &self.piv).unwrap()
    }
}

/// Touches the emulator counted while `f` ran.
fn touches<T>(f: impl FnOnce() -> T) -> (T, u32) {
    let before = emulator::touches();
    let r = f();
    (r, emulator::touches() - before)
}

#[test]
fn an_unencrypted_blob_from_yb_store_is_read_without_a_touch_in_a_session() {
    let mut s = Setup::new();
    let ((), n) = touches(|| {
        assert!(s.store("notes.txt", b"plain words", false).unwrap());
    });
    assert_eq!(n, 1, "one touch to write, as before");

    // A session: unlocking takes one touch; the blob then needs none.
    let cache = ManagementKeyCache::new();
    let store = s.fresh();
    let p = s.protection(Some(&cache));
    let (opened, n) = touches(|| p.unlock(&store, None).unwrap());
    assert_eq!((opened, n), (None, 1));
    let (got, n) = touches(|| p.fetch_batch(&store, &["notes.txt"]).unwrap());
    assert_eq!(n, 0, "sealed with the management-key salt: no assertion");
    assert_eq!(got[0].as_ref().unwrap().as_ref().unwrap(), b"plain words");
}

#[test]
fn unlocking_opens_one_more_blob_with_the_same_touch() {
    let mut s = Setup::new();
    assert!(s.store("a", b"secret a", true).unwrap());
    let cache = ManagementKeyCache::new();
    let store = s.fresh();
    let p = s.protection(Some(&cache));
    let (opened, n) = touches(|| p.unlock(&store, Some("a")).unwrap());
    assert_eq!(n, 1);
    assert_eq!(opened.as_deref(), Some(&b"secret a"[..]));
    assert!(cache.is_filled());
}

#[test]
fn with_the_cache_one_touch_opens_two_blobs() {
    let mut s = Setup::new();
    for name in ["a", "b", "c"] {
        assert!(s.store(name, name.repeat(50).as_bytes(), true).unwrap());
    }
    let cache = ManagementKeyCache::new();
    let store = s.fresh();
    let p = s.protection(Some(&cache));
    p.unlock(&store, None).unwrap();
    let (got, n) = touches(|| p.fetch_batch(&store, &["a", "b", "c"]).unwrap());
    assert_eq!(n, 1, "one assertion");
    assert_eq!(
        got[0].as_ref().unwrap().as_ref().unwrap(),
        &"a".repeat(50).into_bytes()
    );
    assert_eq!(
        got[1].as_ref().unwrap().as_ref().unwrap(),
        &"b".repeat(50).into_bytes()
    );
    assert!(got[2].is_none(), "a third blob doesn't fit in two salts");
}

#[test]
fn without_the_cache_one_salt_goes_to_the_management_key() {
    let mut s = Setup::new();
    assert!(s.store("a", b"secret a", true).unwrap());
    assert!(s.store("b", b"secret b", true).unwrap());
    let cache = ManagementKeyCache::new();
    let store = s.fresh();
    let p = s.protection(Some(&cache));
    let (got, n) = touches(|| p.fetch_batch(&store, &["a", "b"]).unwrap());
    assert_eq!(n, 1);
    assert_eq!(got[0].as_ref().unwrap().as_ref().unwrap(), b"secret a");
    assert!(got[1].is_none());
    assert!(cache.is_filled(), "the management key is now cached");
    let (got, n) = touches(|| p.fetch_batch(&store, &["b"]).unwrap());
    assert_eq!(n, 1);
    assert_eq!(got[0].as_ref().unwrap().as_ref().unwrap(), b"secret b");
}

#[test]
fn a_write_keeps_the_modification_time_it_is_given() {
    let mut s = Setup::new();
    let options = WriteOptions {
        mtime: Some(1_700_000_000),
        ..WriteOptions::default()
    };
    assert!(s.store_with("t", b"x", true, None, options).unwrap());
    let info = list_blobs(&s.fresh());
    assert_eq!(info[0].mtime, 1_700_000_000);
}

#[test]
fn a_write_removes_other_blobs_in_the_same_pass() {
    let mut s = Setup::new();
    assert!(s.store("notes.txt.tmp", b"new", false).unwrap());
    assert!(s.store("notes.txt", b"old", false).unwrap());
    // A rename over: the target takes the new content, the source goes.
    let options = WriteOptions {
        also_remove: &["notes.txt.tmp"],
        ..WriteOptions::default()
    };
    assert!(s
        .store_with("notes.txt", b"new", false, None, options)
        .unwrap());
    let names: Vec<String> = list_blobs(&s.fresh()).into_iter().map(|b| b.name).collect();
    assert_eq!(names, ["notes.txt"]);
    // A write that would remove its own blob is refused.
    let options = WriteOptions {
        also_remove: &["notes.txt"],
        ..WriteOptions::default()
    };
    assert!(s
        .store_with("notes.txt", b"x", false, None, options)
        .is_err());
}

#[test]
fn an_interrupted_rename_leaves_the_target_old_or_new() {
    // Invariant 0001: interrupted at each write in turn, the target holds
    // its old or its new content, never a mix.
    for nth in 1..=8 {
        let mut s = Setup::new();
        assert!(s.store("tmp", b"new content", false).unwrap());
        assert!(s.store("doc", b"old content", false).unwrap());
        s.piv.inject_fault(Fault::WriteFails(nth));
        let options = WriteOptions {
            also_remove: &["tmp"],
            ..WriteOptions::default()
        };
        let _ = s.store_with("doc", b"new content", false, None, options);
        s.piv.clear_faults();
        let store = s.fresh();
        let cache = ManagementKeyCache::new();
        let p = s.protection(Some(&cache));
        let got = p.fetch_batch(&store, &["doc"]).unwrap();
        let doc = got[0].as_ref().unwrap().as_ref().unwrap();
        assert!(
            doc == b"old content" || doc == b"new content",
            "write {nth}: {doc:?}"
        );
    }
}
