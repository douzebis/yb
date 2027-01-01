// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0066 S3.6: the Rust API, as an application uses it, on a simulated
//! YubiKey set up as yb leaves it (a legacy store; stores are tested on the
//! session layer, which this API translates).  (One test at a time sets
//! `YB_FIXTURE`, which is process-wide.)

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;
use tempfile::TempDir;
use yb_core::auxiliaries::{
    enable_pin_protected_management_key, generate_random_management_key, KeySwitch,
};
use yb_core::piv::virtual_piv::fixtures;
use yb_core::store::Store;
use yb_core::{PivBackend, VirtualPiv};
use yubiblob::api::*;

const FACTORY_KEY: &str = "010203040506070801020304050607080102030405060708";

static FIXTURE: Mutex<()> = Mutex::new(());

struct Card {
    _one: MutexGuard<'static, ()>,
    _dir: TempDir,
}

fn card() -> Card {
    let one = FIXTURE.lock().unwrap_or_else(PoisonError::into_inner);
    let dir = TempDir::new().unwrap();
    let piv = VirtualPiv::from_fixture_yaml(fixtures::WITH_KEY).unwrap();
    let reader = piv.reader_name();
    piv.generate_key(&reader, 0x82, Some(FACTORY_KEY)).unwrap();
    piv.generate_certificate(&reader, 0x82, "CN=Test", FACTORY_KEY, None)
        .unwrap();
    Store::format(&reader, &piv, 6, 0x82, FACTORY_KEY).unwrap();
    piv.verify_pin(&reader, "654321").unwrap();
    let algo = piv.management_key_algorithm(&reader).unwrap();
    let switch = KeySwitch {
        old_key: FACTORY_KEY,
        old_key_in_printed: false,
        new_key: &generate_random_management_key(algo),
        algo,
        clearing_legacy_flag: false,
    };
    enable_pin_protected_management_key(&reader, &piv, &switch).unwrap();
    let path: PathBuf = dir.path().join("card.yaml");
    piv.save_fixture(&path).unwrap();
    std::env::set_var("YB_FIXTURE", &path);
    Card {
        _one: one,
        _dir: dir,
    }
}

fn pin() -> Pin {
    Pin::new("654321")
}

fn open() -> Session {
    Session::open(None, &OpenOptions::new(), None).unwrap()
}

fn kind<T: std::fmt::Debug>(r: Result<T>) -> ErrorKind {
    r.unwrap_err().kind()
}

#[test]
fn threads_and_types() {
    fn send<T: Send>() {}
    fn both<T: Send + Sync + 'static>() {}
    send::<Session>();
    both::<Device>();
    both::<BlobInfo>();
    both::<CancelToken>();
    both::<Secret>();
    both::<Pin>();
    both::<Error>();
}

/// Invariant 0035: no PIN, content or serial where a program prints.
#[test]
fn nothing_secret_is_printed() {
    let _card = card();
    assert_eq!(format!("{:?}", pin()), "Pin(..)");
    let mut s = open();
    let options = StoreOptions::new().encrypt(true);
    s.store("s", b"hush", Some(&pin()), &options, None).unwrap();
    let secret = s.fetch("s", Some(&pin()), None).unwrap();
    assert_eq!(&*secret, b"hush");
    assert_eq!(format!("{secret:?}"), "Secret(..)");
    s.store("p", b"plain", Some(&pin()), &StoreOptions::new(), None)
        .unwrap();
    let plain = format!("{:?}", s.fetch_unencrypted("p").unwrap());
    assert_eq!(plain, "Unencrypted { len: 5, verdict: Verified }");
    for device in ["99999999", "etoken/99999999", "nfc/99999999"] {
        let e = Session::open(Some(device), &OpenOptions::new(), None).unwrap_err();
        assert!(!format!("{e} {e:?}").contains("99999999"), "{e:?}");
    }
}

#[test]
fn a_vault_from_listing_to_removal() {
    let _card = card();
    let listed = devices(None).unwrap();
    assert_eq!(listed.len(), 1);
    let d = &listed[0];
    assert_eq!((d.family(), d.has_store()), (Family::YubiKey, true));
    assert_eq!(d.id(), format!("yubikey/{}", d.serial()));

    let mut s = Session::open(Some(d.id()), &OpenOptions::new(), None).unwrap();
    assert_eq!(s.device(), d);
    assert_eq!(
        (s.store_kind(), s.pin_kind()),
        (StoreKind::Legacy, PinKind::Piv)
    );
    let options = StoreOptions::new().compress(true).if_unchanged(true);
    s.store("vault", b"version 1", Some(&pin()), &options, None)
        .unwrap();
    s.store("a", b"x", Some(&pin()), &options, None).unwrap();
    let names: Vec<String> = s.list().iter().map(|b| b.name().to_owned()).collect();
    assert_eq!(names, ["a", "vault"], "sorted");
    let vault = s.list().pop().unwrap();
    assert_eq!((vault.size(), vault.encrypted()), (9, false));
    assert_eq!(vault.verdict(), Verdict::Verified);
    assert!(vault.mtime() > SystemTime::UNIX_EPOCH);

    // Another application saves meanwhile.  (Sessions share a simulated key
    // on Unix only; yb-core's session_tests check this everywhere.)
    if cfg!(unix) {
        let mut other = open();
        other
            .store("vault", b"version 2", Some(&pin()), &options, None)
            .unwrap();
        let late = s.store("vault", b"mine", Some(&pin()), &options, None);
        assert_eq!(kind(late), ErrorKind::Changed);
        assert_eq!(
            s.fetch_unencrypted("vault").unwrap().into_data(),
            b"version 2"
        );
        assert_ne!(s.list()[1].generation(), vault.generation());
    }
    s.store("vault", b"mine", Some(&pin()), &options, None)
        .unwrap();

    // The room told is the room there is.
    let room = s.room_for("big", &options) as usize;
    let plain = StoreOptions::new();
    let big = vec![7; room + 1];
    assert_eq!(
        kind(s.store("big", &big, Some(&pin()), &plain, None)),
        ErrorKind::StoreFull
    );
    s.store("big", &big[..room], Some(&pin()), &plain, None)
        .unwrap();

    s.remove("vault", Some(&pin()), &RemoveOptions::new(), None)
        .unwrap();
    assert_eq!(kind(s.fetch("vault", None, None)), ErrorKind::NotFound);
}

#[test]
fn what_can_go_wrong_has_its_kind() {
    let _card = card();
    let open_at = |d| kind(Session::open(Some(d), &OpenOptions::new(), None));
    assert_eq!(open_at("99999999"), ErrorKind::NoDevice);
    assert_eq!(open_at("nfc/1"), ErrorKind::InvalidArgument);

    let mut s = open();
    let encrypt = StoreOptions::new().encrypt(true);
    s.store("s", b"hush", Some(&pin()), &encrypt, None).unwrap();
    assert_eq!(kind(s.fetch("s", None, None)), ErrorKind::PinRequired);
    assert_eq!(kind(s.fetch_unencrypted("s")), ErrorKind::Encrypted);
    for bad in ["", "65\x00321"] {
        let pin = Pin::new(bad);
        assert_eq!(
            kind(s.fetch("s", Some(&pin), None)),
            ErrorKind::InvalidArgument
        );
    }
    let bad_name = s.store("a\0b", b"x", Some(&pin()), &encrypt, None);
    assert_eq!(kind(bad_name), ErrorKind::InvalidArgument);

    let canceled = CancelToken::new();
    canceled.clone().cancel();
    assert_eq!(kind(s.refresh(Some(&canceled))), ErrorKind::Canceled);
    assert_eq!(kind(devices(Some(&canceled))), ErrorKind::Canceled);

    let wrong = s.fetch("s", Some(&Pin::new("000000")), None).unwrap_err();
    assert_eq!(
        (wrong.kind(), wrong.pin_tries()),
        (ErrorKind::WrongPin, Some(2))
    );
    assert!(!wrong.message().is_empty());
}
