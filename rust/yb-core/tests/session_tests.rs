// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0066 S3.5, S3.10 — the session layer on a legacy store (the
//! simulated YubiKey, asking the PIN for signing and ECDH as the card
//! does): every session a snapshot, the PIN table, the order of checks,
//! and what the copy is after each call.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use yb_core::piv::lock::ThreadLock;
use yb_core::piv::{CardScheduler, VirtualPiv};
use yb_core::session::{kind_of, Kind, PutOptions, RemoveOptions, SessionOptions, StoreSession};
use yb_core::store::Store;
use yb_core::{Cancel, PivBackend};

const MGMT: &str = "010203040506070801020304050607080102030405060708";
const PIN: &str = "654321";

/// Counts the card's commands: "no device traffic" is checked exactly.
#[derive(Default)]
struct Counting {
    lock: ThreadLock,
    commands: AtomicUsize,
}

impl CardScheduler for Counting {
    fn lock(&self) {
        self.lock.lock();
    }
    fn unlock(&self) {
        self.lock.unlock();
    }
    fn command(&self) -> anyhow::Result<()> {
        self.commands.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

struct Card {
    piv: Arc<VirtualPiv>,
    counting: Arc<Counting>,
}

impl Card {
    /// A legacy store holding `plain` (unencrypted) and `secret`
    /// (encrypted).
    fn new() -> Self {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/with_key.yaml");
        let piv = VirtualPiv::from_fixture(&fixture).unwrap();
        let reader = piv.reader_name();
        piv.generate_certificate(&reader, 0x82, "CN=Test", MGMT, None)
            .unwrap();
        Store::format(&reader, &piv, 6, 0x82, MGMT).unwrap();
        let piv = Arc::new(piv);
        let mut s = Self::session_on(&piv);
        s.put(
            "plain",
            b"plain words",
            Some(PIN),
            PutOptions::default(),
            None,
        )
        .unwrap();
        let encrypted = PutOptions {
            encrypt: true,
            ..PutOptions::default()
        };
        s.put("secret", b"secret words", Some(PIN), encrypted, None)
            .unwrap();
        piv.require_pin(true);
        let counting = Arc::new(Counting::default());
        piv.set_scheduler(counting.clone());
        Self { piv, counting }
    }

    fn session_on(piv: &Arc<VirtualPiv>) -> StoreSession {
        StoreSession::with_backend(
            piv.clone() as Arc<dyn PivBackend>,
            SessionOptions {
                management_key: Some(MGMT.to_owned().into()),
                allow_defaults: true,
                ..SessionOptions::default()
            },
        )
        .unwrap()
    }

    fn session(&self) -> StoreSession {
        Self::session_on(&self.piv)
    }

    /// As the library opens it: no management key given.
    fn app_session(&self) -> StoreSession {
        StoreSession::with_backend(
            self.piv.clone() as Arc<dyn PivBackend>,
            SessionOptions::default(),
        )
        .unwrap()
    }

    fn commands(&self) -> usize {
        self.counting.commands.load(Ordering::SeqCst)
    }
}

fn kind<T: std::fmt::Debug>(r: anyhow::Result<T>) -> Kind {
    kind_of(&r.unwrap_err()).0
}

#[test]
fn a_session_is_send() {
    fn send<T: Send>() {}
    send::<StoreSession>();
}

#[test]
fn the_pin_table_of_a_legacy_store() {
    let card = Card::new();
    let mut s = card.session();
    let before = card.commands();
    // PIN where the table says PIN: PinRequired at once, no traffic.
    assert_eq!(kind(s.fetch("secret", None, None)), Kind::PinRequired);
    assert_eq!(
        kind(s.put("new", b"x", None, PutOptions::default(), None)),
        Kind::PinRequired
    );
    assert_eq!(card.commands(), before, "no traffic before PinRequired");
    // A session that wasn't given the management key (an application's)
    // reads it with the PIN; one that was needs none to remove.
    let mut app = card.app_session();
    let opened = card.commands();
    assert_eq!(
        kind(app.remove(&["plain"], None, RemoveOptions::default(), None)),
        Kind::PinRequired
    );
    assert_eq!(card.commands(), opened, "no traffic before PinRequired");
    s.put("gone", b"x", Some(PIN), PutOptions::default(), None)
        .unwrap();
    let removed = s.remove(&["gone"], None, RemoveOptions::default(), None);
    assert_eq!(removed.unwrap(), 1);
    // None where the table says none: an unencrypted blob.
    assert_eq!(&*s.fetch("plain", None, None).unwrap(), b"plain words");
    // With the PIN.
    assert_eq!(
        &*s.fetch("secret", Some(PIN), None).unwrap(),
        b"secret words"
    );
    // From the copy, without any PIN.
    let (content, _) = s.fetch_unencrypted("plain").unwrap();
    assert_eq!(content, b"plain words");
}

#[test]
fn answers_come_from_the_copy() {
    let card = Card::new();
    let s = card.session();
    let before = card.commands();
    let names: Vec<String> = s.list().into_iter().map(|b| b.name).collect();
    assert_eq!(names.len(), 2);
    assert!(s.room_for("other", false) > 0);
    s.fetch_unencrypted("plain").unwrap();
    assert_eq!(card.commands(), before, "the copy answers without traffic");
}

#[test]
fn checks_from_the_copy_come_first() {
    let card = Card::new();
    let mut s = card.session();
    let before = card.commands();
    assert_eq!(kind(s.fetch("missing", Some(PIN), None)), Kind::NotFound);
    assert_eq!(kind(s.fetch("", Some(PIN), None)), Kind::InvalidArgument);
    let room = s.room_for("big", false) as usize;
    let big = vec![0x5A; room + 1];
    assert_eq!(
        kind(s.put("big", &big, Some(PIN), PutOptions::default(), None)),
        Kind::StoreFull
    );
    let canceled = Cancel::new();
    canceled.cancel();
    assert_eq!(
        kind(s.fetch("plain", Some(PIN), Some(&canceled))),
        Kind::Canceled
    );
    assert_eq!(card.commands(), before);
}

#[test]
fn if_unchanged_is_exact_and_the_copy_follows() {
    let card = Card::new();
    let mut mine = card.session();
    let mut theirs = card.session();
    theirs
        .put(
            "plain",
            b"their words",
            Some(PIN),
            PutOptions::default(),
            None,
        )
        .unwrap();
    let writes = card.piv.write_count();
    let checked = PutOptions {
        if_unchanged: true,
        ..PutOptions::default()
    };
    // Changed, nothing written, and the copy read again.
    assert_eq!(
        kind(mine.put("plain", b"my words", Some(PIN), checked, None)),
        Kind::Changed
    );
    assert_eq!(card.piv.write_count(), writes, "nothing written");
    assert_eq!(&*mine.fetch("plain", None, None).unwrap(), b"their words");
    // Now current: the checked write lands, and the copy is the new state.
    mine.put("plain", b"my words", Some(PIN), checked, None)
        .unwrap();
    assert_eq!(mine.fetch_unencrypted("plain").unwrap().0, b"my words");
    // Without the check, the last writer wins, planned from a fresh read.
    theirs
        .put("plain", b"again", Some(PIN), PutOptions::default(), None)
        .unwrap();
    theirs.refresh(None).unwrap();
    assert_eq!(theirs.fetch_unencrypted("plain").unwrap().0, b"again");
}

#[test]
fn a_session_sees_others_only_after_refresh() {
    let card = Card::new();
    let mut mine = card.session();
    let mut theirs = card.session();
    theirs
        .remove(&["plain"], Some(PIN), RemoveOptions::default(), None)
        .unwrap();
    // As of the last read.
    assert!(mine.list().iter().any(|b| b.name == "plain"));
    mine.refresh(None).unwrap();
    assert!(!mine.list().iter().any(|b| b.name == "plain"));
    // Removing what another program removed meanwhile: NotFound, and the
    // copy unchanged.
    let mut stale = card.session();
    theirs
        .remove(&["secret"], Some(PIN), RemoveOptions::default(), None)
        .unwrap();
    let _ = &mut stale;
    assert!(stale.list().iter().any(|b| b.name == "secret"));
    assert_eq!(
        kind(stale.remove(&["secret"], Some(PIN), RemoveOptions::default(), None)),
        Kind::NotFound
    );
}

#[test]
fn a_wrong_pin_tells_the_tries_left() {
    let card = Card::new();
    let mut s = card.session();
    let (k, tries) = kind_of(&s.fetch("secret", Some("000000"), None).unwrap_err());
    assert_eq!(k, Kind::WrongPin);
    assert_eq!(tries, Some(2));
    assert_eq!(
        &*s.fetch("secret", Some(PIN), None).unwrap(),
        b"secret words"
    );
}

/// Several stores are checked together, before the first: objects, old
/// copies freed only after their replacement, and a token's memory.
#[test]
fn several_blobs_fit_together_or_not_at_all() {
    use yb_core::session::{check_room, room_for};
    let card = Card::new();
    let s = card.session();
    let before = card.commands();
    let free = s.store().free_count();
    let names: Vec<String> = (0..=free).map(|i| format!("n{i}")).collect();
    let all: Vec<(&str, usize)> = names.iter().map(|n| (n.as_str(), 1)).collect();
    s.check_room(&all[..free], false).unwrap();
    assert_eq!(kind(s.check_room(&all, false)), Kind::StoreFull);
    // The same blob again and again needs one spare object only.
    s.check_room(&vec![("same", 1); free + 3], false).unwrap();
    assert_eq!(card.commands(), before, "answered from the copy");

    // A token's memory: one blob fits, two together don't.
    let memory = Some(2_000);
    let len = room_for(s.store(), memory, "x", false);
    assert!(len > 0 && len < room_for(s.store(), None, "x", false));
    check_room(s.store(), memory, &[("x", len)], false).unwrap();
    assert_eq!(
        kind(check_room(
            s.store(),
            memory,
            &[("x", len), ("y", len)],
            false
        )),
        Kind::StoreFull
    );
}

/// No store, and a store that can't be read: `NoStore` both, with the
/// cause and its hint kept.
#[test]
fn a_missing_or_damaged_store() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/with_key.yaml");
    let piv = Arc::new(VirtualPiv::from_fixture(&fixture).unwrap());
    let open = || {
        let piv = piv.clone() as Arc<dyn PivBackend>;
        StoreSession::with_backend(piv, SessionOptions::default())
            .err()
            .unwrap()
    };
    let none = open();
    assert_eq!(kind_of(&none).0, Kind::NoStore);
    assert!(format!("{none:#}").contains("yb format"), "{none:#}");
    let reader = piv.reader_name();
    piv.write_object(&reader, 0x5F_0000, b"not a store", MGMT)
        .unwrap();
    let damaged = open();
    assert_eq!(kind_of(&damaged).0, Kind::NoStore);
    let cause = Store::from_device(&reader, piv.as_ref()).err().unwrap();
    assert_eq!(
        format!("{damaged:#}"),
        format!("the store is unreadable: {cause:#}")
    );
}

/// yb with no PIN to give: a legacy store's calls go as far as the device
/// allows, and nothing is written when it refuses.
#[test]
fn without_a_pin_the_device_decides() {
    let card = Card::new();
    let mut s = card.session();
    s.go_without_pin();
    let writes = card.piv.write_count();
    let refused = s.put("new", b"x", None, PutOptions::default(), None);
    assert_ne!(kind(refused), Kind::PinRequired);
    assert_eq!(card.piv.write_count(), writes, "nothing written");
    assert!(s.fetch("secret", None, None).is_err());
    assert!(!s.list().iter().any(|b| b.name == "new"));
}
