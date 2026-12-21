// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! A store write reports its progress to the listener set with
//! `store::set_write_progress`, and prints nothing itself: a library (such
//! as libyubiblob in KeePassYB) stays quiet.  Its own test binary, as the
//! listener is set once per process.

use std::path::Path;
use std::sync::{Arc, Mutex};
use yb_core::store::{set_write_progress, Store, WriteProgress};
use yb_core::VirtualPiv;

const MGMT: &str = "010203040506070801020304050607080102030405060708";

#[test]
fn a_store_write_reports_start_each_object_and_end() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&events);
    set_write_progress(move |p| seen.lock().unwrap().push(p));

    let piv = VirtualPiv::from_fixture(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/with_key.yaml"),
    )
    .unwrap();
    let reader = piv.reader_name();

    // A failed write ends too: a bar is never left drawn.
    assert!(Store::format(&reader, &piv, 4, 0x82, "00".repeat(24).as_str()).is_err());
    let failed = std::mem::take(&mut *events.lock().unwrap());
    assert_eq!(failed.first(), Some(&WriteProgress::Start(4)));
    assert_eq!(failed.last(), Some(&WriteProgress::End));

    Store::format(&reader, &piv, 4, 0x82, MGMT).unwrap();
    assert_eq!(
        *events.lock().unwrap(),
        vec![
            WriteProgress::Start(4),
            WriteProgress::Wrote(1),
            WriteProgress::Wrote(2),
            WriteProgress::Wrote(3),
            WriteProgress::Wrote(4),
            WriteProgress::End,
        ]
    );
}
