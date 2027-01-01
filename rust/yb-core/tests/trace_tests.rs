// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0066 S3.11 — the event trace: one line per event, appended to
//! `YB_TRACE_FILE`, with a monotonic time, the process and a thread
//! number, and never a content, serial or reader name.  (One test in this
//! file: the variable is read once per process.)

use std::os::unix::fs::PermissionsExt;
use yb_core::trace::TRACE_FILE_ENV;
use yb_core::{PivBackend, VirtualPiv};

#[test]
fn the_trace_records_exchanges_and_nothing_that_identifies() {
    let dir = std::env::temp_dir().join(format!("yb-trace-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("trace");
    std::env::set_var(TRACE_FILE_ENV, &path);
    let fixture =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/with_key.yaml");
    let piv = VirtualPiv::from_fixture(&fixture).unwrap();
    let reader = piv.reader_name();
    let serial = piv.list_devices().unwrap()[0].serial.clone();
    piv.read_object(&reader, 0x5F_C102).ok();
    std::thread::scope(|s| {
        s.spawn(|| piv.read_object(&reader, 0x5F_C105).ok());
    });

    let text = std::fs::read_to_string(&path).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let lines: Vec<Vec<&str>> = text.lines().map(|l| l.split(' ').collect()).collect();
    assert!(lines.len() >= 3, "{text}");
    let mut last = 0u128;
    let mut threads = std::collections::BTreeSet::new();
    for l in &lines {
        let [time, pid, thread, event] = l[..] else {
            panic!("a malformed line: {l:?}");
        };
        let time: u128 = time.parse().unwrap();
        assert!(time >= last, "time went back: {text}");
        last = time;
        assert_eq!(pid, std::process::id().to_string());
        threads.insert(thread.to_owned());
        assert_eq!(event, "piv.exchange");
    }
    assert!(
        threads.len() >= 2,
        "one thread number for two threads: {text}"
    );
    assert!(!text.contains(&reader) && !text.contains(&serial), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}
