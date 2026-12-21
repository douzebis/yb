// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0054 — yb's commands on the virtual eToken (`HardwarePiv` over the
//! APDU-level model, S12): format, store, fetch, protection, the memory
//! check, the management key's resolver.

use std::sync::Arc;
use tempfile::TempDir;
use yb::cli::fetch::{run as fetch_run, FetchArgs};
use yb::cli::format::{run_legacy as format_run, FormatArgs};
use yb::cli::store::{run as store_run, StoreArgs};
use yb_core::piv::hardware::HardwarePiv;
use yb_core::piv::virtual_etoken::{VirtualETokenState, VIRTUAL_ETOKEN_READER as READER};
use yb_core::piv::PivBackend;
use yb_core::{list_blobs, store::Store, Context};

const PIN: &str = "123456";

fn etoken(state: VirtualETokenState) -> Arc<HardwarePiv> {
    Arc::new(HardwarePiv::virtual_etoken(state))
}

fn context(piv: &Arc<HardwarePiv>) -> Context {
    let mut ctx = Context::with_backend(piv.clone(), Some(PIN.to_owned()), false).unwrap();
    ctx.quiet = true;
    ctx
}

fn format(ctx: &Context, protect: bool) -> anyhow::Result<()> {
    format_run(
        ctx,
        &FormatArgs {
            generate: true,
            protect,
            ..Default::default()
        },
    )
}

fn store(ctx: &Context, name: &str, data: &[u8]) -> anyhow::Result<()> {
    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join(name);
    std::fs::write(&file, data).unwrap();
    store_run(
        ctx,
        &StoreArgs {
            files: vec![file],
            name: None,
            encrypted: true,
            unencrypted: false,
            no_compress: true,
        },
    )
}

/// Format with the eToken's defaults (slot 9D, 20 objects, the factory
/// key found with every try left), no certificate written; store a blob
/// larger than a YubiKey object; fetch it back.
#[test]
fn format_store_fetch() {
    let piv = etoken(VirtualETokenState::default());
    let ctx = context(&piv);
    format(&ctx, false).unwrap();
    let store_now = Store::from_device(READER, piv.as_ref()).unwrap();
    assert_eq!(
        (store_now.object_count, store_now.store_key_slot),
        (20, 0x9D)
    );
    assert!(
        piv.read_object(READER, 0x5F_C10B).is_err(),
        "no certificate (S11)"
    );

    let data: Vec<u8> = (0..12_000u32).map(|i| (i % 241) as u8).collect();
    store(&ctx, "vault.kdbx", &data).unwrap();
    let blobs = list_blobs(&Store::from_device(READER, piv.as_ref()).unwrap());
    assert_eq!(blobs.len(), 1);
    assert!(blobs[0].is_encrypted);

    let out = TempDir::new().unwrap();
    fetch_run(
        &ctx,
        &FetchArgs {
            patterns: vec!["vault.kdbx".to_owned()],
            stdout: false,
            output: None,
            output_dir: Some(out.path().to_path_buf()),
            extract: false,
            no_check: false,
        },
    )
    .unwrap();
    assert_eq!(std::fs::read(out.path().join("vault.kdbx")).unwrap(), data);
}

/// No key generation where the token can't: refused before any change.
#[test]
fn format_refuses_a_retired_slot() {
    let piv = etoken(VirtualETokenState::default());
    let ctx = context(&piv);
    let err = format_run(
        &ctx,
        &FormatArgs {
            generate: true,
            key_slot: Some("0x82".to_owned()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("can't generate a key in slot 0x82"),
        "{err:#}"
    );
    assert!(Store::from_device(READER, piv.as_ref()).is_err());
}

/// Invariant 0004, extended (spec 0054 S5): a store that doesn't fit the
/// token's free memory, with its margin, writes nothing.
#[test]
fn memory_check_writes_nothing() {
    let piv = etoken(VirtualETokenState::default());
    let ctx = context(&piv);
    format(&ctx, false).unwrap();
    let mut state = piv.virtual_etoken_state().unwrap();
    let free = 110_316 - 6_000;
    state.reserved = free;
    let piv = etoken(state);
    let ctx = context(&piv);
    let before = piv.virtual_etoken_state().unwrap().objects;
    let err = store(&ctx, "big", &vec![1u8; 5_000]).unwrap_err();
    assert!(format!("{err:#}").contains("not enough memory"), "{err:#}");
    assert_eq!(piv.virtual_etoken_state().unwrap().objects, before);
    // A smaller one fits.
    store(&ctx, "small", &[2u8; 1_000]).unwrap();
}

/// The factory key is tried only with every try left (spec 0054 S4,
/// invariant 0024): with 15 of 16, no try is spent and the error says why.
#[test]
fn factory_key_not_tried_without_every_try() {
    let piv = etoken(VirtualETokenState {
        management_key_tries: 15,
        ..Default::default()
    });
    let ctx = context(&piv);
    let err = format(&ctx, false).unwrap_err();
    assert!(format!("{err:#}").contains("every try left"), "{err:#}");
    assert_eq!(piv.virtual_etoken_state().unwrap().management_key_tries, 15);
}

/// `--protect` on an eToken: the random key in PRINTED, no ADMIN DATA
/// (spec 0054 S6); a new context sees it protected, from PRINTED's
/// metadata, and finds the key there with the PIN.
#[test]
fn protect_keeps_the_key_in_printed_only() {
    let piv = etoken(VirtualETokenState::default());
    let ctx = context(&piv);
    format(&ctx, true).unwrap();
    let state = piv.virtual_etoken_state().unwrap();
    assert_ne!(state.management_key, "01020304050607080102030405060708");
    assert!(state.objects.contains_key("5fc109"));
    assert!(!state.objects.contains_key("5fff00"));

    let ctx = context(&piv);
    assert_eq!(
        ctx.protection,
        yb_core::auxiliaries::ProtectionMode::Standard
    );
    assert!(!ctx.foreign_printed);
    assert_eq!(
        *ctx.management_key_for_write().unwrap(),
        state.management_key
    );
    store(&ctx, "after-protect", b"data").unwrap();
}

/// PRINTED written by another tool: yb warns, never overwrites it.
#[test]
fn foreign_printed_is_left_alone() {
    let piv = etoken(VirtualETokenState::default());
    piv.write_object(
        READER,
        0x5F_C109,
        b"a CMS's printed information",
        "01020304050607080102030405060708",
    )
    .unwrap();
    let ctx = context(&piv);
    assert!(ctx.foreign_printed);
    let err = format(&ctx, true).unwrap_err();
    assert!(format!("{err:#}").contains("PRINTED"), "{err:#}");
    assert_eq!(
        piv.virtual_etoken_state().unwrap().objects["5fc109"],
        hex::encode(b"a CMS's printed information")
    );
}

/// `yb fsck --nvm` on an eToken: the eToken's header and lines (tries,
/// default status unknown, key kept in PRINTED, no certificate), and the
/// memory the token reports.
#[test]
fn fsck_on_an_etoken() {
    let piv = etoken(VirtualETokenState::default());
    let ctx = context(&piv);
    format(&ctx, true).unwrap();
    let ctx = context(&piv);
    let mut out = Vec::new();
    let ok = yb::cli::fsck::check(
        &ctx,
        &yb::cli::fsck::FsckArgs {
            verbose: false,
            nvm: true,
            check_key: false,
            seals: false,
        },
        &mut out,
    )
    .unwrap();
    let out = String::from_utf8(out).unwrap();
    println!("{out}");
    assert!(ok, "{out}");
    assert!(
        out.starts_with("eToken Fusion VIRT0001 — firmware v4.00"),
        "{out}"
    );
    assert!(
        out.contains("5/5 tries left (whether it is the factory value is unknown)"),
        "{out}"
    );
    assert!(
        out.contains("16/16 tries left, AES-128, kept on the eToken (PRINTED)"),
        "{out}"
    );
    assert!(out.contains("slot 0x9d: EC P-256, no certificate"), "{out}");
    assert!(out.contains("eToken Fusion memory:"), "{out}");
}

/// Invariant 0023: yb never spends a PIN or PUK try to learn whether it is
/// the factory value (spec 0054 S8): building a context and running
/// `yb fsck` leave the counters full, and no factory PIN is filled in.
#[test]
fn no_try_spent_to_learn_defaults() {
    let piv = etoken(VirtualETokenState {
        pin: "24681357".to_owned(),
        puk: "a1b2c3d4".to_owned(),
        ..Default::default()
    });
    let mut ctx = Context::with_backend(piv.clone(), None, false).unwrap();
    ctx.quiet = true;
    assert_eq!(ctx.known_pin(), None, "no factory PIN filled in");
    assert!(!ctx.defaults.any());
    let mut out = Vec::new();
    yb::cli::fsck::check(
        &ctx,
        &yb::cli::fsck::FsckArgs {
            verbose: false,
            nvm: true,
            check_key: false,
            seals: false,
        },
        &mut out,
    )
    .unwrap();
    let state = piv.virtual_etoken_state().unwrap();
    assert_eq!((state.pin_tries, state.puk_tries), (5, 5));
}

// ---------------------------------------------------------------------------
// Guided format (spec 0055)
// ---------------------------------------------------------------------------

/// Answers the guided flow from a script; records what it says and asks.
struct Script {
    answers: std::collections::VecDeque<String>,
    transcript: Vec<String>,
}

impl Script {
    fn new(answers: &[&str]) -> Self {
        Self {
            answers: answers.iter().map(|a| (*a).to_owned()).collect(),
            transcript: Vec::new(),
        }
    }
    fn text(&self) -> String {
        self.transcript.join("\n")
    }
}

impl yb::cli::guided::Prompter for Script {
    fn say(&mut self, text: &str) {
        self.transcript.push(text.to_owned());
    }
    fn ask(&mut self, prompt: &str) -> anyhow::Result<String> {
        self.transcript.push(prompt.to_owned());
        self.answers
            .pop_front()
            .ok_or_else(|| anyhow::anyhow!("script exhausted at: {prompt}"))
    }
    fn ask_secret(&mut self, prompt: &str) -> anyhow::Result<String> {
        self.ask(prompt)
    }
}

/// The guided legacy format (what `yb format` runs on Windows, spec 0058
/// S3) with `answers`; the script must be used up.
fn guided(piv: &Arc<HardwarePiv>, answers: &[&str]) -> (anyhow::Result<()>, Script) {
    let mut ctx = Context::with_backend(piv.clone(), None, false).unwrap();
    ctx.quiet = true;
    let mut script = Script::new(answers);
    let outcome = yb::cli::guided::run_legacy(&mut ctx, &mut script);
    assert!(
        script.answers.is_empty(),
        "unused answers {:?}\n{}",
        script.answers,
        script.text()
    );
    (outcome, script)
}

/// A factory-fresh eToken (spec 0059 S1): the PIV PIN typed is the
/// factory one, refused and changed; the PUK is never asked nor touched;
/// Enter at the management key chooses the factory key, which must change
/// (random), kept in PRINTED.  No try is spent.
#[test]
fn guided_format_on_a_fresh_etoken() {
    let piv = etoken(VirtualETokenState::default());
    let (outcome, script) = guided(&piv, &[PIN, "", "24681357", "24681357", "", ""]);
    let text = script.text();
    outcome.unwrap_or_else(|e| panic!("{e:#}\n{text}"));
    assert!(text.contains("PIV PIN: "), "{text}");
    assert!(
        text.contains("yb requires you to change the PIV PIN."),
        "{text}"
    );
    assert!(text.contains("New PIV PIN (6 to 8 characters): "), "{text}");
    assert!(!text.contains("PUK:"), "the PUK is never asked: {text}");
    assert!(
        text.contains("Management key (Enter: factory default): "),
        "{text}"
    );
    assert!(
        text.contains("Management key: set, automatic? [s/A] "),
        "{text}"
    );
    assert!(!text.contains("Number of objects"), "{text}");

    let state = piv.virtual_etoken_state().unwrap();
    assert_eq!(
        (state.pin.as_str(), state.puk.as_str()),
        ("24681357", "12345678")
    );
    assert_eq!(
        (state.pin_tries, state.puk_tries, state.management_key_tries),
        (5, 5, 16),
        "no try spent"
    );
    assert!(
        !piv.virtual_etoken_apdus().iter().any(|a| matches!(
            a.as_slice(),
            [0x00, 0x20, _, 0x81, ..] | [0x00, 0x24, _, 0x81, ..] | [0x00, 0x2C, ..]
        )),
        "no APDU to the PUK"
    );
    assert_ne!(state.management_key, "01020304050607080102030405060708");
    assert!(state.objects.contains_key("5fc109"), "key kept in PRINTED");
    let store_now = Store::from_device(READER, piv.as_ref()).unwrap();
    assert_eq!(
        (store_now.object_count, store_now.store_key_slot),
        (20, 0x9D)
    );
}

/// Wrong answers (spec 0059 S1): a wrong PIN says the tries left and is
/// asked again; the right PIN restores the count; an own PIN asks nothing
/// more.
#[test]
fn guided_format_announces_wrong_answers() {
    let piv = etoken(VirtualETokenState {
        pin: "24681357".to_owned(),
        puk: "a1b2c3d4".to_owned(),
        ..Default::default()
    });
    let (outcome, script) = guided(&piv, &["11111111", "24681357", "", "", ""]);
    let text = script.text();
    outcome.unwrap_or_else(|e| panic!("{e:#}\n{text}"));
    assert!(text.contains("Wrong PIV PIN (4 tries left)."), "{text}");
    assert!(!text.contains("New PIV PIN"), "{text}");
    let state = piv.virtual_etoken_state().unwrap();
    assert_eq!(state.pin_tries, 5, "restored by the right PIN");
    assert_eq!(state.pin, "24681357", "an own PIN is kept");
    assert_eq!(state.puk, "a1b2c3d4", "the PUK is never touched");
}

/// Hardware (spec 0055 S11): the guided legacy format on the real test
/// eToken 433RFL61, at factory state, with the happy-path answers.  Leaves
/// PIN 24681357 and PUK a1b2c3d4; reset it afterwards with
/// `YB_PIN=24681357 YB_PUK=a1b2c3d4` and yb-core's `reset_test_token`.
#[test]
#[ignore]
fn guided_format_on_the_real_test_etoken() {
    let piv = Arc::new(HardwarePiv::new());
    let device = piv
        .list_devices()
        .unwrap()
        .into_iter()
        .find(|d| d.serial == "433RFL61")
        .expect("the test eToken 433RFL61 is not connected");
    let status = piv.credential_status(&device.reader);
    assert_eq!(
        (status.pin.tries, status.puk.tries, status.mgmt.tries),
        (Some((5, 5)), Some((5, 5)), Some((16, 16))),
        "counters not full: stopping"
    );
    // Factory state, really (the user uses this token too): no store,
    // PRINTED empty, and the factory PIN, checked for free first by the
    // empty store and PRINTED, then with one VERIFY that a wrong PIN would
    // make us stop at once.
    assert!(
        Store::from_device(&device.reader, piv.as_ref()).is_err(),
        "a store is on the token: stopping"
    );
    assert_eq!(
        piv.protection_state(&device.reader).mode,
        yb_core::auxiliaries::ProtectionMode::None,
        "PRINTED holds a key: stopping"
    );
    piv.verify_pin(&device.reader, "123456")
        .expect("not the factory PIN: stopping (one PIN try spent)");
    let mut ctx = Context::new(
        yb_core::ContextOptions {
            serial: Some("433RFL61".to_owned()),
            ..Default::default()
        },
        Box::new(|| Ok(None)),
        Box::new(|_, _| anyhow::bail!("several devices")),
        yb_core::context::OutputOptions {
            debug: false,
            quiet: false,
        },
    )
    .unwrap();
    let mut script = Script::new(&["", "24681357", "24681357", "", "a1b2c3d4", "a1b2c3d4", ""]);
    let outcome = yb::cli::guided::run_legacy(&mut ctx, &mut script);
    println!("{}", script.text());
    outcome.unwrap();
    assert!(script.answers.is_empty(), "unused answers");
    let status = piv.credential_status(&device.reader);
    println!(
        "after: PIN {:?} PUK {:?} 9B {:?}; protection {:?}",
        status.pin.tries,
        status.puk.tries,
        status.mgmt.tries,
        piv.protection_state(&device.reader)
    );
}

/// A run never spends more than two tries of a credential (spec 0055 S3):
/// after two wrong PINs the flow stops, nothing changed; on the last try,
/// Enter stops.
#[test]
fn guided_format_stops_after_two_wrong_answers() {
    let piv = etoken(VirtualETokenState {
        pin: "24681357".to_owned(),
        ..Default::default()
    });
    let (outcome, script) = guided(&piv, &["11111111", "22222222"]);
    let text = script.text();
    assert!(
        outcome
            .as_ref()
            .is_err_and(|e| e.downcast_ref::<yb::cli::guided::Cancelled>().is_some()),
        "{text}"
    );
    assert!(
        text.contains("Stopping before another PIV PIN try (3 tries left)"),
        "{text}"
    );
    assert_eq!(piv.virtual_etoken_state().unwrap().pin_tries, 3);

    // One try left: Enter stops.
    let piv = etoken(VirtualETokenState {
        pin: "24681357".to_owned(),
        pin_tries: 1,
        ..Default::default()
    });
    let (outcome, script) = guided(&piv, &[""]);
    let text = script.text();
    assert!(outcome.is_err(), "{text}");
    assert!(text.contains("Last try: a wrong PIN blocks it"), "{text}");
    assert_eq!(
        piv.virtual_etoken_state().unwrap().pin_tries,
        1,
        "no try spent"
    );
}

/// Spec 0060 S6: a deactivated management key is reported by `yb fsck`,
/// and the guided format stops with the same words before any
/// authentication.
#[test]
fn a_deactivated_management_key_is_reported() {
    let piv = etoken(VirtualETokenState {
        management_key_state: 0x04,
        ..Default::default()
    });
    let mut ctx = Context::with_backend(piv.clone(), None, false).unwrap();
    ctx.quiet = true;
    let mut out = Vec::new();
    yb::cli::fsck::check(
        &ctx,
        &yb::cli::fsck::FsckArgs {
            verbose: false,
            nvm: false,
            check_key: false,
            seals: false,
        },
        &mut out,
    )
    .unwrap();
    let report = String::from_utf8(out).unwrap();
    assert!(
        report.contains(
            "Management key   ERROR: deactivated (unusable): only the issuer can reinitialize it"
        ),
        "{report}"
    );

    let (outcome, script) = guided(&piv, &[]);
    let err = outcome.unwrap_err();
    let text = yb_core::errors::render(&err, &Default::default());
    assert!(
        text.contains("deactivated (unusable): only the issuer can reinitialize it"),
        "{text}\n{}",
        script.text()
    );
    assert!(
        !piv.virtual_etoken_apdus()
            .iter()
            .any(|a| a.starts_with(&[0x00, 0x87])),
        "no authentication attempted"
    );

    // A command that needs the key stops the same way.
    let ctx = context(&piv);
    let err = format(&ctx, false).unwrap_err();
    assert!(
        format!("{err:#}").contains("deactivated (unusable)"),
        "{err:#}"
    );
    assert_eq!(piv.virtual_etoken_state().unwrap().management_key_tries, 16);
}
