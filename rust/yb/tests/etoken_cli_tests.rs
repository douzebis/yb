// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0054 — yb's commands on the virtual eToken (`HardwarePiv` over the
//! APDU-level model, S12): format, store, fetch, protection, the memory
//! check, the management key's resolver.

use std::sync::Arc;
use tempfile::TempDir;
use yb::cli::fetch::{run as fetch_run, FetchArgs};
use yb::cli::format::{run as format_run, FormatArgs};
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
