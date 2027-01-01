// SPDX-FileCopyrightText: 2026, 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0054 — yb's eToken code (`HardwarePiv`, `PcscSession`) against the
//! virtual eToken (S12, S13.7): the APDU-level model of the stock token.

use yb_core::piv::hardware::HardwarePiv;
use yb_core::piv::virtual_etoken::{VirtualETokenState, VIRTUAL_ETOKEN_READER};
use yb_core::piv::{DeviceFamily, PivBackend};

const KEY: &str = "01020304050607080102030405060708";
const PIN: &str = "123456";
const READER: &str = VIRTUAL_ETOKEN_READER;

fn token() -> HardwarePiv {
    HardwarePiv::virtual_etoken(VirtualETokenState::default())
}

#[test]
fn discovery() {
    let piv = token();
    let devices = piv.list_devices().unwrap();
    assert_eq!(devices.len(), 1);
    let d = &devices[0];
    assert_eq!(d.family, DeviceFamily::ETokenFusion);
    assert_eq!(d.serial, "VIRT0001");
    assert_eq!(d.version, "v4.00");
    assert_eq!(d.usb_serial.as_deref(), Some("VIRTUAL00001 0"));
    assert_eq!(
        d.label.as_deref(),
        Some("eToken Fusion NFC PIV (FUSANPIV40F21)")
    );
    let status = piv.credential_status(READER);
    assert_eq!(status.pin.tries, Some((5, 5)));
    assert_eq!(status.mgmt.tries, Some((16, 16)));
    assert_eq!(status.pin.is_default, None);
    let free = piv.memory(READER).unwrap().unwrap().free;
    assert!(free < 110_316 && free > 110_000, "{free}");
}

#[test]
fn objects_keys_and_crypto() {
    use p256::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
    let piv = token();
    const OBJ: u32 = 0x5F_FF20;
    // Absent before, as on a YubiKey (6A80 mapped to 6A82).
    assert_eq!(piv.object_size(READER, OBJ).unwrap(), None);
    let big: Vec<u8> = (0..32_763).map(|i| (i % 253) as u8).collect();
    piv.write_object(READER, OBJ, &big, KEY).unwrap();
    assert_eq!(piv.read_object(READER, OBJ).unwrap(), big);
    // Beyond the memory budget: 6A84, and the object is left empty.
    for id in [0x5F_FF21, 0x5F_FF22] {
        piv.write_object(READER, id, &big, KEY).unwrap();
    }
    assert!(piv.write_object(READER, 0x5F_FF23, &big, KEY).is_err());
    assert_eq!(piv.object_size(READER, 0x5F_FF23).unwrap(), None);

    let point = piv.generate_key(READER, 0x9D, Some(KEY)).unwrap();
    let public = piv.read_public_key(READER, 0x9D).unwrap();
    assert_eq!(p256::PublicKey::from_sec1_bytes(&point).unwrap(), public);
    let digest: [u8; 32] = rand::random();
    let raw = piv.ecdsa_sign(READER, 0x9D, &digest, Some(PIN)).unwrap();
    VerifyingKey::from(&public)
        .verify_prehash(&digest, &Signature::from_slice(&raw).unwrap())
        .unwrap();
    // No generation in retired slots: refused before any APDU.
    assert!(piv.generate_key(READER, 0x82, Some(KEY)).is_err());
}

#[test]
fn the_guard_spends_no_try() {
    let piv = HardwarePiv::virtual_etoken(VirtualETokenState {
        management_key_tries: 3,
        ..Default::default()
    });
    let err = piv.authenticate_management_key(READER, KEY).unwrap_err();
    assert!(format!("{err:#}").contains("only 3 tries left"), "{err:#}");
    assert_eq!(piv.virtual_etoken_state().unwrap().management_key_tries, 3);
    yb_core::piv::family::etoken::set_allow_low_management_key_attempts(true);
    let allowed = piv.authenticate_management_key(READER, KEY);
    yb_core::piv::family::etoken::set_allow_low_management_key_attempts(false);
    allowed.unwrap();
    // A success restores the counter.
    assert_eq!(piv.virtual_etoken_state().unwrap().management_key_tries, 16);
}

#[test]
fn a_wrong_key_costs_one_try_and_says_so() {
    let piv = token();
    let err = piv
        .authenticate_management_key(READER, "00112233445566778899aabbccddeeff")
        .unwrap_err();
    assert!(format!("{err:#}").contains("15/16 tries left"), "{err:#}");
    assert_eq!(piv.virtual_etoken_state().unwrap().management_key_tries, 15);
}

#[test]
fn management_key_change() {
    let piv = token();
    let new = "00112233445566778899aabbccddeeff";
    piv.set_management_key(READER, KEY, new, yb_core::MgmtAlgo::Aes128)
        .unwrap();
    piv.authenticate_management_key(READER, new).unwrap();
    assert!(piv.authenticate_management_key(READER, KEY).is_err());
    // Another algorithm is refused before anything is sent.
    assert!(piv
        .set_management_key(READER, new, &"11".repeat(24), yb_core::MgmtAlgo::Aes192)
        .is_err());
}

fn credentials(key: &str, puk: &str) -> yb_core::piv::ResetCredentials {
    yb_core::piv::ResetCredentials {
        management_key: Some(yb_core::Zeroizing::new(key.to_owned())),
        puk: Some(yb_core::Zeroizing::new(puk.to_owned())),
    }
}

/// Invariant 0022: a reset leaves no private key, 9E included, and never
/// blocks the PIN or the PUK (spec 0054 S7).  Standard objects but the
/// CHUID, yb's objects and PRINTED are cleared; vendor objects stay; PIN,
/// PUK and management key are back to their defaults.
#[test]
fn reset_leaves_no_private_key() {
    let piv = token();
    let key = "00112233445566778899aabbccddeeff";
    piv.set_management_key(READER, KEY, key, yb_core::MgmtAlgo::Aes128)
        .unwrap();
    piv.change_reference(READER, yb_core::PinRef::Pin, PIN, "24681357")
        .unwrap();
    piv.change_reference(READER, yb_core::PinRef::Puk, "12345678", "a1b2c3d4")
        .unwrap();
    for slot in [0x9A, 0x9C, 0x9D] {
        piv.generate_key(READER, slot, Some(key)).unwrap();
    }
    // A 9E key (imported elsewhere: SAC's reset misses it).
    let mut state = piv.virtual_etoken_state().unwrap();
    state
        .keys
        .insert("ff900e".to_owned(), hex::encode([7u8; 32]));
    let piv = HardwarePiv::virtual_etoken(state);
    for (id, data) in [
        (0x5F_C102, b"chuid".as_slice()),
        (0x5F_C10B, b"cert"),
        (0x5F_FF20, b"yb object"),
        (0x5F_C109, b"printed"),
        (0x5F_FF40, b"vendor"),
    ] {
        piv.write_object(READER, id, data, key).unwrap();
    }

    piv.reset_piv(READER, &credentials(key, "a1b2c3d4"))
        .unwrap();

    let state = piv.virtual_etoken_state().unwrap();
    assert!(state.keys.is_empty(), "keys left: {:?}", state.keys);
    for slot in [0x9A, 0x9C, 0x9D, 0x9E] {
        assert!(piv.read_public_key(READER, slot).is_err());
    }
    for (id, kept) in [
        (0x5F_C102, true),
        (0x5F_C10B, false),
        (0x5F_FF20, false),
        (0x5F_C109, false),
        (0x5F_FF40, true),
        (0x5F_FF13, true),
    ] {
        assert_eq!(
            state.objects.contains_key(&format!("{id:06x}")),
            kept,
            "object {id:06X}"
        );
    }
    assert_eq!((state.pin.as_str(), state.pin_tries), ("123456", 5));
    assert_eq!((state.puk.as_str(), state.puk_tries), ("12345678", 5));
    assert_eq!(state.management_key, KEY);
    assert_eq!(state.management_key_tries, 16);
}

/// A wrong PUK costs one try and resets nothing; without credentials,
/// nothing is sent; the YubiKey's RESET command is refused.
#[test]
fn reset_checks_the_puk_first() {
    let piv = token();
    piv.write_object(READER, 0x5F_FF20, b"kept", KEY).unwrap();
    let err = piv
        .reset_piv(READER, &credentials(KEY, "87654321"))
        .unwrap_err();
    assert!(format!("{err:#}").contains("4 tries left"), "{err:#}");
    let state = piv.virtual_etoken_state().unwrap();
    assert_eq!(state.puk_tries, 4);
    assert_eq!(state.pin_tries, 5);
    assert!(state.objects.contains_key("5fff20"));
    assert!(piv
        .reset_piv(READER, &yb_core::piv::ResetCredentials::default())
        .is_err());
    assert!(piv.reset_blocked_piv(READER).is_err());
    assert_eq!(piv.virtual_etoken_state().unwrap().pin_tries, 5);
}

/// A new PIN or PUK outside the token's policy is refused before it is
/// sent: no try spent (spec 0054 S8).
#[test]
fn pin_policy_is_checked_before_sending() {
    let piv = token();
    let err = piv
        .change_reference(READER, yb_core::PinRef::Pin, "999999", "abcdef")
        .unwrap_err();
    assert!(format!("{err:#}").contains("digits only"), "{err:#}");
    let err = piv
        .change_reference(READER, yb_core::PinRef::Puk, "12345678", "1234567")
        .unwrap_err();
    assert!(format!("{err:#}").contains("exactly 8"), "{err:#}");
    let state = piv.virtual_etoken_state().unwrap();
    assert_eq!((state.pin_tries, state.puk_tries), (5, 5));
}

/// yb's store on the eToken's layout (`5FFF20`–`5FFF33`, objects up to
/// 32,763 bytes): format, a blob larger than a YubiKey object, signed and
/// encrypted for the key in 9D (read from its container, no certificate),
/// fetched back with the PIN; the context sees an eToken.
#[test]
fn store_on_the_etoken_layout() {
    use yb_core::orchestrator::{
        fetch_blob, list_blobs, store_blob, Compression, Encryption, StoreOptions,
    };
    use yb_core::store::Store;
    let piv = std::sync::Arc::new(token());
    let ctx = yb_core::Context::with_backend(piv.clone(), Some(PIN.to_owned()), false).unwrap();
    assert_eq!(ctx.family(), DeviceFamily::ETokenFusion);
    assert_eq!(ctx.serial(), "VIRT0001");
    // Unknown default status is not default (spec 0054 S8).
    assert!(!ctx.defaults.any());

    piv.generate_key(READER, 0x9D, Some(KEY)).unwrap();
    assert_eq!(
        ctx.check_slot_key(0x9D).unwrap(),
        yb_core::context::SlotKeyCheck::Match
    );
    assert_eq!(
        ctx.check_slot_key(0x9C).unwrap(),
        yb_core::context::SlotKeyCheck::NoKey
    );
    // A store yb can't find yet: "no store", not a card error.
    let Err(err) = Store::from_device(READER, piv.as_ref()) else {
        panic!("a store on a fresh token");
    };
    assert!(format!("{err:#}").contains("no store"), "{err:#}");

    let mut store = Store::format(READER, piv.as_ref(), 20, 0x9D, KEY).unwrap();
    assert!(Store::format(READER, piv.as_ref(), 21, 0x9D, KEY).is_err());
    let public = ctx.get_public_key(0x9D).unwrap();
    let payload: Vec<u8> = (0..20_000u32).map(|i| (i * 31 % 256) as u8).collect();
    assert!(store_blob(
        &mut store,
        piv.as_ref(),
        "big",
        &payload,
        StoreOptions {
            encryption: Encryption::Encrypted(&public),
            compression: Compression::None,
        },
        KEY,
        Some(PIN),
    )
    .unwrap());
    // 20,000 bytes fit one eToken object (a YubiKey needs seven).
    let store = Store::from_device(READER, piv.as_ref()).unwrap();
    assert_eq!(store.layout.base, 0x5F_FF20);
    assert_eq!(list_blobs(&store).len(), 1);
    assert_eq!(store.objects.iter().filter(|o| !o.is_empty()).count(), 1);
    let fetched = fetch_blob(&store, piv.as_ref(), READER, "big", Some(PIN), false)
        .unwrap()
        .unwrap();
    assert_eq!(fetched, payload);
}

/// An object keeps its largest allocation until it is deleted (measured
/// on the token): yb deletes an emptied object before writing its sentinel,
/// so a removed blob's memory comes back (spec 0054, "Memory after
/// rewrites").
#[test]
fn a_removed_blob_gives_its_memory_back() {
    use yb_core::orchestrator::{store_blob, Compression, Encryption, StoreOptions};
    use yb_core::store::Store;
    let piv = token();
    piv.generate_key(READER, 0x9D, Some(KEY)).unwrap();
    let mut store = Store::format(READER, &piv, 20, 0x9D, KEY).unwrap();
    let free = || piv.memory(READER).unwrap().unwrap().free;
    // A first, small blob takes object 0, which is never deleted (its
    // absence would hide the store).
    assert!(store_blob(
        &mut store,
        &piv,
        "small",
        b"in object 0",
        StoreOptions {
            encryption: Encryption::None,
            compression: Compression::None,
        },
        KEY,
        Some(PIN),
    )
    .unwrap());
    let formatted = free();
    assert!(store_blob(
        &mut store,
        &piv,
        "big",
        &vec![7u8; 30_000],
        StoreOptions {
            encryption: Encryption::None,
            compression: Compression::None,
        },
        KEY,
        Some(PIN),
    )
    .unwrap());
    assert!(free() < formatted - 29_000);
    let mut store = Store::from_device(READER, &piv).unwrap();
    assert!(yb_core::orchestrator::remove_blob(&mut store, &piv, "big", KEY).unwrap());
    assert_eq!(free(), formatted);
}

// ---------------------------------------------------------------------------
// Spec 0060 S6: an eToken keeps its management key's algorithm and length
// ---------------------------------------------------------------------------

/// The PUT DATA APDUs of the management key (`FF840B`) the token received.
fn key_writes(piv: &HardwarePiv) -> usize {
    piv.virtual_etoken_apdus()
        .iter()
        .filter(|a| {
            a.len() > 10
                && a[..4] == [0x00, 0xDB, 0x3F, 0xFF]
                && a[5..10] == [0x5C, 0x03, 0xFF, 0x84, 0x0B]
        })
        .count()
}

/// yb never writes a management key of another algorithm or length on an
/// eToken, whatever asks it: refused before any authentication or write.
#[test]
fn yb_never_writes_another_algorithm() {
    use yb_core::auxiliaries::{enable_pin_protected_management_key, KeySwitch};
    use yb_core::piv::MgmtAlgo;
    let piv = token();
    let aes192 = "a1".repeat(24);
    let aes256 = "b2".repeat(32);
    for (key, algo) in [
        (aes192.as_str(), MgmtAlgo::Aes192),
        (aes256.as_str(), MgmtAlgo::Aes256),
        (aes192.as_str(), MgmtAlgo::Tdes),
    ] {
        let err = piv.set_management_key(READER, KEY, key, algo).unwrap_err();
        assert!(
            format!("{err:#}").contains("keeps its management key's algorithm"),
            "{err:#}"
        );
        let err = enable_pin_protected_management_key(
            READER,
            &piv,
            &KeySwitch {
                old_key: KEY,
                old_key_in_printed: false,
                new_key: key,
                algo,
                clearing_legacy_flag: false,
            },
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("keeps its management key's algorithm"),
            "{err:#}"
        );
    }
    // The token's own algorithm and length: written.
    assert!(piv
        .set_management_key(READER, KEY, &"c3".repeat(16), MgmtAlgo::Aes128)
        .is_ok());
    let state = piv.virtual_etoken_state().unwrap();
    assert_eq!(state.management_key_state, 0x05, "never deactivated");
    assert_eq!(state.management_key_tries, 16);
    assert_eq!(key_writes(&piv), 1, "only the AES-128 key was written");
    assert!(
        piv.read_object(READER, 0x5F_C109).is_err(),
        "PRINTED never written by the refused switches"
    );
}

/// A token personalized with an AES-256 management key (spec 0060 S6):
/// yb uses it, and writes only AES-256 keys.
#[test]
fn an_aes256_token_keeps_aes256() {
    use yb_core::piv::MgmtAlgo;
    let key256 = "d4".repeat(32);
    let piv = HardwarePiv::virtual_etoken(VirtualETokenState {
        management_key: key256.clone(),
        management_key_alg: 0x0C,
        ..Default::default()
    });
    assert_eq!(
        piv.management_key_algorithm(READER).unwrap(),
        MgmtAlgo::Aes256
    );
    piv.authenticate_management_key(READER, &key256).unwrap();
    assert!(piv
        .set_management_key(READER, &key256, &"e5".repeat(16), MgmtAlgo::Aes128)
        .is_err());
    piv.set_management_key(READER, &key256, &"e5".repeat(32), MgmtAlgo::Aes256)
        .unwrap();
    assert_eq!(
        piv.virtual_etoken_state().unwrap().management_key_state,
        0x05
    );
}

/// A deactivated key (spec 0060 S6) is reported and never tried.
#[test]
fn a_deactivated_key_is_detected_and_not_tried() {
    let piv = HardwarePiv::virtual_etoken(VirtualETokenState {
        management_key_state: 0x04,
        ..Default::default()
    });
    assert!(piv.management_key_deactivated(READER));
    let err = piv.authenticate_management_key(READER, KEY).unwrap_err();
    assert!(
        format!("{err:#}").contains("deactivated (unusable): only the issuer can reinitialize it"),
        "{err:#}"
    );
    let tries = piv
        .virtual_etoken_apdus()
        .iter()
        .filter(|a| a.starts_with(&[0x00, 0x87]))
        .count();
    assert_eq!(tries, 0, "no authentication attempted");
    assert!(!token().management_key_deactivated(READER));
}

/// Whether a reader saw two objects from different writes, on seed `seed`
/// of the fuzzer's scheduler: a writer replaces both under the card lock,
/// a reader reads both under it.
fn a_torn_read(seed: u64, locking: bool) -> bool {
    use yb_core::test_utils::fuzz::Scheduler;
    const A: u32 = 0x5F_FF20;
    const B: u32 = 0x5F_FF21;
    let piv = token();
    piv.write_object(READER, A, b"0", KEY).unwrap();
    piv.write_object(READER, B, b"0", KEY).unwrap();
    let sched = Scheduler::new(seed, 2, 0.0, locking);
    piv.set_scheduler(sched.clone());
    std::thread::scope(|scope| {
        let (piv, sched) = (&piv, &*sched);
        let writer = scope.spawn(move || {
            sched.run_client(0, || {
                for v in 1..=4u8 {
                    let _lock = piv.exclusive(READER).unwrap();
                    piv.write_object(READER, A, &[b'0' + v], KEY).unwrap();
                    piv.write_object(READER, B, &[b'0' + v], KEY).unwrap();
                }
            })
        });
        let reader = scope.spawn(move || {
            sched.run_client(1, || {
                (0..6).any(|_| {
                    let _lock = piv.exclusive(READER).unwrap();
                    let a = piv.read_object(READER, A).unwrap();
                    let b = piv.read_object(READER, B).unwrap();
                    a != b
                })
            })
        });
        sched.release(2);
        writer.join().unwrap();
        reader.join().unwrap()
    })
}

/// Spec 0066 S3.11: the virtual eToken has a card lock, held by each
/// connection as PC/SC's transaction is, and the fuzzer's scheduler
/// orders its clients at each command.  Without the lock, some seed tears
/// a read: the test can fail.
#[test]
fn the_virtual_etoken_s_card_lock_orders_its_clients() {
    for seed in 0..30 {
        assert!(!a_torn_read(seed, true), "seed {seed}: a torn read");
    }
    let torn = (0..30).filter(|&seed| a_torn_read(seed, false)).count();
    assert!(torn > 0, "without the lock, no read was torn");
}
