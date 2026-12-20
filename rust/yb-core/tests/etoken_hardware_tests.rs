// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0054 — yb on a real Thales eToken Fusion.  Ignored by default; run
//! by hand with the designated test token plugged in (S12):
//!
//! ```text
//! cargo test -p yb-core --test etoken_hardware_tests -- --ignored --nocapture --test-threads 1
//! ```
//!
//! Tests that change the token refuse any eToken but the test token,
//! serial `433RFL61` (USB serial `130017000BH0S 37K`).  Read-only tests
//! run on every connected eToken.

use yb_core::piv::hardware::HardwarePiv;
use yb_core::piv::{DeviceFamily, PivBackend};

/// The designated test token (S12).
const TEST_TOKEN: &str = "433RFL61";
const DEFAULT_KEY: &str = "01020304050607080102030405060708";
const DEFAULT_PIN: &str = "123456";

/// The test token's reader, after checking its serial and that its
/// counters are full: a test that changes the token runs on it only.
fn test_token(piv: &HardwarePiv) -> String {
    let devices = piv.list_devices().unwrap();
    let d = devices
        .iter()
        .find(|d| d.family == DeviceFamily::ETokenFusion && d.serial == TEST_TOKEN)
        .unwrap_or_else(|| panic!("the test token {TEST_TOKEN} is not connected"));
    let status = piv.credential_status(&d.reader);
    assert_eq!(
        status.mgmt.tries,
        Some((16, 16)),
        "9B tries not full: stopping"
    );
    assert_eq!(
        status.pin.tries,
        Some((5, 5)),
        "PIN tries not full: stopping"
    );
    d.reader.clone()
}

/// Read-only: discovery finds each eToken, with its family, printed serial,
/// version, label and USB serial; its free memory and tries are readable
/// without spending one.
#[test]
#[ignore]
fn discovery() {
    let piv = HardwarePiv::new();
    let devices = piv.list_devices().unwrap();
    let etokens: Vec<_> = devices
        .iter()
        .filter(|d| d.family == DeviceFamily::ETokenFusion)
        .collect();
    assert!(!etokens.is_empty(), "no eToken Fusion connected");
    for d in etokens {
        println!(
            "{}: serial {} (USB {:?}), {}, label {:?}",
            d.reader,
            d.serial,
            d.usb_serial,
            d.model(),
            d.label
        );
        assert_eq!(piv.family(&d.reader), DeviceFamily::ETokenFusion);
        assert_eq!(d.version, "v4.00");
        let memory = piv.memory(&d.reader).unwrap().unwrap();
        let status = piv.credential_status(&d.reader);
        println!(
            "  free memory {} bytes; tries PIN {:?}, PUK {:?}, 9B {:?}",
            memory.free, status.pin.tries, status.puk.tries, status.mgmt.tries
        );
        assert_eq!(status.pin.is_default, None);
        assert!(status.mgmt.tries.is_some());
        assert_eq!(
            piv.management_key_algorithm(&d.reader).unwrap(),
            yb_core::MgmtAlgo::Aes128
        );
    }
}

/// Read-only diagnostic: what each reader answers.
#[test]
#[ignore]
fn diagnose() {
    let piv = HardwarePiv::new();
    for reader in piv.list_readers().unwrap() {
        println!("{reader}");
        println!(
            "  GET DATA 5FFF13: {:?}",
            piv.read_object(&reader, 0x5F_FF13)
                .map(|v| String::from_utf8_lossy(&v).into_owned())
        );
        println!("  family: {:?}", piv.family(&reader));
        println!(
            "  GET DATA 5FFF12: {:02X?}",
            piv.read_object(&reader, 0x5F_FF12)
        );
    }
}

/// Changes the test token, then restores it: management key (challenge
/// flow), objects up to 32,763 bytes (chained PUT DATA), an empty object
/// read as absent, key generation in 9D with the curve parameters, the
/// public key read back from the container, ECDH and ECDSA, key deletion.
#[test]
#[ignore]
fn piv_round_trip() {
    use p256::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
    let piv = HardwarePiv::new();
    let reader = test_token(&piv);
    const OBJ: u32 = 0x5F_FF20;

    piv.authenticate_management_key(&reader, DEFAULT_KEY)
        .unwrap();
    for size in [600usize, 32_763] {
        let data: Vec<u8> = (0..size).map(|i| (i * 7 % 251) as u8).collect();
        piv.write_object(&reader, OBJ, &data, DEFAULT_KEY).unwrap();
        assert_eq!(piv.read_object(&reader, OBJ).unwrap(), data, "size {size}");
        assert_eq!(piv.object_size(&reader, OBJ).unwrap(), Some(size));
        println!("object of {size} bytes: written and read back");
    }
    piv.write_object(&reader, OBJ, &[], DEFAULT_KEY).unwrap();
    let err = piv.read_object(&reader, OBJ).unwrap_err();
    assert!(matches!(
        err.downcast_ref::<yb_core::errors::CardError>(),
        Some(yb_core::errors::CardError::Status { sw: 0x6A82, .. })
    ));
    assert_eq!(piv.object_size(&reader, OBJ).unwrap(), None);
    println!("cleared object reads as absent");

    let point = piv.generate_key(&reader, 0x9D, Some(DEFAULT_KEY)).unwrap();
    let public = piv.read_public_key(&reader, 0x9D).unwrap();
    assert_eq!(
        p256::PublicKey::from_sec1_bytes(&point).unwrap(),
        public,
        "the container's public key is the generated one"
    );
    println!("9D: key generated, public key read back");

    let peer = p256::SecretKey::random(&mut rand::thread_rng());
    let peer_point = {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        peer.public_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec()
    };
    let shared = piv
        .ecdh(&reader, 0x9D, &peer_point, Some(DEFAULT_PIN))
        .unwrap();
    let local = p256::ecdh::diffie_hellman(peer.to_nonzero_scalar(), public.as_affine());
    assert_eq!(shared.as_slice(), local.raw_secret_bytes().as_slice());
    let digest: [u8; 32] = rand::random();
    let raw = piv
        .ecdsa_sign(&reader, 0x9D, &digest, Some(DEFAULT_PIN))
        .unwrap();
    VerifyingKey::from(&public)
        .verify_prehash(&digest, &Signature::from_slice(&raw).unwrap())
        .unwrap();
    println!("9D: ECDH and ECDSA check out");

    // Clean up on one held connection: authenticate, delete the key.
    {
        let _lock = piv.exclusive(&reader).unwrap();
        piv.authenticate_management_key(&reader, DEFAULT_KEY)
            .unwrap();
        for tag in [0x48u8, 0x49] {
            piv.send_apdu(
                &reader,
                &[
                    0x00, 0xDB, 0x3F, 0xFF, 0x08, 0x5C, 0x03, 0xFF, 0x90, 0x0D, 0x7F, tag, 0x00,
                ],
            )
            .unwrap();
        }
    }
    assert!(piv.read_public_key(&reader, 0x9D).is_err());
    let status = piv.credential_status(&reader);
    assert_eq!(status.mgmt.tries, Some((16, 16)));
    assert_eq!(status.pin.tries, Some((5, 5)));
    println!("cleaned up: 9D empty, counters full");
}

/// One-off measurements of spec 0054 S13.8 step 2, recorded in the spec:
/// an object's content after a PUT DATA refused with `6A84`, after a
/// chained PUT DATA cut after its first chunk, and the PIN-refusal reason
/// (`81 26`).  Changes the test token, then restores it.
#[test]
#[ignore]
fn measurements() {
    let piv = HardwarePiv::new();
    let reader = test_token(&piv);
    let free = |piv: &HardwarePiv| piv.memory(&reader).unwrap().unwrap().free;
    println!("free memory before: {}", free(&piv));

    // 1. A write refused for lack of memory.
    let old = b"old content".to_vec();
    piv.write_object(&reader, 0x5F_FF23, &old, DEFAULT_KEY)
        .unwrap();
    let big = vec![0xA5u8; 32_763];
    for id in [0x5F_FF20, 0x5F_FF21, 0x5F_FF22] {
        piv.write_object(&reader, id, &big, DEFAULT_KEY).unwrap();
    }
    println!("free memory with 3 full objects: {}", free(&piv));
    let refused = piv.write_object(&reader, 0x5F_FF23, &big, DEFAULT_KEY);
    println!(
        "4th full write: {:?}",
        refused.as_ref().map_err(|e| format!("{e:#}"))
    );
    let after = piv.read_object(&reader, 0x5F_FF23);
    println!(
        "  5FFF23 after the refused write: {}",
        match &after {
            Ok(d) if *d == old => "the old content".to_owned(),
            Ok(d) => format!("{} other bytes", d.len()),
            Err(e) => format!("error: {e:#}"),
        }
    );
    for id in [0x5F_FF20, 0x5F_FF21, 0x5F_FF22, 0x5F_FF23] {
        piv.write_object(&reader, id, &[], DEFAULT_KEY).unwrap();
    }
    println!("free memory after clearing: {}", free(&piv));

    // 2. A chained write cut after its first chunk (the card reset).
    piv.write_object(&reader, 0x5F_FF24, &old, DEFAULT_KEY)
        .unwrap();
    {
        let _lock = piv.exclusive(&reader).unwrap();
        piv.authenticate_management_key(&reader, DEFAULT_KEY)
            .unwrap();
        // 5C 03 5F FF 24 53 82 07 D0 <2000 bytes>: first 255 bytes, CLA 10.
        let mut field = vec![0x5C, 0x03, 0x5F, 0xFF, 0x24, 0x53, 0x82, 0x07, 0xD0];
        field.extend(vec![0x5Au8; 2000]);
        let mut apdu = vec![0x10, 0xDB, 0x3F, 0xFF, 0xFF];
        apdu.extend_from_slice(&field[..255]);
        println!(
            "first chunk: {:?}",
            piv.send_apdu(&reader, &apdu)
                .map(|_| ())
                .map_err(|e| format!("{e:#}"))
        );
    } // closing the held connection resets the card
    let after = piv.read_object(&reader, 0x5F_FF24);
    println!(
        "  5FFF24 after the cut write: {}",
        match &after {
            Ok(d) if *d == old => "the old content".to_owned(),
            Ok(d) => format!("{} other bytes", d.len()),
            Err(e) => format!("error: {e:#}"),
        }
    );
    piv.write_object(&reader, 0x5F_FF24, &[], DEFAULT_KEY)
        .unwrap();

    // 3. Why a new PIN was refused: digits only on this token.
    let refused = piv.change_reference(&reader, yb_core::PinRef::Pin, DEFAULT_PIN, "abcdef");
    println!(
        "PIN change to letters: {:?}",
        refused.as_ref().map_err(|e| format!("{e:#}"))
    );
    println!(
        "  PIN tries after: {:?}",
        piv.credential_status(&reader).pin.tries
    );
    let reason = piv.send_apdu(&reader, &[0x81, 0x26, 0x00, 0x00, 0x00]);
    println!("  81 26 (needs the admin applet selected): {reason:02X?}");
    {
        let _lock = piv.exclusive(&reader).unwrap();
        piv.send_apdu(
            &reader,
            &[
                0x01, 0xA4, 0x04, 0x00, 0x0B, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00,
                0x02, 0x00,
            ],
        )
        .unwrap();
        let reason = piv.send_apdu(&reader, &[0x81, 0x26, 0x00, 0x00, 0x00]);
        println!("  81 26 after selecting the admin applet: {reason:02X?}");
    }
    // A correct VERIFY restores a spent try.
    piv.verify_pin(&reader, DEFAULT_PIN).unwrap();
    let status = piv.credential_status(&reader);
    println!(
        "tries now: PIN {:?}, 9B {:?}; free memory {}",
        status.pin.tries,
        status.mgmt.tries,
        free(&piv)
    );
    assert_eq!(status.pin.tries, Some((5, 5)));
}

/// Read-only: each eToken's FIDO2 side, paired by USB serial (spec 0054
/// S3), without a touch or a PIN.
#[test]
#[ignore]
#[cfg(target_os = "linux")]
fn fido2_pairing() {
    let piv = HardwarePiv::new();
    let etokens: Vec<_> = piv
        .list_devices()
        .unwrap()
        .into_iter()
        .filter(|d| d.family == DeviceFamily::ETokenFusion)
        .collect();
    assert!(!etokens.is_empty(), "no eToken Fusion connected");
    for d in &etokens {
        let dev = yb_core::fido2::pairing::open_paired_without_touch(d, etokens.len())
            .unwrap()
            .expect("paired without a touch");
        println!(
            "{} (USB {:?}): FIDO2 paired; PIN set: {}",
            d.serial,
            d.usb_serial,
            dev.has_pin()
        );
    }
}

/// Resets the test token (spec 0054 S7, invariant 0022), from whatever yb
/// left on it: the management key from PRINTED (with the default PIN, or
/// `YB_PIN`), else the factory key; the PUK from `YB_PUK`, else the
/// factory PUK.  Afterwards every PIV key slot is empty, yb's objects and
/// PRINTED are cleared, the counters are full and the factory key works.
#[test]
#[ignore]
fn reset_test_token() {
    let piv = HardwarePiv::new();
    let devices = piv.list_devices().unwrap();
    let reader = devices
        .iter()
        .find(|d| d.serial == TEST_TOKEN)
        .expect("the test token is not connected")
        .reader
        .clone();
    let pin = std::env::var("YB_PIN").unwrap_or_else(|_| DEFAULT_PIN.to_owned());
    let puk = std::env::var("YB_PUK").unwrap_or_else(|_| "12345678".to_owned());
    let key = yb_core::auxiliaries::read_printed_keys(&reader, &piv, &pin)
        .ok()
        .and_then(|k| k.current)
        .map(|k| k.to_string())
        .unwrap_or_else(|| DEFAULT_KEY.to_owned());
    piv.reset_piv(
        &reader,
        &yb_core::piv::ResetCredentials {
            management_key: Some(yb_core::Zeroizing::new(key)),
            puk: Some(yb_core::Zeroizing::new(puk)),
        },
    )
    .unwrap();
    for slot in [0x9A, 0x9C, 0x9D, 0x9E] {
        assert!(
            piv.read_public_key(&reader, slot).is_err(),
            "slot {slot:02x}"
        );
    }
    for id in 0x5F_FF20..=0x5F_FF33 {
        assert_eq!(piv.object_size(&reader, id).unwrap(), None, "{id:06X}");
    }
    assert_eq!(
        piv.protection_state(&reader).mode,
        yb_core::auxiliaries::ProtectionMode::None
    );
    piv.authenticate_management_key(&reader, DEFAULT_KEY)
        .unwrap();
    piv.verify_pin(&reader, DEFAULT_PIN).unwrap();
    let status = piv.credential_status(&reader);
    assert_eq!(
        (status.pin.tries, status.puk.tries, status.mgmt.tries),
        (Some((5, 5)), Some((5, 5)), Some((16, 16)))
    );
    println!(
        "test token reset; free memory {}",
        piv.memory(&reader).unwrap().unwrap().free
    );
}

/// One-off measurement (spec 0054, "Memory after rewrites"): free memory
/// as one object is written large, rewritten small, rewritten large again,
/// then deleted.  Restores the test token.
#[test]
#[ignore]
fn memory_after_rewrites() {
    let piv = HardwarePiv::new();
    let reader = test_token(&piv);
    let free = || piv.memory(&reader).unwrap().unwrap().free;
    const OBJ: u32 = 0x5F_FF25;
    let start = free();
    println!("start: {start}");
    for (what, size) in [
        ("3000 B", 3000usize),
        ("9 B", 9),
        ("3000 B again", 3000),
        ("6000 B", 6000),
        ("9 B", 9),
    ] {
        piv.write_object(&reader, OBJ, &vec![0x33u8; size], DEFAULT_KEY)
            .unwrap();
        let now = free();
        println!(
            "after writing {what}: {now} ({:+})",
            now as isize - start as isize
        );
    }
    piv.write_object(&reader, OBJ, &[], DEFAULT_KEY).unwrap();
    let now = free();
    println!(
        "after deleting: {now} ({:+})",
        now as isize - start as isize
    );
}

/// One-off investigation: does any metadata byte of the PIN, the PUK or
/// the management key change once the credential has been changed (a
/// "changed since personalization" flag)?  Every change uses the right
/// current value: no try is spent, and the token ends as it started.
#[test]
#[ignore]
fn default_status_probe() {
    const SELECT_ADMIN: [u8; 16] = [
        0x01, 0xA4, 0x04, 0x00, 0x0B, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x02,
        0x00,
    ];
    let piv = HardwarePiv::new();
    let devices = piv.list_devices().unwrap();
    let reader = devices
        .iter()
        .find(|d| d.serial == TEST_TOKEN)
        .expect("the test token is not connected")
        .reader
        .clone();
    let status = piv.credential_status(&reader);
    println!(
        "start: PIN {:?} PUK {:?} 9B {:?}; protection {:?}",
        status.pin.tries,
        status.puk.tries,
        status.mgmt.tries,
        piv.protection_state(&reader)
    );
    assert_eq!(
        status.pin.tries,
        Some((5, 5)),
        "PIN tries not full: stopping"
    );
    assert_eq!(
        status.puk.tries,
        Some((5, 5)),
        "PUK tries not full: stopping"
    );
    let dump = |label: &str| {
        let _lock = piv.exclusive(&reader).unwrap();
        piv.send_apdu(&reader, &SELECT_ADMIN).unwrap();
        for (name, tag) in [
            ("PIN", [0xFFu8, 0x81, 0x80]),
            ("PUK", [0xFF, 0x81, 0x81]),
            ("9B ", [0xFF, 0x84, 0x0B]),
        ] {
            let mut apdu = vec![0x81, 0xCB, 0x3F, 0xFF, 0x05, 0x4D, 0x03];
            apdu.extend(tag);
            apdu.push(0x00);
            let md = piv.send_apdu(&reader, &apdu).unwrap();
            println!("{label:<28} {name} {}", hex::encode_upper(&md));
        }
    };
    dump("0 start");

    // The PIN: factory → temporary → factory.
    piv.change_reference(&reader, yb_core::PinRef::Pin, DEFAULT_PIN, "24681357")
        .unwrap();
    dump("1 PIN changed");
    piv.change_reference(&reader, yb_core::PinRef::Pin, "24681357", DEFAULT_PIN)
        .unwrap();
    dump("2 PIN back to factory");

    // The PUK: factory → temporary → factory.
    piv.change_reference(&reader, yb_core::PinRef::Puk, "12345678", "87654321")
        .unwrap();
    dump("3 PUK changed");
    piv.change_reference(&reader, yb_core::PinRef::Puk, "87654321", "12345678")
        .unwrap();
    dump("4 PUK back to factory");

    // The management key: the current one (PRINTED or factory) →
    // temporary → back.
    let current = yb_core::auxiliaries::read_printed_keys(&reader, &piv, DEFAULT_PIN)
        .ok()
        .and_then(|k| k.current)
        .map(|k| k.to_string())
        .unwrap_or_else(|| DEFAULT_KEY.to_owned());
    println!(
        "management key from {}",
        if current == DEFAULT_KEY {
            "factory"
        } else {
            "PRINTED"
        }
    );
    piv.authenticate_management_key(&reader, &current).unwrap();
    dump("5 9B authenticated");
    let temp = "00112233445566778899aabbccddeeff";
    piv.set_management_key(&reader, &current, temp, yb_core::MgmtAlgo::Aes128)
        .unwrap();
    dump("6 9B changed");
    piv.set_management_key(&reader, temp, &current, yb_core::MgmtAlgo::Aes128)
        .unwrap();
    dump("7 9B back");
    let status = piv.credential_status(&reader);
    println!(
        "end: PIN {:?} PUK {:?} 9B {:?}",
        status.pin.tries, status.puk.tries, status.mgmt.tries
    );
}

/// Read-only: the raw metadata of every connected eToken's PIN, PUK and
/// management key, to compare a token whose credentials were never changed
/// with one whose were.
#[test]
#[ignore]
fn credential_metadata_dump() {
    const SELECT_ADMIN: [u8; 16] = [
        0x01, 0xA4, 0x04, 0x00, 0x0B, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x02,
        0x00,
    ];
    let piv = HardwarePiv::new();
    for d in piv.list_devices().unwrap() {
        if d.family != DeviceFamily::ETokenFusion {
            continue;
        }
        let _lock = piv.exclusive(&d.reader).unwrap();
        piv.send_apdu(&d.reader, &SELECT_ADMIN).unwrap();
        for (name, tag) in [
            ("PIN", [0xFFu8, 0x81, 0x80]),
            ("PUK", [0xFF, 0x81, 0x81]),
            ("9B ", [0xFF, 0x84, 0x0B]),
        ] {
            let mut apdu = vec![0x81, 0xCB, 0x3F, 0xFF, 0x05, 0x4D, 0x03];
            apdu.extend(tag);
            apdu.push(0x00);
            let md = piv.send_apdu(&d.reader, &apdu).unwrap();
            println!("{} {name} {}", d.serial, hex::encode_upper(&md));
        }
    }
}

/// Unblock the test token's PIV PIN with its PUK (RESET RETRY COUNTER),
/// setting the PIN to `YB_NEW_PIN`; the PUK from `YB_PUK`.  One PUK
/// attempt, only if the PIN is blocked and the PUK has every try left.
#[test]
#[ignore]
fn unblock_test_token_pin() {
    let puk = std::env::var("YB_PUK").expect("YB_PUK");
    let new_pin = std::env::var("YB_NEW_PIN").expect("YB_NEW_PIN");
    let piv = HardwarePiv::new();
    let reader = piv
        .list_devices()
        .unwrap()
        .into_iter()
        .find(|d| d.serial == TEST_TOKEN)
        .expect("the test token is not connected")
        .reader;
    let status = piv.credential_status(&reader);
    println!(
        "before: PIN {:?} PUK {:?}",
        status.pin.tries, status.puk.tries
    );
    assert_eq!(
        status.pin.tries.map(|t| t.0),
        Some(0),
        "the PIN isn't blocked: stopping"
    );
    assert_eq!(
        status.puk.tries,
        Some((5, 5)),
        "PUK tries not full: stopping"
    );
    let pad = |v: &str| {
        let mut p = [0xFFu8; 8];
        p[..v.len()].copy_from_slice(v.as_bytes());
        p
    };
    let mut apdu = vec![0x00, 0x2C, 0x00, 0x80, 0x10];
    apdu.extend(pad(&puk));
    apdu.extend(pad(&new_pin));
    piv.send_apdu(&reader, &apdu).unwrap();
    piv.verify_pin(&reader, &new_pin).unwrap();
    let status = piv.credential_status(&reader);
    println!(
        "after: PIN {:?} PUK {:?}",
        status.pin.tries, status.puk.tries
    );
}
