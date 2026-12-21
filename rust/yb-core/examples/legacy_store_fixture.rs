// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Test tool: turn a simulated YubiKey (a `VirtualPiv` fixture file) into
//! one with a legacy store, as the legacy `yb format --generate --protect`
//! left it: a key and certificate in slot 0x82, an empty store of the
//! device's most objects, the management key replaced by a random one kept in PRINTED
//! behind the PIN.
//!
//! `yb format` no longer makes legacy stores outside Windows (spec 0058);
//! the tests that read them make them with yb-core, as this does for
//! `scripts/check-libyubiblob`.  Not shipped: it needs the `virtual-piv`
//! feature.
//!
//! Usage: `legacy_store_fixture <fixture.yaml> <PIN>` (the fixture's
//! management key must be the factory one).

use anyhow::{bail, Result};
use yb_core::auxiliaries::{
    enable_pin_protected_management_key, generate_random_management_key, KeySwitch,
    DEFAULT_MANAGEMENT_KEY,
};
use yb_core::store::Store;
use yb_core::{PivBackend, VirtualPiv};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [path, pin] = args.as_slice() else {
        bail!("usage: legacy_store_fixture <fixture.yaml> <PIN>");
    };
    let piv = VirtualPiv::from_fixture(std::path::Path::new(path))?;
    let reader = piv.reader_name();
    let key = DEFAULT_MANAGEMENT_KEY;
    piv.generate_certificate(&reader, 0x82, "CN=YBLOB ECCP256", key, Some(pin))?;
    let count = piv.family(&reader).profile().store.legacy_max;
    Store::format(&reader, &piv, count, 0x82, key)?;
    piv.verify_pin(&reader, pin)?;
    let algo = piv.management_key_algorithm(&reader)?;
    let new_key = generate_random_management_key(algo);
    enable_pin_protected_management_key(
        &reader,
        &piv,
        &KeySwitch {
            old_key: key,
            old_key_in_printed: false,
            new_key: &new_key,
            algo,
            clearing_legacy_flag: false,
        },
    )?;
    piv.save_fixture(std::path::Path::new(path))?;
    Ok(())
}
