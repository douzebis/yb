// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Spec 0058 S2: the guided `yb format` asks no question about the kind of
//! store, says what it makes in G1's words, and makes a store of the
//! current mechanism (invariant 0025), on a simulated YubiKey with the
//! FIDO2 emulator behind its socket (never a real device).  Not on
//! Windows, where the guided format makes a legacy store (spec 0058 S3).
#![cfg(not(windows))]

use std::collections::VecDeque;
use std::sync::Arc;
use tempfile::TempDir;
use yb_core::fido2::socket::SOCKET_ENV;
use yb_core::piv::virtual_piv::fixtures;
use yb_core::piv::{MgmtAlgo, PivBackend};
use yb_core::store::Store;
use yb_core::{Context, VirtualPiv};
use yb_fido2_emulator::server::Server;

const PIN: &str = "654321";
const FACTORY_MGMT: &str = "010203040506070801020304050607080102030405060708";
const OWN_MGMT: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718";

struct Script {
    answers: VecDeque<String>,
    transcript: Vec<String>,
}

impl yb::cli::guided::Prompter for Script {
    fn say(&mut self, text: &str) {
        self.transcript.push(text.to_owned());
    }
    fn ask(&mut self, prompt: &str) -> anyhow::Result<String> {
        self.transcript.push(prompt.to_owned());
        self.answers
            .pop_front()
            .ok_or_else(|| anyhow::anyhow!("no answer for {prompt:?}"))
    }
    fn ask_secret(&mut self, prompt: &str) -> anyhow::Result<String> {
        self.ask(prompt)
    }
}

#[test]
fn guided_format_makes_a_quantum_safe_store_without_asking() {
    let dir = TempDir::new().unwrap();
    // The fixture's serial, so that the FIDO2 side pairs with it.
    let server = Server::start(&dir.path().join("fido2.sock"), Some(88_888_888)).unwrap();
    std::env::set_var(SOCKET_ENV, &server.path);
    std::env::set_var("YB_SKIP_DEFAULT_CHECK", "1");

    let piv = Arc::new(VirtualPiv::from_fixture_yaml(fixtures::WITH_KEY).unwrap());
    let reader = piv.reader_name();
    piv.set_management_key(&reader, FACTORY_MGMT, OWN_MGMT, MgmtAlgo::Tdes)
        .unwrap();
    let mut ctx = Context::with_backend(piv.clone(), None, false).unwrap();
    ctx.quiet = true;
    let mut script = Script {
        // The PIV PIN, the own management key, the FIDO2 PIN twice, keep
        // it although it equals the PIV PIN, proceed: no kind of store.
        answers: [PIN, OWN_MGMT, PIN, PIN, "y", ""]
            .iter()
            .map(|a| a.to_string())
            .collect(),
        transcript: Vec::new(),
    };
    yb::cli::guided::run(&mut ctx, &mut script)
        .unwrap_or_else(|e| panic!("{e:#}\n{}", script.transcript.join("\n")));
    assert!(script.answers.is_empty(), "unused answers");
    let text = script.transcript.join("\n");
    assert!(
        text.contains(
            "yb will create a store that is safe against future quantum computers, because \
             it uses only symmetric cryptography."
        ),
        "{text}"
    );
    assert!(!text.contains("Kind of store"), "{text}");
    assert!(!text.contains("legacy"), "{text}");
    assert!(!text.to_lowercase().contains("post-quantum"), "{text}");
    assert!(
        text.contains("create a quantum-safe store of 32 objects"),
        "{text}"
    );
    let store = Store::from_device(&reader, piv.as_ref()).unwrap();
    assert!(
        store.kind.is_post_quantum(),
        "not a store of the current mechanism"
    );
    assert_eq!(server.touches(), 2, "format: two touches");
}
