// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! The guided `yb format` (specs 0058, 0059, 0060), run in-process with
//! scripted answers on a virtual eToken or a virtual YubiKey, with the
//! FIDO2 emulator behind its socket (never a real device).  Not on
//! Windows, where the guided format makes a legacy store (spec 0058 S3).
//!
//! The transcripts are compared with spec 0059 S2's mock-up: what yb says,
//! each prompt followed by the answer as the user sees it (`●●●●●●` for a
//! secret, `⏎` for Enter).
#![cfg(not(windows))]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::{Arc, Mutex, MutexGuard};
use tempfile::TempDir;
use yb_core::fido2::socket::{SOCKET_ENV, SOCKET_IO};
use yb_core::fido2::Device;
use yb_core::piv::hardware::HardwarePiv;
use yb_core::piv::virtual_etoken::{VirtualETokenState, VIRTUAL_ETOKEN_READER};
use yb_core::piv::{MgmtAlgo, PivBackend};
use yb_core::store::Store;
use yb_core::{Context, VirtualPiv};
use yb_fido2_emulator::server::Server;

use yb::cli::guided::{run_with, Cancelled, GuidedOptions, Prompter};

const FACTORY_PIN: &str = "123456";
const NEW_PIN: &str = "975310";
const FIDO2_PIN: &str = "246813";
const ETOKEN_FACTORY_KEY: &str = "01020304050607080102030405060708";

// ---------------------------------------------------------------------------
// The scripted user
// ---------------------------------------------------------------------------

/// Answers the flow from a script and records the session as the user
/// sees it.
struct Script {
    answers: VecDeque<String>,
    lines: Rc<RefCell<Vec<String>>>,
    width: usize,
}

impl Script {
    fn new(answers: &[&str]) -> Self {
        Self::with_width(answers, 80)
    }

    fn with_width(answers: &[&str], width: usize) -> Self {
        Self {
            answers: answers.iter().map(|a| (*a).to_owned()).collect(),
            lines: Rc::default(),
            width,
        }
    }

    fn text(&self) -> String {
        self.lines.borrow().join("\n")
    }

    fn answer(&mut self, prompt: &str, secret: bool) -> anyhow::Result<String> {
        let Some(answer) = self.answers.pop_front() else {
            self.lines.borrow_mut().push(prompt.to_owned());
            anyhow::bail!("script exhausted at: {prompt}");
        };
        let shown = match (answer.is_empty(), secret) {
            (true, _) => "⏎".to_owned(),
            (false, true) => yb::cli::secret::MASK
                .to_string()
                .repeat(answer.chars().count()),
            (false, false) => answer.clone(),
        };
        self.lines.borrow_mut().push(format!("{prompt}{shown}"));
        Ok(answer)
    }
}

impl Prompter for Script {
    fn say(&mut self, text: &str) {
        self.lines.borrow_mut().push(text.to_owned());
    }
    fn ask(&mut self, prompt: &str) -> anyhow::Result<String> {
        self.answer(prompt, false)
    }
    fn ask_secret(&mut self, prompt: &str) -> anyhow::Result<String> {
        self.answer(prompt, true)
    }
    fn width(&self) -> usize {
        self.width
    }
    fn line_writer(&mut self) -> Box<dyn Fn(&str)> {
        let lines = Rc::clone(&self.lines);
        Box::new(move |line| lines.borrow_mut().push(line.to_owned()))
    }
}

// ---------------------------------------------------------------------------
// Devices
// ---------------------------------------------------------------------------

/// The socket variable is the process's: one test at a time.
static SERIAL: Mutex<()> = Mutex::new(());

/// A FIDO2 emulator behind its socket, for this test only.
struct Fido2 {
    _guard: MutexGuard<'static, ()>,
    _dir: TempDir,
    server: Server,
}

impl Fido2 {
    fn start(serial: Option<u32>) -> Self {
        let guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TempDir::new().unwrap();
        let server = Server::start(&dir.path().join("fido2.sock"), serial).unwrap();
        // Never a real device: every FIDO2 call goes to the emulator.
        std::env::set_var(SOCKET_ENV, &server.path);
        std::env::remove_var("YB_SKIP_DEFAULT_CHECK");
        Self {
            _guard: guard,
            _dir: dir,
            server,
        }
    }

    fn device(&self) -> Device {
        Device::open_with_io_path(self.server.path.to_str().unwrap(), &SOCKET_IO).unwrap()
    }

    fn set_pin(&self, pin: &str) {
        self.device().set_pin(pin).unwrap();
    }

    fn retries(&self) -> u32 {
        self.device().pin_retries().unwrap()
    }
}

fn etoken(state: VirtualETokenState) -> Arc<HardwarePiv> {
    Arc::new(HardwarePiv::virtual_etoken(state))
}

fn context(piv: Arc<dyn PivBackend>) -> Context {
    Context::with_backend(piv, None, false).unwrap()
}

/// Run the guided format; the script must be used up.
fn guided(ctx: &mut Context, script: &mut Script, opts: &GuidedOptions) -> anyhow::Result<()> {
    let outcome = run_with(ctx, script, opts);
    if outcome.is_ok() {
        assert!(
            script.answers.is_empty(),
            "unused answers {:?}\n{}",
            script.answers,
            script.text()
        );
    }
    outcome
}

fn ok(ctx: &mut Context, script: &mut Script, opts: &GuidedOptions) {
    guided(ctx, script, opts).unwrap_or_else(|e| panic!("{e:#}\n{}", script.text()));
}

/// The APDUs that spend a try of a credential, or would: VERIFY with a
/// PIN, CHANGE REFERENCE DATA, RESET RETRY COUNTER, and the management
/// key's authentication (its response step).
fn credential_apdus(piv: &HardwarePiv) -> Vec<Vec<u8>> {
    piv.virtual_etoken_apdus()
        .into_iter()
        .filter(|a| match a.as_slice() {
            [0x00, 0x20, 0x00, _, lc, ..] => *lc > 0,
            [0x00, 0x24, ..] | [0x00, 0x2C, ..] => true,
            [0x00, 0x87, _, 0x9B, _, 0x7C, _, 0x82, ..] => true,
            _ => false,
        })
        .collect()
}

/// The management key's authentications (response steps).
fn management_key_tries(piv: &HardwarePiv) -> usize {
    piv.virtual_etoken_apdus()
        .iter()
        .filter(|a| matches!(a.as_slice(), [0x00, 0x87, _, 0x9B, _, 0x7C, _, 0x82, ..]))
        .count()
}

/// Any APDU addressed to the PUK: VERIFY, CHANGE REFERENCE DATA (P2 81),
/// RESET RETRY COUNTER.
fn puk_apdus(piv: &HardwarePiv) -> usize {
    piv.virtual_etoken_apdus()
        .iter()
        .filter(|a| {
            matches!(
                a.as_slice(),
                [0x00, 0x20, _, 0x81, ..] | [0x00, 0x24, _, 0x81, ..] | [0x00, 0x2C, ..]
            )
        })
        .count()
}

/// The transcript with its wrapped lines joined, for looking up prose.
fn flat(text: &str) -> String {
    text.replace('\n', " ")
}

/// The lines of the transcript that are touch prompts.
fn touches(text: &str) -> Vec<&str> {
    text.lines().filter(|l| l.starts_with("Touch ")).collect()
}

// ---------------------------------------------------------------------------
// The mock-ups (spec 0059 S2)
// ---------------------------------------------------------------------------

const INTRO_ETOKEN: &str = "\
yb will create a store protected by the eToken's FIDO2
application: each secret needs your PIN and a touch.";

const INTRO_YUBIKEY: &str = "\
yb will create a store protected by the YubiKey's FIDO2
application: each secret needs your PIN and a touch.";

const PUK_WARNING: &str = "\
⚠ Make sure the PUK isn't the factory one (12345678):
anyone who knows it can reset your PIN.";

const DONE_ETOKEN: &str = "\
Done: a yb store on eToken Fusion VIRT0001.
Your PIN protects it.  If the PIN is lost or blocked, or the eToken is reset,
the store is lost for good: there is no recovery.  Back up your secrets.";

const DONE_YUBIKEY: &str = "\
Done: a yb store on YubiKey 99999999.
Your PIN protects it.  If the PIN is lost or blocked, or the YubiKey is reset,
the store is lost for good: there is no recovery.  Back up your secrets.";

/// A factory eToken whose FIDO2 PIN is already set.
fn etoken_transcript(fido2_set: bool) -> String {
    let status = if fido2_set { "✔ set" } else { "⚠ not set" };
    let fido2_prompt = if fido2_set {
        "FIDO2 PIN: ●●●●●●\n"
    } else {
        ""
    };
    format!(
        "\
eToken Fusion VIRT0001 (firmware v4.00): no yb store yet.
  Management key   AES-128
  FIDO2 PIN        {status}

{INTRO_ETOKEN}

PIV PIN: ●●●●●●
Management key (Enter: factory default): ⏎
{fido2_prompt}yb requires you to set the PIN and FIDO2 PIN to the same value.
New PIN (6 to 8 characters): ●●●●●●
Again: ●●●●●●
{PUK_WARNING}

Management key: set, automatic? [s/A] ⏎
It is kept on the eToken, unlocked by your PIN: you won't type it.

Ready to: set the PIN, change the management key (AES-128, automatic),
and create the store (19 slots, 2 touches).
Proceed? [Y/n] ⏎

Touch the tip of the eToken (1 of 2)…
Touch the tip of the eToken (2 of 2)…
PIN and management key changed.

{DONE_ETOKEN}"
    )
}

/// A factory YubiKey (firmware 5.4.3): the device reports its factory
/// PIN, PUK and management key, so none is asked; a random new key is
/// AES-256.
fn yubikey_transcript(fido2_set: bool) -> String {
    let status = if fido2_set { "✔ set" } else { "⚠ not set" };
    let fido2_prompt = if fido2_set {
        "FIDO2 PIN: ●●●●●●\n"
    } else {
        ""
    };
    format!(
        "\
YubiKey 99999999 (firmware 5.4.3): no yb store yet.
  PIV PIN          ⚠ factory default
  PUK              ⚠ factory default
  Management key   ⚠ factory default (3DES)
  FIDO2 PIN        {status}

{INTRO_YUBIKEY}

{fido2_prompt}yb requires you to set the PIN and FIDO2 PIN to the same value.
New PIN (6 to 8 characters): ●●●●●●
Again: ●●●●●●
Set the PUK (8 characters): ●●●●●●●●
Again: ●●●●●●●●

Management key: set, automatic? [s/A] ⏎
It is kept on the YubiKey, unlocked by your PIN: you won't type it.

Ready to: set the PIN and the PUK, change the management key
(AES-256, automatic), and create the store (32 slots, 2 touches).
Proceed? [Y/n] ⏎

Touch your YubiKey (1 of 2)…
Touch your YubiKey (2 of 2)…
PIN, PUK and management key changed.

{DONE_YUBIKEY}"
    )
}

/// An eToken formatted by yb before: the key kept, the PINs equal.
fn kept_etoken_transcript() -> String {
    format!(
        "\
eToken Fusion VIRT0001 (firmware v4.00): an empty yb store.
  Management key   ✔ kept by yb (AES-128)
  FIDO2 PIN        ✔ set

{INTRO_ETOKEN}

PIV PIN: ●●●●●●
FIDO2 PIN: ●●●●●●
{PUK_WARNING}

Management key: keep, set, automatic? [k/s/A] k
It is kept on the eToken, unlocked by your PIN: you won't type it.

Ready to: keep the management key, erase the current
store, and create the store (19 slots, 2 touches).
Proceed? [Y/n] ⏎

Touch the tip of the eToken (1 of 2)…
Touch the tip of the eToken (2 of 2)…

{DONE_ETOKEN}"
    )
}

/// The answers of the factory eToken with a FIDO2 PIN.
const ETOKEN_ANSWERS: [&str; 7] = [FACTORY_PIN, "", FIDO2_PIN, NEW_PIN, NEW_PIN, "", ""];

#[test]
fn factory_etoken_with_a_fido2_pin_matches_the_mock_up() {
    let fido2 = Fido2::start(None);
    fido2.set_pin(FIDO2_PIN);
    let piv = etoken(VirtualETokenState::default());
    let mut ctx = context(piv.clone());
    let mut script = Script::new(&ETOKEN_ANSWERS);
    ok(&mut ctx, &mut script, &GuidedOptions::default());
    let text = script.text();
    println!("{text}");
    assert_eq!(text, etoken_transcript(true));

    let state = piv.virtual_etoken_state().unwrap();
    assert_eq!(state.pin, NEW_PIN);
    assert_eq!(state.puk, "12345678", "the PUK is never touched");
    assert_eq!(puk_apdus(&piv), 0, "no APDU to the PUK");
    assert_eq!(
        (state.pin_tries, state.puk_tries, state.management_key_tries),
        (5, 5, 16),
        "no try spent"
    );
    assert_ne!(state.management_key, ETOKEN_FACTORY_KEY);
    assert_eq!(state.management_key_state, 0x05);
    assert!(
        state.objects.contains_key("5fc109"),
        "the key kept in PRINTED"
    );
    // One PIN: the FIDO2 PIN is the new PIN now.
    fido2.device().verify_pin(NEW_PIN).unwrap();
    assert_eq!(fido2.retries(), 8);
    let store = Store::from_device(VIRTUAL_ETOKEN_READER, piv.as_ref()).unwrap();
    assert!(store.kind.is_post_quantum());
    assert_eq!(store.object_count, 19);
    assert_eq!(fido2.server.touches(), 2, "two touches");
}

#[test]
fn factory_etoken_without_a_fido2_pin() {
    let fido2 = Fido2::start(None);
    let piv = etoken(VirtualETokenState::default());
    let mut ctx = context(piv.clone());
    let mut script = Script::new(&[FACTORY_PIN, "", NEW_PIN, NEW_PIN, "", ""]);
    ok(&mut ctx, &mut script, &GuidedOptions::default());
    let text = script.text();
    println!("{text}");
    assert_eq!(text, etoken_transcript(false));
    // Both PINs end up equal.
    assert_eq!(piv.virtual_etoken_state().unwrap().pin, NEW_PIN);
    fido2.device().verify_pin(NEW_PIN).unwrap();
}

/// The user's case: a factory YubiKey whose FIDO2 PIN is set.
#[test]
fn factory_yubikey_with_a_fido2_pin_matches_the_mock_up() {
    let fido2 = Fido2::start(Some(99_999_999));
    fido2.set_pin(FIDO2_PIN);
    let piv = Arc::new(VirtualPiv::new());
    let reader = piv.reader_name();
    let mut ctx = context(piv.clone());
    let mut script = Script::new(&[FIDO2_PIN, NEW_PIN, NEW_PIN, "31415926", "31415926", "", ""]);
    ok(&mut ctx, &mut script, &GuidedOptions::default());
    let text = script.text();
    println!("{text}");
    assert_eq!(text, yubikey_transcript(true));
    assert_eq!(
        piv.management_key_algorithm(&reader).unwrap(),
        MgmtAlgo::Aes256
    );
    let defaults = yb_core::auxiliaries::detect_default_credentials(&reader, piv.as_ref());
    assert!(!defaults.any(), "no factory credential left");
    fido2.device().verify_pin(NEW_PIN).unwrap();
    let store = Store::from_device(&reader, piv.as_ref()).unwrap();
    assert!(store.kind.is_post_quantum());
}

#[test]
fn factory_yubikey_without_a_fido2_pin_matches_the_mock_up() {
    let fido2 = Fido2::start(Some(99_999_999));
    let piv = Arc::new(VirtualPiv::new());
    let mut ctx = context(piv.clone());
    let mut script = Script::new(&[NEW_PIN, NEW_PIN, "31415926", "31415926", "", ""]);
    ok(&mut ctx, &mut script, &GuidedOptions::default());
    let text = script.text();
    println!("{text}");
    assert_eq!(text, yubikey_transcript(false));
    fido2.device().verify_pin(NEW_PIN).unwrap();
}

/// An eToken formatted by yb: the status says the key is kept; only the
/// PIV PIN and the FIDO2 PIN are asked; equal PINs need no new one; the
/// key's choice offers "keep".
#[test]
fn an_etoken_formatted_by_yb_matches_the_mock_up() {
    let fido2 = Fido2::start(None);
    let piv = etoken(VirtualETokenState::default());
    let mut ctx = context(piv.clone());
    ok(
        &mut ctx,
        &mut Script::new(&[FACTORY_PIN, "", NEW_PIN, NEW_PIN, "", ""]),
        &GuidedOptions::default(),
    );
    let key = piv.virtual_etoken_state().unwrap().management_key;
    let mut ctx = context(piv.clone());
    let mut script = Script::new(&[NEW_PIN, NEW_PIN, "k", ""]);
    ok(&mut ctx, &mut script, &GuidedOptions::default());
    let text = script.text();
    println!("{text}");
    assert_eq!(text, kept_etoken_transcript());
    assert_eq!(piv.virtual_etoken_state().unwrap().management_key, key);
    drop(fido2);
}

#[test]
fn a_set_up_yubikey_asks_its_pins_and_offers_to_keep_its_key() {
    let fido2 = Fido2::start(Some(88_888_888));
    fido2.set_pin("654321");
    let piv = Arc::new(
        VirtualPiv::from_fixture_yaml(yb_core::piv::virtual_piv::fixtures::WITH_KEY).unwrap(),
    );
    let mut ctx = context(piv.clone());
    // The PIV PIN, then the FIDO2 PIN (equal): nothing more about PINs.
    // The factory key is reported, so not asked; it can't be kept.
    let mut script = Script::new(&["654321", "654321", "", ""]);
    ok(&mut ctx, &mut script, &GuidedOptions::default());
    let text = script.text();
    assert!(text.contains("  PIV PIN          ✔ set\n"), "{text}");
    assert!(text.contains("  PUK              ✔ set\n"), "{text}");
    assert!(
        text.contains("  Management key   ⚠ factory default (3DES)\n"),
        "{text}"
    );
    assert!(!text.contains("New PIN"), "{text}");
    assert!(!text.contains("Set the PUK"), "{text}");
    assert!(!text.contains("Management key (Enter"), "{text}");
    assert!(
        text.contains("Management key: set, automatic? [s/A] "),
        "{text}"
    );
}

// ---------------------------------------------------------------------------
// Credentials (spec 0059 S1)
// ---------------------------------------------------------------------------

#[test]
fn enter_at_the_pin_gives_the_hint_and_spends_no_try() {
    let fido2 = Fido2::start(None);
    let piv = etoken(VirtualETokenState {
        pin: "24681357".to_owned(),
        ..Default::default()
    });
    let mut ctx = context(piv.clone());
    // Enter, then the script ends.
    let mut script = Script::new(&[""]);
    assert!(guided(&mut ctx, &mut script, &GuidedOptions::default()).is_err());
    let text = script.text();
    assert!(
        text.contains("PIV PIN: ⏎\nA new eToken's PIV PIN is 123456 (see its leaflet).\nPIV PIN: "),
        "{text}"
    );
    assert_eq!(piv.virtual_etoken_state().unwrap().pin_tries, 5);
    assert!(credential_apdus(&piv).is_empty(), "no try spent");
    drop(fido2);
}

#[test]
fn without_a_fido2_pin_a_user_pin_still_needs_a_common_pin() {
    let fido2 = Fido2::start(None);
    let piv = etoken(VirtualETokenState {
        pin: "24681357".to_owned(),
        ..Default::default()
    });
    let mut ctx = context(piv.clone());
    let mut script = Script::new(&["24681357", "", NEW_PIN, NEW_PIN, "", ""]);
    ok(&mut ctx, &mut script, &GuidedOptions::default());
    let text = flat(&script.text());
    assert!(
        text.contains("yb requires you to set the PIN and FIDO2 PIN to the same value."),
        "{text}"
    );
    assert!(text.contains("Ready to: set the PIN,"), "{text}");
    fido2.device().verify_pin(NEW_PIN).unwrap();
    assert_eq!(piv.virtual_etoken_state().unwrap().pin, NEW_PIN);
}

#[test]
fn a_wrong_pin_says_the_tries_left_and_a_factory_pin_needs_a_new_one() {
    let fido2 = Fido2::start(None);
    let piv = etoken(VirtualETokenState::default());
    let mut ctx = context(piv.clone());
    let mut script = Script::new(&["111111", FACTORY_PIN, "", NEW_PIN, NEW_PIN, "", ""]);
    ok(&mut ctx, &mut script, &GuidedOptions::default());
    let text = script.text();
    assert!(text.contains("Wrong PIV PIN (4 tries left)."), "{text}");
    assert!(!text.contains("factory PIV PIN"), "{text}");
    assert_eq!(piv.virtual_etoken_state().unwrap().pin_tries, 5);
    drop(fido2);
}

#[test]
fn a_new_pin_must_fit_and_not_be_a_factory_value() {
    let fido2 = Fido2::start(None);
    let piv = etoken(VirtualETokenState::default());
    let mut ctx = context(piv.clone());
    let mut script = Script::new(&[
        FACTORY_PIN,
        "",
        "12345",
        "abcdef",
        "12345678",
        NEW_PIN,
        "975311",
        NEW_PIN,
        NEW_PIN,
        "",
        "",
    ]);
    ok(&mut ctx, &mut script, &GuidedOptions::default());
    let text = script.text();
    assert!(text.contains("A PIN has 6 to 8 characters."), "{text}");
    assert!(text.contains("An eToken's PIN has digits only."), "{text}");
    assert!(
        text.contains("123456 and 12345678 are factory values: choose another PIN."),
        "{text}"
    );
    assert!(text.contains("The two entries differ."), "{text}");
    drop(fido2);
}

#[test]
fn different_pins_need_a_new_common_pin() {
    let fido2 = Fido2::start(None);
    fido2.set_pin("13572468");
    let piv = etoken(VirtualETokenState {
        pin: "24681357".to_owned(),
        ..Default::default()
    });
    let mut ctx = context(piv.clone());
    let mut script = Script::new(&["24681357", "", "13572468", NEW_PIN, NEW_PIN, "", ""]);
    ok(&mut ctx, &mut script, &GuidedOptions::default());
    let text = script.text();
    assert!(
        text.contains(
            "FIDO2 PIN: ●●●●●●●●\nyb requires you to set the PIN and FIDO2 PIN to the same \
             value.\nNew PIN"
        ),
        "{text}"
    );
    assert_eq!(piv.virtual_etoken_state().unwrap().pin, NEW_PIN);
    fido2.device().verify_pin(NEW_PIN).unwrap();
}

#[test]
fn equal_pins_ask_nothing_more() {
    let fido2 = Fido2::start(None);
    fido2.set_pin("24681357");
    let piv = etoken(VirtualETokenState {
        pin: "24681357".to_owned(),
        ..Default::default()
    });
    let mut ctx = context(piv.clone());
    let mut script = Script::new(&["24681357", "", "24681357", "", ""]);
    ok(&mut ctx, &mut script, &GuidedOptions::default());
    let text = flat(&script.text());
    assert!(!text.contains("New PIN"), "{text}");
    assert!(!text.contains("yb requires you"), "{text}");
    assert!(
        text.contains("Ready to: change the management key (AES-128, automatic) and create"),
        "{text}"
    );
    assert!(text.contains(" Management key changed. "), "{text}");
}

#[test]
fn a_wrong_fido2_pin_says_the_tries_left() {
    let fido2 = Fido2::start(None);
    fido2.set_pin("24681357");
    let piv = etoken(VirtualETokenState {
        pin: "24681357".to_owned(),
        ..Default::default()
    });
    let mut ctx = context(piv.clone());
    let mut script = Script::new(&["24681357", "", "99999999", "88888888"]);
    let outcome = guided(&mut ctx, &mut script, &GuidedOptions::default());
    let text = script.text();
    assert!(
        outcome.is_err_and(|e| e.downcast_ref::<Cancelled>().is_some()),
        "{text}"
    );
    assert!(text.contains("Wrong FIDO2 PIN (7 tries left)."), "{text}");
    assert!(
        text.contains("Stopping before another FIDO2 PIN try (6 tries left)."),
        "{text}"
    );
    assert_eq!(fido2.retries(), 6, "two tries, as the user typed two PINs");
}

#[test]
fn separate_pins_stay_apart() {
    let fido2 = Fido2::start(None);
    fido2.set_pin("13572468");
    let piv = etoken(VirtualETokenState {
        pin: "24681357".to_owned(),
        ..Default::default()
    });
    let mut ctx = context(piv.clone());
    let opts = GuidedOptions {
        separate_pins: true,
        ..Default::default()
    };
    let mut script = Script::new(&["24681357", "", "13572468", "", ""]);
    ok(&mut ctx, &mut script, &opts);
    let text = flat(&script.text());
    assert!(!text.contains("yb requires you"), "{text}");
    assert!(
        text.contains("each secret needs your FIDO2 PIN and a touch"),
        "{text}"
    );
    assert!(text.contains("Your FIDO2 PIN protects it."), "{text}");
    assert_eq!(piv.virtual_etoken_state().unwrap().pin, "24681357");
    fido2.device().verify_pin("13572468").unwrap();
}

#[test]
fn allow_factory_credentials_keeps_the_factory_pin() {
    let fido2 = Fido2::start(None);
    fido2.set_pin(FACTORY_PIN);
    let piv = etoken(VirtualETokenState::default());
    let mut ctx = context(piv.clone());
    let opts = GuidedOptions {
        allow_factory: true,
        ..Default::default()
    };
    let mut script = Script::new(&[FACTORY_PIN, "", FACTORY_PIN, "", ""]);
    ok(&mut ctx, &mut script, &opts);
    let text = flat(&script.text());
    assert!(!text.contains("yb requires you"), "{text}");
    assert!(
        text.contains("keep the factory PIN (--allow-factory-credentials)"),
        "{text}"
    );
    let state = piv.virtual_etoken_state().unwrap();
    assert_eq!(state.pin, FACTORY_PIN);
    // The management key is still kept on the device, PIN-protected.
    assert_ne!(state.management_key, ETOKEN_FACTORY_KEY);
    assert!(state.objects.contains_key("5fc109"));
    drop(fido2);
}

// ---------------------------------------------------------------------------
// The management key (spec 0059 S1, spec 0060)
// ---------------------------------------------------------------------------

#[test]
fn the_new_key_is_checked_before_anything_is_sent() {
    let fido2 = Fido2::start(None);
    fido2.set_pin("24681357");
    let piv = etoken(VirtualETokenState {
        pin: "24681357".to_owned(),
        ..Default::default()
    });
    let mut ctx = context(piv.clone());
    let mut script = Script::new(&[
        "24681357",
        "",
        "24681357",
        "k",
        "s",
        "too short",
        &"ab".repeat(24),
        "0102030405060708 0102030405060708",
        "a1b2c3d4e5f60718 293a4b5c6d7e8f90",
        "",
    ]);
    ok(&mut ctx, &mut script, &GuidedOptions::default());
    let text = flat(&script.text());
    assert!(
        text.contains("Please answer s (set) or a (automatic)."),
        "the factory key can't be kept: {text}"
    );
    assert!(
        text.contains("Your management key (16 characters or 32 hex digits): too short"),
        "shown in clear: {text}"
    );
    assert!(
        text.contains("A management key has 16 characters or 32 hex digits on this eToken."),
        "{text}"
    );
    assert!(
        text.contains(
            "This eToken accepts only AES-128 keys: 16 characters or 32 hex digits, or Enter \
             for a random one."
        ),
        "{text}"
    );
    assert!(
        text.contains("That is the factory key: choose another."),
        "{text}"
    );
    assert!(text.contains("(AES-128, yours)"), "{text}");
    let state = piv.virtual_etoken_state().unwrap();
    assert_eq!(state.management_key, "a1b2c3d4e5f60718293a4b5c6d7e8f90");
    assert_eq!(state.management_key_state, 0x05, "never deactivated");
    // The refused keys never reached the token: no failed try, and one
    // key write, in the token's own algorithm and length (spec 0060 S6).
    assert_eq!(state.management_key_tries, 16);
    let key_writes: Vec<Vec<u8>> = piv
        .virtual_etoken_apdus()
        .into_iter()
        .filter(|a| {
            a.starts_with(&[0x00, 0xDB, 0x3F, 0xFF]) && a[5..10] == [0x5C, 0x03, 0xFF, 0x84, 0x0B]
        })
        .collect();
    assert_eq!(key_writes.len(), 1);
    assert_eq!(key_writes[0][13..16], [0x80, 0x01, 0x08]);
    assert_eq!(key_writes[0][16..18], [0x90, 0x10]);
    drop(fido2);
}

#[test]
fn an_own_key_can_be_kept_and_is_kept_on_the_device() {
    let fido2 = Fido2::start(None);
    fido2.set_pin("24681357");
    const OWN: &str = "00112233445566778899aabbccddeeff";
    let piv = etoken(VirtualETokenState {
        pin: "24681357".to_owned(),
        management_key: OWN.to_owned(),
        ..Default::default()
    });
    let mut ctx = context(piv.clone());
    // A wrong key, then the right one typed with spaces; kept.
    let mut script = Script::new(&[
        "24681357",
        "ffeeddccbbaa99887766554433221100",
        "0011 2233 4455 6677 8899 aabb ccdd eeff",
        "24681357",
        "k",
        "",
    ]);
    ok(&mut ctx, &mut script, &GuidedOptions::default());
    let text = flat(&script.text());
    assert!(
        text.contains("Wrong management key (15 tries left)."),
        "{text}"
    );
    assert!(
        text.contains("Management key: keep, set, automatic? [k/s/A] k"),
        "{text}"
    );
    assert!(text.contains("keep the management key"), "{text}");
    let state = piv.virtual_etoken_state().unwrap();
    assert_eq!(state.management_key, OWN, "kept");
    assert_eq!(state.management_key_tries, 16, "restored by the right key");
    let printed =
        yb_core::auxiliaries::read_printed_keys(VIRTUAL_ETOKEN_READER, piv.as_ref(), "24681357")
            .unwrap();
    assert_eq!(printed.current.as_deref().map(String::as_str), Some(OWN));
    drop(fido2);
}

#[test]
fn yubikey_keys_set_the_algorithm() {
    let fido2 = Fido2::start(Some(88_888_888));
    fido2.set_pin("654321");
    let piv = Arc::new(
        VirtualPiv::from_fixture_yaml(yb_core::piv::virtual_piv::fixtures::WITH_KEY).unwrap(),
    );
    let reader = piv.reader_name();
    let mut ctx = context(piv.clone());
    let own = "this is a 32-character key text!";
    let mut script = Script::new(&["654321", "654321", "s", own, ""]);
    ok(&mut ctx, &mut script, &GuidedOptions::default());
    let text = flat(&script.text());
    assert!(
        text.contains(
            "Your management key (16, 24 or 32 characters, or 32, 48 or 64 hex digits): "
        ),
        "{text}"
    );
    assert!(text.contains("(AES-256, yours)"), "{text}");
    assert_eq!(
        piv.management_key_algorithm(&reader).unwrap(),
        MgmtAlgo::Aes256
    );

    // Forced: an automatic AES-128 key.
    let mut ctx = context(piv.clone());
    let opts = GuidedOptions {
        algorithm: Some(MgmtAlgo::Aes128),
        ..Default::default()
    };
    let mut script = Script::new(&["654321", "654321", "a", ""]);
    ok(&mut ctx, &mut script, &opts);
    let text = flat(&script.text());
    assert!(
        text.contains("  Management key   ✔ kept by yb (AES-256)"),
        "{text}"
    );
    assert!(text.contains("(AES-128, automatic)"), "{text}");
    assert_eq!(
        piv.management_key_algorithm(&reader).unwrap(),
        MgmtAlgo::Aes128
    );
}

#[test]
fn a_forced_algorithm_an_etoken_lacks_is_refused_before_anything() {
    let fido2 = Fido2::start(None);
    let piv = etoken(VirtualETokenState::default());
    let mut ctx = context(piv.clone());
    let opts = GuidedOptions {
        algorithm: Some(MgmtAlgo::Aes256),
        ..Default::default()
    };
    let mut script = Script::new(&[]);
    let err = guided(&mut ctx, &mut script, &opts).unwrap_err();
    let text = format!("{err:#}");
    assert!(
        text.contains("doesn't accept AES-256 management keys"),
        "{text}"
    );
    assert!(text.contains("nothing was changed"), "{text}");
    assert!(credential_apdus(&piv).is_empty());
    drop(fido2);
}

// ---------------------------------------------------------------------------
// The invariant: no try on a value the user didn't give
// ---------------------------------------------------------------------------

/// Spec 0059's invariant, on the virtual eToken with APDU logging: until
/// the user gives a value, no APDU tries the PIN, the PUK or the
/// management key, and no FIDO2 attempt is spent.
#[test]
fn no_try_is_spent_on_a_value_the_user_did_not_give() {
    let fido2 = Fido2::start(None);
    fido2.set_pin(FIDO2_PIN);
    // Stopped at the PIV PIN: nothing tried.
    let piv = etoken(VirtualETokenState::default());
    let mut ctx = context(piv.clone());
    assert!(guided(&mut ctx, &mut Script::new(&[]), &GuidedOptions::default()).is_err());
    assert!(
        credential_apdus(&piv).is_empty(),
        "{:02x?}",
        credential_apdus(&piv)
    );

    // Stopped at the management key: one VERIFY, the PIN the user typed;
    // the factory key never tried.
    let piv = etoken(VirtualETokenState::default());
    let mut ctx = context(piv.clone());
    let mut script = Script::new(&[FACTORY_PIN]);
    assert!(guided(&mut ctx, &mut script, &GuidedOptions::default()).is_err());
    assert!(script
        .text()
        .ends_with("Management key (Enter: factory default): "));
    // Only VERIFYs of the PIN the user typed (the right one: no try).
    assert!(credential_apdus(&piv)
        .iter()
        .all(|a| a.starts_with(&[0x00, 0x20, 0x00, 0x80])));
    assert_eq!(piv.virtual_etoken_state().unwrap().pin_tries, 5);
    assert_eq!(management_key_tries(&piv), 0, "the factory key was tried");

    // Stopped at the FIDO2 PIN: no FIDO2 attempt; Enter chose the factory
    // key, tried once.
    let piv = etoken(VirtualETokenState::default());
    let mut ctx = context(piv.clone());
    let mut script = Script::new(&[FACTORY_PIN, ""]);
    assert!(guided(&mut ctx, &mut script, &GuidedOptions::default()).is_err());
    assert!(script.text().ends_with("FIDO2 PIN: "));
    assert_eq!(management_key_tries(&piv), 1);
    assert_eq!(fido2.retries(), 8);
    assert_eq!(puk_apdus(&piv), 0);
    let state = piv.virtual_etoken_state().unwrap();
    assert_eq!(
        (state.pin_tries, state.puk_tries, state.management_key_tries),
        (5, 5, 16)
    );

    // The right FIDO2 PIN spends nothing either.
    let piv = etoken(VirtualETokenState::default());
    let mut ctx = context(piv.clone());
    let mut script = Script::new(&[FACTORY_PIN, "", FIDO2_PIN]);
    assert!(guided(&mut ctx, &mut script, &GuidedOptions::default()).is_err());
    assert_eq!(fido2.retries(), 8);
}

// ---------------------------------------------------------------------------
// Presentation (spec 0059 S2, S3)
// ---------------------------------------------------------------------------

/// Every paragraph yb says fits the width (at most 80), and is balanced:
/// no single-word last line, the last line at least half the longest.
#[test]
fn prose_is_wrapped_and_balanced_at_60_80_and_120_columns() {
    for width in [60, 80, 120] {
        let fido2 = Fido2::start(None);
        fido2.set_pin(FIDO2_PIN);
        let piv = etoken(VirtualETokenState::default());
        let mut ctx = context(piv.clone());
        let mut script = Script::with_width(&ETOKEN_ANSWERS, width);
        ok(&mut ctx, &mut script, &GuidedOptions::default());
        let said: Vec<String> = script.lines.borrow().clone();
        let limit = width.min(80);
        for block in &said {
            // Prompts (with their answers) and the status block are never
            // wrapped.
            if block.contains(": ●●")
                || block.contains('⏎')
                || block.ends_with(": ")
                || block.contains("\n  ")
                || block.contains("? [")
            {
                continue;
            }
            let lines: Vec<&str> = block.lines().collect();
            for line in &lines {
                assert!(
                    line.chars().count() <= limit,
                    "{width} columns: {line:?} is too long"
                );
            }
            if lines.len() > 1 {
                let last = lines.last().unwrap();
                let longest = lines.iter().map(|l| l.chars().count()).max().unwrap();
                assert!(
                    last.contains(' '),
                    "{width}: single-word last line in {block:?}"
                );
                assert!(
                    2 * last.chars().count() >= longest,
                    "{width}: straggler in {block:?}"
                );
            }
        }
        let text = script.text();
        assert!(
            !text.contains("SafeNet Authentication Client"),
            "no SAC here: {text}"
        );
        if width == 60 {
            assert!(
                text.contains("It is kept on the eToken, unlocked\nby your PIN"),
                "{text}"
            );
        }
        if width >= 80 {
            assert_eq!(text, etoken_transcript(true), "{width} columns: as 80");
        }
    }
}

/// One touch-prompt wording per family (spec 0059 S3): the format's, less
/// its count, is what every other command says.
#[test]
fn touch_prompts_are_the_same_in_every_command() {
    use yb::cli::text::touch_prompt;
    use yb_core::piv::DeviceFamily;
    let fido2 = Fido2::start(None);
    let piv = etoken(VirtualETokenState::default());
    let mut ctx = context(piv.clone());
    let mut script = Script::new(&[FACTORY_PIN, "", NEW_PIN, NEW_PIN, "", ""]);
    ok(&mut ctx, &mut script, &GuidedOptions::default());
    let text = script.text();
    for line in touches(&text) {
        let plain = line.replace(" (1 of 2)", "").replace(" (2 of 2)", "");
        assert_eq!(plain, touch_prompt(DeviceFamily::ETokenFusion, None));
    }
    assert_eq!(touches(&text).len(), 2);
    assert_eq!(
        touch_prompt(DeviceFamily::YubiKey, None),
        "Touch your YubiKey…"
    );
    drop(fido2);
}

/// Spec 0059 S1: the FIDO2 half (the two touches) comes before any PIV
/// change, so a touch that never comes (here refused) leaves the PIV
/// side as it was: factory PIN, PUK and management key, nothing in
/// PRINTED, no store; the FIDO2 PIN as it was too.
#[test]
fn a_missed_touch_changes_nothing_on_the_piv_side() {
    let fido2 = Fido2::start(None);
    fido2.set_pin(FIDO2_PIN);
    fido2.server.set_touch(false);
    let piv = etoken(VirtualETokenState::default());
    let mut ctx = context(piv.clone());
    let mut script = Script::new(&ETOKEN_ANSWERS);
    let outcome = guided(&mut ctx, &mut script, &GuidedOptions::default());
    let err = format!(
        "{:#}",
        outcome.expect_err("a refused touch fails the format")
    );
    assert!(err.contains("nothing was changed"), "{err}");

    let state = piv.virtual_etoken_state().unwrap();
    assert_eq!(state.pin, "123456", "the PIN unchanged");
    assert_eq!(state.puk, "12345678");
    assert_eq!(
        state.management_key, ETOKEN_FACTORY_KEY,
        "the key unchanged"
    );
    assert!(!state.objects.contains_key("5fc109"), "nothing in PRINTED");
    assert!(Store::from_device(VIRTUAL_ETOKEN_READER, piv.as_ref()).is_err());
    fido2.device().verify_pin(FIDO2_PIN).unwrap();
}
