// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! The emulator's touches, held for the seeded scheduler (spec 0066
//! S3.13.1): shared by the fuzz tests.

use std::sync::Arc;
use std::time::{Duration, Instant};
use yb_core::test_utils::fuzz::{Ending, HeldTouches};
use yb_fido2_emulator::server::Server;
use yb_fido2_emulator::Touch;

/// The emulator holds a request that waits for a touch until the
/// scheduler ends it.
pub struct ServerTouches(pub Arc<Server>);

impl HeldTouches for ServerTouches {
    fn endings(&self) -> &'static [Ending] {
        if cfg!(target_os = "linux") {
            &[Ending::Touched, Ending::TimedOut, Ending::Canceled]
        } else {
            &[Ending::Touched, Ending::TimedOut]
        }
    }

    fn pending(&self) -> bool {
        self.0.pending_since().is_some()
    }

    fn end(&self, ending: Ending) {
        let server = &self.0;
        match ending {
            Ending::Touched => server.set_touch_mode(Touch::At(Instant::now())),
            Ending::TimedOut => server.set_token_timeout(Some(Duration::ZERO)),
            Ending::Canceled => assert!(yb_core::fido2::cancel_touch(), "no touch request"),
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while server.pending_since().is_some() {
            assert!(Instant::now() < deadline, "the emulator kept the request");
            std::thread::sleep(Duration::from_millis(1));
        }
        server.set_touch_mode(Touch::Never);
        server.set_token_timeout(None);
    }
}
