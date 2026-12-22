<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0063 — eToken touches without the USB lock-up

**Status:** ready
**App:** yb
**Implemented in:** <!-- YYYY-MM-DD, fill after implementation -->

## Problem

While a FIDO2 request waits for a touch, a Thales eToken Fusion's PIV
(CCID) side doesn't answer.  One CCID command left waiting is answered
when the request ends, but a second one sent meanwhile wedges the
token's USB bridge until it is replugged.  pcscd polls the reader: its
read times out after 3.0 s (libccid) and it sends the next one.  So on
an eToken today:

- a slow or missed touch locks the token up, in every yb command that
  asks for a touch and in KeePassYB;
- a missed touch ends with an obscure `FIDO_ERR_RX`;
- any signal during the wait (Ctrl-C, or SIGWINCH when the terminal is
  resized) interrupts libfido2's `ppoll`: the request is abandoned,
  which keeps the CCID side blocked too.

YubiKeys don't have the defect.

## Evidence

On eToken 433RFL61 (firmware 4.00), 2026-12-22; logs in `/tmp` and the
pcscd journal.

- **Root cause** (claude-ida: usbmon, raw CCID and CTAPHID;
  gemkey-guide §12.1c): with a FIDO2 request pending, one outstanding
  CCID command is answered when the request ends, a second one wedges
  the bridge; a request abandoned without a cancel keeps the CCID side
  blocked.
- **Lock-ups**, pcscd running: requests cancelled at 8.1 s and 10.1 s,
  a missed touch (ended by the token at 30 s, `FIDO_ERR_RX`), an
  abandoned request.  pcscd's timed-out read was sent 4.5–7 s into the
  request; its two timeouts in the journal are 3.0 s apart.  No lock-up
  with pcscd stopped.
- **Short requests are safe** (`yb-etoken-prevent1.log`): 20
  makeCredential requests in a row cancelled at 2.0 s (a kind of request
  that blocks the CCID side): no pcscd timeout, the token working.  12
  assertions with the PIN cancelled at 2.5 s (`yb-etoken-prevent2a.log`)
  spent no PIN try (8 before and after), but they were for an unknown
  credential, which doesn't block the CCID side (below): they don't
  show safety.  yb's real path did: a touch after 10 s and a missed
  touch (30 s of cycles), with no pcscd timeout (hand tests, 2026-12-22,
  15:00).
- **What blocks, and when** (`yb-etoken-deadccid.log`,
  `yb-etoken-deadccid-real.log`, pcscd stopped, one `GetSlotStatus` at
  300, 800, 1300 or 1800 ms into an assertion with the PIN cancelled at
  2.5 s): for an unknown credential, answered at once every time; for
  the store's real credential, answered only when the cancel ended the
  request (2504 ms), from 300 ms on.  So the CCID side is blocked from
  the start of a real request, and the cycle's budget counts from there.
- **When a cycle listens** (probe `taps`, rapid taps by hand): a touch
  registers 995–1121 ms into a cycle with the real credential (800–950
  ms with an unknown one), never earlier: about 1 s of the token's own
  work (the PIN exchange, its checks) before it listens.  The eToken
  counts only a press that starts while it listens: a finger already on
  the tip, or a press started during that second, never counts, however
  long it is held (five presses of about a second: two of them needed 2
  and 3 tries).  Its tip blinks all the time, listening or not.  So with
  2.0 s cycles, a touch registers about one time in two, whatever its
  length.
- **Cancel timing** (`yb-etoken-cancelprobe.log`): the call returns
  2.2 ms after a cancel that works; a cancel is ignored, without error,
  when nothing is pending or during the PIN exchange (an assertion is
  cancellable 200–310 ms after the call starts); a cancel from a second
  thread works.
- **Signals** (`yb-sigproto.log`, a prototype without hardware): a
  thread waiting in `ppoll`, as libfido2 1.17 does, is interrupted after
  0.3 s by SIGWINCH.  With every signal blocked on that thread, and a
  second thread (created after, so inheriting the block) unblocking
  SIGINT, SIGTERM and SIGHUP: the wait isn't interrupted, SIGINT is
  handled on the second thread, SIGWINCH is delivered once the mask is
  restored.

## Goals

- On Linux and an eToken, no FIDO2 request stays pending long enough
  for pcscd's read to time out: a slow or missed touch leaves the token
  working, and a missed touch says "no touch".
- On Linux, no signal interrupts a touch request; in the CLI, Ctrl-C,
  SIGTERM and SIGHUP cancel it cleanly.
- A program using yb-core can cancel a pending touch request.
- No breaking change to yb-core's public API: yb and yb-core 0.8.2,
  libyubiblob 0.7.2, ABI unchanged.

## Non-goals

- Recovering a token already locked up (another program killed
  mid-request, a host stall): a later spec.
- macOS (cancelling from a second thread is unmeasured there) and
  Windows (no FIDO2): unchanged.
- Cancel-on-signal in libyubiblob, and the cancel in its C interface.

## Specification

A **touch request** is one call of `Device::hmac_secret` or
`Device::make_credential` that waits for a touch.  Their signatures
don't change.

### S1. Touch cycles (Linux, eToken)

When `pairing::open_etoken` has marked the device as an eToken, a touch
request runs as a series of cycles; otherwise as one call, as today.

- **A cycle** is one libfido2 call, PIN exchange included (a correct
  PIN spends no try).  A scoped timer thread cancels it
  (`fido_dev_cancel`) 2.0 s after it started, then every 100 ms until
  the call returns.  It never cancels in a cycle's first 500 ms, so a
  cancel can't fall between the request's frames (measured cancellable
  from 200–310 ms, on a smaller request than yb's).  The timer is joined
  before the next cycle.  At worst a CCID command waits about 2.0 s,
  1 s under libccid's timeout.
- **The next cycle** starts at once, with the same inputs.  Only the
  touched makeCredential creates a credential (not resident).
- **The series ends** with the first result or error other than
  `FIDO_ERR_KEEPALIVE_CANCEL`; with `Fido2Error::NoTouch` after 30 s of
  cycles; or with `TouchInterrupted` on `cancel_touch()` (S2).
- **Backstop**: `fido_dev_set_timeout(10 s)`, set by `open_etoken`
  only (it applies to every call on the device; a YubiKey keeps its own
  30 s touch wait).  If a call
  ever runs that long (every cancel ignored), yb cancels once more,
  keeps the device open for 1 s so the token can deliver its last frame,
  and returns the error.
- **The touch.**  Each cycle listens only after about 1 s, and the
  eToken counts only a press that starts while it listens (its tip
  blinks all the time): a touch registers about one time in two.  Before
  its first eToken touch prompt, the CLI prints once `(eToken: if your touch isn't taken, touch again)`.  The cycles
  stay at 2.0 s: the CCID side is blocked from the request's start, and
  2.0 s keeps about 1 s of margin under libccid's timeout (2.5 s would
  raise the odds to about 60% for half the margin).  A token-side fix
  (listening sooner, or remembering an early press) is asked of Thales.
- **The bindings** (`ffi.rs`) gain `fido_dev_set_timeout`,
  `FIDO_ERR_RX` and `FIDO_ERR_KEEPALIVE_CANCEL`; negative codes print in
  decimal.
- **Wording**: `Fido2Error::NoTouch`'s text is unchanged; for an
  eToken, the CLI and libyubiblob render it as `no touch on the eToken
  in time: nothing was changed`.  The CLI keeps the family in a `static
  OnceLock`, as it does `FIRMWARE`, also for `yb fsck`'s report lines.
- **Threads**: the timer reaches the device through a crate-private
  `Send` wrapper of its pointer, used only for `fido_dev_cancel`.
  Calling it while another thread is inside libfido2 is outside
  libfido2's documented thread safety; it works because it only writes
  one frame.  An accepted risk.

### S2. Signals and cancelling (Linux, any device)

A touch request (an eToken's whole series, or a YubiKey's one call)
holds a process-wide mutex: one touch request at a time, poison-tolerant,
not reentrant (a host must not start one from `on_touch`).  A state
`Idle | Pending | Interrupted(signo)` lives in one atomic.

1. The state becomes `Pending`.
2. The calling thread blocks all signals but the synchronous ones
   (`sigfillset`, then `sigdelset` SIGSEGV, SIGBUS, SIGILL, SIGFPE,
   SIGABRT, SIGTRAP, so a crash still reports), with `pthread_sigmask`:
   it covers the whole libfido2 call, where `fido_dev_set_sigmask` only
   covers its `ppoll`.
3. Each cycle's timer, or on a YubiKey a watcher thread, inherits the
   block and, first thing, unblocks SIGINT, SIGTERM and SIGHUP if the
   host opted in with `cancel_touch_on_signals()`.  On `Interrupted`, it
   cancels at once (after the cycle's first 500 ms), without waiting for
   the 2.0 s mark.  A signal that comes between two cycles waits for the
   next timer.
4. At the end, the state is swapped back to `Idle`; if it was
   `Interrupted`, the request returns `TouchInterrupted`, even with a
   result in hand (the user asked to stop).
5. Then the mask is restored: held signals are delivered with no touch
   pending.  Without the opt-in, a signal waits for the request's end
   (at most about 30 s) in a single-threaded host.

**New in yb-core** (`fido2`), all safe from a signal handler:
`cancel_touch()` and `cancel_touch_by_signal(signo)` (`Pending` →
`Interrupted`, one compare-and-swap, returning whether a request was
pending), `touch_pending()`, `cancel_touch_on_signals()`; and a
standalone error type, `pub struct TouchInterrupted { pub signal:
Option<i32> }` (not a variant of `Fido2Error`, which isn't
`#[non_exhaustive]`).  They exist wherever `fido2` builds, so
libyubiblob's builds don't diverge; off Linux they are inert
(`cancel_touch()` returns false).

**The CLI** opts in at startup and registers SIGINT, SIGTERM and SIGHUP
with `signal-hook` (already in `Cargo.lock`), unless inherited as
ignored (`nohup`).  Its handler:

- already `Interrupted` (a second signal): `write(2)` a message and
  `_exit(128 + sig)`.  The message is chosen once, right after the
  device is opened, into a static: `yb: interrupted during a touch
  request`, plus `; the eToken may need a replug` on an eToken;
- else `cancel_touch_by_signal`; if no request was pending, the
  signal's default action (`emulate_default_handler`).

On `TouchInterrupted` the CLI says `interrupted: nothing was changed`
and exits with 128 + the signal.  The PIN prompt is unaffected
(crossterm reads Ctrl-C as a key).  `yb fsck --seals` propagates
`TouchInterrupted`, from its first touch and from its loop over the
blobs, instead of making them report lines.  libyubiblob maps it to
`YUBIBLOB_ERR_NO_TOUCH`.

### S3. No card connection during a touch

No PIV call, connection or card lock from `on_touch` to the end of the
touch request: it would be an outstanding CCID command of yb's own.
True of every path today; it becomes a rule, with a test.

### S4. Tests

The FIDO2 emulator is reworked so requests can stay pending:

- its own thread and channels instead of `thread_local!`, and a handle
  per emulator, so the timer's cancel reaches the right one;
- requests that need a touch (makeCredential, getAssertion with `up`)
  are held, with keepalives, until a scheduled touch, a `CANCEL`
  (answered with a CBOR status 0x2D) or a timeout (`CTAPHID_ERROR
  0x2F`); modes that ignore early or all cancels;
- a record of pending times and frames;
- the socket transport (`fido2/socket.rs`) uses `&UnixStream`, not
  `&mut`, since the timer's cancel writes from another thread;
- the cycle, limit and backstop durations are a crate-private field of
  `Device`, set by a test-only method (tests run in parallel), and
  through `YB_TOUCH_TIMING` (read in `test-fixture` builds only, beside
  `YB_FIDO2_SOCKET`) for a spawned `yb`; short, since the mutex
  serializes touch requests.

Tests:

- **cycles**: no request pending longer than a cycle plus 100 ms; a
  touch caught with one prompt; no touch gives "no touch" at the limit;
  no cancel in the first 500 ms; the backstop; a YubiKey makes one call;
- **cancel**: `cancel_touch()` from another thread, on an eToken and a
  YubiKey; a cancel racing a result; two threads serialized;
- **mask**: a `harness = false` test binary, named so
  `scripts/check-invariants` finds it, repeating the prototype's checks
  with the real code (SIGWINCH and SIGINT, handlers installed first);
- **CLI** (a spawned `yb`, the signal sent while the emulator reports a
  request pending): SIGINT, SIGTERM, SIGHUP cancel and exit 130, 143,
  129; a second signal exits at once; default actions outside a touch;
  `nohup`; `fsck --seals` stops; the eToken wording;
- `yb store -e` and `yb format` with a slow and a missed touch; S3 on
  every touch path, libyubiblob included;
- **by hand** on 433RFL61, read paths only (its management key is
  deactivated; never 605NBN60): a slow touch, a missed touch, Ctrl-C
  and a terminal resize during `yb fetch` and `yb fsck --seals`; a
  finger kept on the sensor across a gap; `cancel_touch()` at 300–500 ms
  into yb's real assertion, repeated and under load, the PIV side
  checked after; KeePassYB with a slow touch.

### S5. Documentation

A new `docs/etoken.md`: the defect, the cycles (touching again), Ctrl-C,
and that a token already locked up needs a replug.  The README points
to it.

## Invariants

- New **0027**: yb holds no card connection while it waits for a touch
  (S3).
- New **0028**: no FIDO2 request on an eToken stays pending past one
  cycle, and none is abandoned (S1, S2).  Limits: Linux; the backstop;
  a second signal; a process killed outright, including a libyubiblob
  host that exits on a signal handled by another thread.
- Extended **0026**: the cycles spend no PIN try.
- Spec 0064 takes 0029; spec 0062 (draft) takes 0030 and 0031.

## Release

0.8.2 from `main`, as 0.8.1 was (the version set to 0.8.2 for the
release commit and tag, then back to 0.9.0-dev).  Before it: `cargo semver-checks`
(nixpkgs) on yb-core and yubiblob against `v0.8.1`, and a diff of the
generated `yubiblob.h`.

## Follow-ups

- **Recovery** of a locked-up token: spec 0064, also in 0.8.2.  Its
  first notes: at device discovery
  (today `list_devices` drops a locked-up reader), drain the FIDO2 side,
  `USBDEVFS_RESET`, a udev rule.  Starting points: what PC/SC shows of a
  locked-up token (`yb-etoken-testD2.log`), a reset that recovered it
  (`yb-etoken-testE.log`), resets that didn't after an abandoned request
  (journal, 08:43–08:55), a harmless probe command (`yb-etoken-fd.log`).
- libyubiblob: expose `cancel_touch()` (KeePassYB's Cancel button).
- macOS cycles, after measuring the cancel there.
- `pairing::touch_select` (choosing among YubiKeys by touch) returns on
  a `touched()` error without cancelling the other keys' requests;
  harmless on YubiKeys, to fix separately.
- gemkey-guide §12.1c says libccid's timeout is about 3.3 s; the
  journal shows 3.0 s (`DEFAULT_COM_READ_TIMEOUT`): tell claude-ida.
- Report to libfido2 (its touch-status poll ignores `CTAPHID_ERROR`);
  add these results to the Thales report (`~/code/cdi-1.txt`).
