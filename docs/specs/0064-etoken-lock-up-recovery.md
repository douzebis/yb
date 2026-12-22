<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0064 — recovering a locked-up eToken

**Status:** ready
**App:** yb
**Implemented in:** <!-- YYYY-MM-DD, fill after implementation -->

## Problem

Spec 0063 stops yb from locking up an eToken, but other causes remain:
another program's FIDO2 request left waiting for a touch (a browser's
WebAuthn login), a process killed during a touch, a host stall.  The
token's USB bridge is then wedged until it is replugged, and yb only
says `no connected security key has the requested serial number`:
`HardwarePiv::list_devices` drops a reader it can't open.

## Evidence

On eToken 433RFL61, 2026-12-22; logs in `/tmp` and the pcscd journal.

- **Root cause** (spec 0063; claude-ida, gemkey-guide §12.1c): a
  second CCID command sent while a FIDO2 request is pending wedges the
  bridge; a request abandoned without a cancel keeps the CCID side
  blocked and may leave a stale HID frame that swallows the next
  CTAPHID `INIT`.
- **pcscd running through the lock-up** (`yb-etoken-R1.log`; the
  resets in the kernel journal at 12:19:32 and 12:21:54, and test E):
  the reader is listed as `UNAVAILABLE`.  Drain (a throwaway
  `INIT` on the token's `hidraw`, then a real one, answered in 2 ms),
  then `USBDEVFS_RESET`: back in 1.9 s, same USB address, same reader
  name, the running pcscd uses it again.
- **pcscd started after the lock-up** (`yb-etoken-R2.log`, and test F):
  its setup of the token fails (`RFAddReader() … init failed`, about
  15 s, during which listing readers blocks) and no reader is listed.
  Drain and reset fix the token, but that pcscd never lists it again (a
  reset that keeps the USB address sends no hotplug event); a pcscd
  started afterwards lists it at once.
- **A direct probe, pcscd stopped** (`yb-etoken-rawA.log`,
  `yb-etoken-rawB.log`): one `PC_to_RDR_GetSlotStatus` on the token's
  CCID interface (class 0x0b; bulk OUT 0x02, IN 0x83), through usbfs:
  - healthy: answered in 0.8 ms;
  - wedged: the bulk-OUT isn't accepted (`ETIMEDOUT` after 1 s);
  - a second command, while an earlier one is unanswered: accepted, and
    the bridge returns the earlier reply first, then wedges
    (gemkey-guide §12.1c; `yb-etoken-rawC.log`, A′ then B);
  - another process waiting for a touch: the command is accepted, with
    no answer in 1 s (**busy**);
  - wedged, then drain and reset: answered in 0.9 ms; pcscd, started
    afterwards, lists the token with no failed setup.  Stopping pcscd
    then drain and reset also cleared a token that a running pcscd had
    failed to set up (`rawfix`, after `yb-etoken-rawC.log`).
- **Busy, resolved without writing** (`yb-etoken-rawD.log`): keeping
  the token's `hidraw` open read-only while reading the answer to that
  same command:
  - another process's live touch request was undisturbed (its cancel
    answered at 12.1 s) and the command was answered when it ended;
  - an abandoned request (its process exited without a cancel) ended at
    the token's 30 s timeout once `hidraw` was open (the kernel reads the
    HID interface again), and the command was answered at 27.8 s.
- **Writing to the FIDO2 side while a request is live breaks it**
  (`yb-etoken-rawC.log`): a CTAPHID `INIT` sent during another process's
  touch request was answered, after which that process's cancel got no
  answer and the CCID side stayed blocked.
- **With pcscd running**, claiming the CCID interface fails with `EBUSY`
  (pcscd holds it), and nothing is sent to the token.
- Writing to `/dev/bus/usb/BBB/DDD` (`root:pcscd 0664`) is needed for the
  probe and the reset: a read-only handle gets `EPERM`.

## Goals

- On Linux, every yb command and libyubiblob call notices a locked-up
  eToken when it lists the security keys, and, with yb's udev rule,
  recovers it and carries on.
- Without the rule, or when recovery fails, yb says what is wrong and
  what to do, instead of "no connected security key".
- yb never resets an eToken that answers or that another program is
  waiting on, never writes to its FIDO2 side while a request may be live,
  and its probe never sends a second command.
- No breaking change to yb-core's public API; released with spec 0063
  as yb and yb-core 0.8.2, libyubiblob 0.7.2, ABI unchanged.

## Non-goals

- A lock-up during a command, after its discovery: the command fails as
  today, and the next one recovers the token.
- Making a running pcscd list again a token it failed to set up.
- macOS and Windows.

## Specification

### S1. Where

On Linux, before the first PC/SC call of a discovery (which starts
pcscd through socket activation): at the start of
`HardwarePiv::list_readers`, which `list_devices` and `yb
list-readers` both call first; once per process run of discovery.  It
looks at each USB device in `/sys/bus/usb/devices` with `idVendor`
`08e6` and `idProduct` `34d2` (the eToken Fusion, not Gemalto's
readers); its CCID interface (class 0x0b, bulk endpoints) and `hidraw`
node are found from sysfs too.  It costs a sysfs scan and, for a
healthy eToken, about 1 ms.  The simulated eToken runs it only when the
fixture file gives it simulated operations (S6).

A notice hook, `piv::set_recovery_notice(impl Fn(&str) + Send + Sync +
'static)`, gets the messages of S2 and S3 while they happen; the CLI
prints them, libyubiblob sets none.

### S2. The check

1. Open the device's usbfs node for writing and claim its CCID
   interface.
   - Both succeed (pcscd doesn't hold the interface): **the direct
     probe**: one `PC_to_RDR_GetSlotStatus` with a sequence number,
     1 s for each direction.  A reply with that sequence number:
     **healthy**.  A reply with another one: **wedged** (the bridge
     held an older command: a yb killed in its busy wait).  The command
     not accepted within 1 s: **wedged**.  Accepted, unanswered:
     **busy**: yb opens the token's `hidraw` read-only (writing nothing)
     and keeps reading the reply to that same command for up to 35 s,
     the notice saying `the eToken is busy (another program may be
     waiting for a touch on it)…`; meanwhile the calling thread blocks
     SIGINT, SIGTERM and SIGHUP, as for a touch request (spec 0063 S2:
     the CLI's first signal is held, a second one exits).  The reply:
     **healthy** (a live request ended, or an abandoned one timed out).
     Still none, past the token's own 30 s: **wedged**.  Then the
     interface is released.  Never a second command.
   - The claim fails with `EBUSY` (pcscd holds it): **through PC/SC**:
     the reader whose name carries the device's USB serial
     (`usb_serial_from_reader`), its zero-timeout status:
     `UNAVAILABLE` or `MUTE` is **wedged**; any other is **healthy**.
     No such reader (the listing may first wait for pcscd's setup,
     about 15 s): yb tries the claim once more; if it now succeeds
     (pcscd gave up on the token), the direct probe as above; else
     **unknown**.
   - The open fails (`EACCES`, `EPERM`: no udev rule): **through PC/SC**
     as above, without recovery: wedged, or no reader while the device
     has been connected for 3 s or more (`power/connected_duration` in
     sysfs), is **locked up, no access**.
2. Healthy or unknown: nothing more; discovery goes on.
3. After discovery, an eToken that got the direct probe but has no
   PC/SC reader with its serial is **not listed**: pcscd runs without
   it (its setup failed earlier, or yb's claim was in its way).

### S3. Recovering a wedged eToken

1. **Drain** its FIDO2 side, on its `hidraw` node: a throwaway CTAPHID
   `INIT`, everything read for 500 ms ignored; then a real `INIT`,
   answered within 1 s.  A failed drain doesn't stop the reset.  Only a
   wedged token is drained: no request can be live on it any more.
2. **Reset**: `USBDEVFS_RESET` on the usbfs node, the notice saying `the
   eToken stopped answering (a known eToken defect); resetting it…`.
3. **Back?**  The direct probe again if the interface was free, else
   PC/SC every 250 ms for at most 5 s: healthy goes on with discovery.

### S4. When yb can't fix it

Discovery remembers, in the PIV backend (`HardwarePiv`), an eToken
that is locked up with no access, not listed, or not back after a reset;
`Context::new` reaches it through a provided `PivBackend` method,
`unavailable_etoken()`, hidden from the documentation (an addition, not
a breaking change; a process-wide table would mix the parallel tests'
simulated eTokens, which share one USB serial).  When `Context::new` then finds no
security key, or not the one requested (`select_device`), its error is
a new error type, `EtokenUnavailable`, built as `YbError` is (message
and fix lines, through the catalog):

- no access: `the eToken stopped answering (a known eToken defect,
  often after a touch left waiting by another program).  Try: replug
  it, or run 'sudo usbreset 08e6:34d2' (a replug is surer).  To let yb
  fix it itself, install yb's udev rule (see docs/etoken.md).`;
- not back after a reset: `the eToken stopped answering and yb couldn't
  reset it.  Try: replug it.`;
- not listed: `pcscd doesn't see the eToken.  Try: replug it, or run
  'sudo systemctl restart pcscd'.`

libyubiblob maps `EtokenUnavailable` to `YUBIBLOB_ERR_REPLUG` (its
`from_error` finds it in the error chain), whose doc comment (from
which the header is generated) widens from "3 wrong FIDO2 PINs in a
row" to "the security key must be replugged (3 wrong FIDO2 PINs in a
row, or an eToken that stopped answering)".  That reaches
`yubiblob_open` and the calls that check their device;
`yubiblob_list_devices` still returns the devices it finds (an empty
list, for a locked-up token alone).  A libyubiblob call can wait up to
35 s in the busy case, with no notice.

### S5. The udev rule

`contrib/udev/70-yb-etoken.rules`, for the eToken Fusion only:

```
# Thales eToken Fusion (yb, specs 0054 and 0064), for the logged-in user:
# its FIDO2 interface, which older systems' rules don't tag,
KERNEL=="hidraw*", SUBSYSTEM=="hidraw", ATTRS{idVendor}=="08e6", ATTRS{idProduct}=="34d2", TAG+="uaccess"
# and its USB device, which yb probes and resets if the token locks up.
SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device", ATTR{idVendor}=="08e6", ATTR{idProduct}=="34d2", TAG+="uaccess"
```

`uaccess` serves the active local seat (systemd-logind); elsewhere
(an SSH session, no logind) `GROUP="pcscd"` with the user in that group.
`docs/etoken.md` (spec 0063) says how to install it, on NixOS through
`services.udev.extraRules`; the README's own hidraw rule is replaced by
a pointer to it.

### S6. Code and API

- A crate-private trait for the operations (sysfs scan, usbfs open,
  claim, bulk transfers, reset, `hidraw` drain, the PC/SC status),
  implemented for real and by a simulation for the tests.
- Public additions only: `piv::set_recovery_notice`,
  `EtokenUnavailable`, and the hidden provided method
  `PivBackend::unavailable_etoken`.  The check lives inside
  `list_readers`; nothing else changes.
- The fixture file can give the simulated eToken a simulated lock-up
  (`lock_up` in its state: the bridge, pcscd, the access, the reset's
  outcome, and a record of what yb did), so S7's tests go through
  `Context::new` and libyubiblob.

### S7. Tests

- With the simulation, each verdict of S2 and its outcome: healthy and
  busy are never drained nor reset, and busy writes nothing to the
  FIDO2 side; busy resolving within 35 s goes on, busy past 35 s is
  recovered; a reply with another sequence number is wedged; the direct
  probe sends exactly one command; a healthy probe without a PC/SC
  reader gives "not listed"; the claim retried after an empty listing; wedged is drained, reset and listed; a failed reset, no
  access, and reset-not-listed give S4's messages through
  `Context::new` and libyubiblob (`YUBIBLOB_ERR_REPLUG`); a YubiKey is
  untouched.
- By hand on 433RFL61 with yb itself, with and without the udev rule: a
  missed touch left by another process with pcscd running (R1), then
  `yb ls`; the same after pcscd has restarted (R2); a touch request
  pending in another process, and one abandoned, with pcscd stopped
  (busy); a browser's WebAuthn login left untouched, then `yb ls`.

## Invariants

- New **0029**: yb never resets an eToken that answers or that another
  program waits on, writes nothing to its FIDO2 side unless it is
  wedged, and its direct probe sends one command at most (S2, S3), with
  S7's simulation tests.  Limits: the PC/SC path trusts pcscd's
  `UNAVAILABLE`/`MUTE`; a yb killed outright (SIGKILL, a second signal)
  during the busy wait leaves its command outstanding, and the next
  probe is then a second one (it reads the old reply, says wedged, and
  recovers).  (Spec 0062, a draft, moves to
  0030 and 0031.)

## Release

With spec 0063, in 0.8.2.

## Follow-ups

- Recovering during a command, not only at discovery.
- The yb package installs the udev rule (`$out/lib/udev/rules.d/`), so a
  NixOS user only adds `services.udev.packages = [ pkgs.yb ];`: a change
  to the nixpkgs recipe beyond version and hashes, so a separate PR
  after 0.8.2.
- libfido2: add the eToken Fusion (`08e6:34d2`) to its udev rules
  (`70-u2f.rules`), for systems whose systemd doesn't tag FIDO devices.
- macOS.
