<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# The Thales eToken Fusion and touches

## The defect

While the eToken waits for a touch (its tip blinks), its PIV side
answers nothing.  On Linux, pcscd keeps asking the token for its status;
when the wait lasts more than a few seconds, pcscd's second question
wedges the token's USB connection, and only a replug brings it back.
Any program that asks the eToken for a touch can cause it: yb, KeePassYB,
a web browser's login with the token.

## What yb does about it (yb 0.8.2, spec 0063)

- **Touches in short rounds.**  yb asks for a touch for 2 seconds at a
  time, cancels and asks again, for up to 30 seconds.  Each request ends
  before pcscd's question can wedge the token.  But each round starts
  with about a second of the token's own work (the FIDO2 PIN exchange and
  its checks) before it listens, and the token counts only a press that
  starts while it listens; its tip blinks all the time, so you can't
  tell.  About one touch in two is lost that way, whatever its length.
  That's why yb says, before its first touch:

  ```
  (eToken: if your touch isn't taken, touch again)
  ```

  These are defects of the token, reported to Thales.

- **A missed touch** ends after 30 seconds with `no touch on the eToken
  in time: nothing was changed`, and the token keeps working.
- **Ctrl-C** (or SIGTERM, SIGHUP) while yb waits for a touch cancels the
  request cleanly, and yb says `interrupted: nothing was changed`.  A
  second Ctrl-C exits at once, but may leave the token needing a replug.

## A token that is already locked up (yb 0.8.2, spec 0064)

Another program can still lock the token up: a browser's login left
waiting for a touch, a program killed during a touch.  When yb starts, it
looks at the eTokens plugged in, before pcscd uses them:

- a locked-up token is reset (its USB connection, as a replug does), and
  yb carries on, saying `yb: the eToken stopped answering (a known eToken
  defect); resetting it…`;
- a token another program is waiting on (its tip blinks) is never reset:
  yb says `yb: the eToken is busy (another program may be waiting for a
  touch on it)…` and waits up to 35 seconds for that program to be done;
- when yb may not reset the token, it says so and what to do, instead of
  "no connected security key".

To reset the token, yb needs write access to its USB device, which only
root has by default.  Install yb's udev rule, which gives it to the
logged-in user (it also gives access to the token's FIDO2 interface,
which libfido2's rules don't list on older systems):

```sh
sudo cp contrib/udev/70-yb-etoken.rules /etc/udev/rules.d/
sudo udevadm control --reload
sudo udevadm trigger    # or replug the token
```

yb's package installs the rule in `lib/udev/rules.d`.  On NixOS, with a
yb package that ships it (the staged recipe in `nixpkgs/`, until nixpkgs
has it), add `services.udev.packages = [ pkgs.yb ];`; otherwise add the
rule's lines to `services.udev.extraRules`.

The rule uses `uaccess`, which serves the user of the active local seat
(systemd-logind): the person logged in at the machine, while they are.
Over SSH, or without logind, there is no such seat: give the eToken, and
only it, to a group you are in with an ACL, by adding to the rule's
second line

```
RUN+="/usr/bin/setfacl -m g:plugdev:rw $env{DEVNAME}"
```

(on NixOS, `${pkgs.acl}/bin/setfacl`).  Don't add users to the `pcscd`
group instead: libccid's rules give that group raw access to every
smart-card reader's USB device, not only the eToken's.

### For administrators

- On employees' workstations, deploy the rule as it is (`uaccess`),
  through your device management rather than by hand.
- A personal token belongs at its owner's workstation: avoid using one on
  shared or SSH-only machines.  Where one must be, use a dedicated
  account and the eToken-only ACL above, as a documented exception.
- What the rule grants is resetting or disturbing the eToken's USB
  connection (what a replug does); the token's PINs, keys and FIDO2
  credentials stay protected by the token.
- Without the rule, nothing breaks: yb says what to do instead.

Without the rule, a locked-up token needs a replug, or `sudo usbreset
08e6:34d2`.
