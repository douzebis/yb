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
  before pcscd's question can wedge the token.  Between two rounds there
  is a short gap (a fifth of a second, while yb repeats the FIDO2 PIN
  exchange): a quick tap that lands in it is lost, and the tip stops
  blinking meanwhile.  That's why yb says, before its first touch:

  ```
  (eToken: if a touch isn't taken, touch again)
  ```

- **A missed touch** ends after 30 seconds with `no touch on the eToken
  in time: nothing was changed`, and the token keeps working.
- **Ctrl-C** (or SIGTERM, SIGHUP) while yb waits for a touch cancels the
  request cleanly, and yb says `interrupted: nothing was changed`.  A
  second Ctrl-C exits at once, but may leave the token needing a replug.

## A token that is already locked up

If the token stopped answering anyway (another program left a touch
waiting, a program was killed during a touch), yb can't see it: replug
it.
