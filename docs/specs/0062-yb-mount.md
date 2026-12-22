<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0062 — `yb mount`: the store as a directory

**Status:** draft
**App:** yb
**Implemented in:** <!-- YYYY-MM-DD, fill after implementation -->

## Problem

A store is used through yb's own commands: `yb ls`, `yb fetch` to a file
or stdout, `yb store` from one, `yb rm`.  Any other program has to go
through a copy:

```
yb fetch notes.txt -o /tmp/notes.txt && vim /tmp/notes.txt && yb store /tmp/notes.txt
```

That is slow to type, and the copy in `/tmp` is plaintext on disk, which
is what the store was meant to avoid.  KeePassYB has its own integration
(libyubiblob), but other programs (an editor, `ssh -i`, `gpg --import`,
a script reading a token) don't.

## Goals

- `yb mount <MOUNTPOINT>` shows the store of the selected security key
  (YubiKey 5 or eToken Fusion) as a flat directory: one regular file per
  blob, with its name, size and modification time; programs read, write,
  create, rename and delete files there as usual.
- **Mounting takes the PIN and one touch** (none with `--read-only`):
  the management key, cached for the session (spec 0056 S5).
- Listing, attributes and reading unencrypted files take **no touch and
  no PIN**.
- **Each encrypted file costs one touch the first time it is read**, and
  is then kept in memory until unmount: reading it again takes no touch.
  (The same touch opens a second encrypted file not read yet, S4.)
- Writing an encrypted file takes one touch; an unencrypted one, none.
- On an eToken, a touch asked by a read can't wedge it (S4a).
- Each file write reaches the key **whole or not at all**, at once, at
  `close` (or `fsync`): the store never holds half a file (invariant
  0001), and a write whose touch comes too late fails with `EACCES`
  and changes nothing.
- No plaintext reaches the disk or the kernel's page cache (S6).
- Unmounting (Ctrl-C, `fusermount3 -u`, removing the key) loses no
  committed data and leaves the store consistent.
- The nixpkgs recipe stays unchanged (no new build input), so r-ryantm
  keeps updating it.

## Non-goals

- Directories, symlinks, hard links, extended attributes, devices: the
  store is flat.
- Legacy stores: `yb mount` refuses them ("a legacy store: reformat it
  with `yb format` to mount it").
- Windows (WinFsp).  macOS comes in a later spec, through FUSE-T (no
  kernel extension); this one is Linux only.
- Editor swap and backup files (`.notes.txt.swp`, `notes.txt~`): they
  are files like any other, each a write to the key (and a touch when
  encrypted).  Keeping them off the key is the editor's setting
  (`vim -n`, `set nobackup nowritebackup`), which the documentation
  shows.
- Running in the background (a daemon), and prompts outside the terminal
  (desktop notifications).
- Access by other users (`allow_other`).
- Partial writes to the key: a file is always rewritten whole.
- Deferred writes (write-behind): each commit goes to the key at once.

## Specification

### S1. Command

```
yb [--serial <SERIAL>] mount [OPTIONS] <MOUNTPOINT>
```

- `<MOUNTPOINT>`: an existing empty directory owned by the user.
- `--read-only`: no write is possible; the management key isn't
  unwrapped (one touch fewer at mount, S2).
- `--no-compress`: as `yb store --no-compress`.
- Files **created** through the mount are always stored encrypted; a
  rewritten file keeps its own encryption.
- The global options apply: `--serial`, `--reader`, `--quiet`,
  `--pin-stdin`, `--allow-low-pin-attempts`; the device picker when
  several keys are connected and no `--serial` is given.

`yb mount` runs **in the foreground**: its terminal shows the prompts
(PIN, touches) and a line per write.  Ctrl-C or SIGTERM unmounts and
exits; so does `fusermount3 -u <MOUNTPOINT>`.

### S2. Mounting

1. Select the device; read the store (refuse: no store, legacy store).
2. Ask for the PIN ("PIN:").
3. Unless `--read-only`: one touch unwraps the management key.  Its
   assertion's second salt opens one encrypted blob (S4's choice), if
   any.
4. Mount, and print:
   ```
   PIN: ●●●●●●
   Touch your YubiKey…
   Mounted YubiKey 32283437 on /home/me/yb (5 files, 31,204 bytes free).
   Ctrl-C to unmount.
   ```
   A missed touch or a wrong PIN: nothing is mounted, and the terminal
   says why.

**For the whole session**, until unmount, yb keeps in zeroized memory
locked against swapping: the PIN, the management key (checked against
the card before each write, invariant 0015), and the plaintext of each
blob read.  The PIN is never tried with few attempts left (invariant
0017).  The process is made non-dumpable (no core dump, no ptrace by
other processes of the user).

### S3. What the directory shows

| Item | Value |
|---|---|
| Root | a directory, mode `0700`, owned by the user |
| Each blob | a regular file, mode `0600`, owned by the user, `nlink` 1 |
| Size | the blob's plain size |
| `mtime`, `ctime`, `atime` | the blob's modification time |
| `statfs` | the store's capacity and free space (`df` works), name length 255 |

Names are blob names: at most 255 bytes, no `/` or NUL, so every name
the kernel accepts fits except longer ones (`ENAMETOOLONG`).

### S4. Reading

- **Unencrypted file:** read from the key at its first `open` (no touch,
  no PIN, invariant 0019; its seal checked with the cached management
  key), then from memory.
- **Encrypted file, first read:** its `open` takes one touch; the
  terminal shows `Touch your YubiKey… (cat wants notes.txt)` (the
  program's name from the request's process ID).  No touch within the
  timeout: the `open` fails with `EACCES`, and the next `open` asks
  again.  The decrypted content is then kept until unmount.
- **Two per touch:** an assertion carries two `hmac-secret` salts, so
  each touch also opens one more encrypted blob not read yet, the most
  recently modified one.  Reading every encrypted file of a store with
  E of them takes at most ⌈E / 2⌉ touches in all.
- **Every later read** is served from memory: no touch, no access to
  the key.
- A blob that fails its integrity check: `EIO`, and the terminal names
  it (as `yb fetch` reports it).
- **Changes by other programs** (`yb`, KeePassYB) while mounted: the
  store's metadata is reread (under the card lock, spec 0048) when an
  operation finds it older than 1 second; the kernel caches entries and
  attributes for 1 second too.  A blob removed, added or rewritten
  shows so; its cached content is dropped, and the next read is a first
  read again.

#### S4a. Touches on an eToken

A missed or slow touch can wedge an eToken's CCID side until it is
replugged, and a read can come from a program the user didn't start (a
file indexer).  On an eToken, yb cancels its touch request
(`CTAPHID_CANCEL`, `fido_dev_cancel`) **before the eToken's own touch
timeout**, if that keeps the CCID side working (Open questions: to be
established on the token first).  Until it is, every touch on an
eToken is confirmed first at yb's terminal:
`cat wants notes.txt: press Enter, then touch the tip of the eToken.`
The request reaches the token only after Enter; no Enter within 30
seconds: `EACCES`, and the token is not contacted.

### S5. Writing

- Writes (`write`, `truncate`, `O_TRUNC`, `create`) go to the file's
  in-memory copy.  A `write` that would make the file larger than the
  store can hold fails with `ENOSPC` right away.
- **Commit, at once:** at `flush` (each `close`) and `fsync`, a modified
  file is stored whole, as `yb store` would, in one write pass under the
  card lock.  The terminal shows `Stored notes.txt (1,204 bytes).`
  - Encrypted file: one touch (a fresh salt, spec 0028); the terminal
    shows `Touch your YubiKey… (vim saves notes.txt)` (the program's
    name from the request's process ID).
  - Unencrypted file: no touch.
- **A failed commit changes nothing on the key**, and `close` or `fsync`
  returns the error:
  - no touch within the FIDO2 timeout: `EACCES`;
  - the store is full: `ENOSPC`;
  - **conflict**, the blob changed on the key since it was read
    (another program's write): `EIO`, and the terminal says so; nothing
    is overwritten (`unchanged_since`, spec 0049);
  - other failures: `EIO`.

  The in-memory copy keeps the program's version, so a later `fsync` or
  save retries.
- `mtime` set by `utimensat` is kept for the next commit of that file;
  on an unmodified file it is ignored (no rewrite just for a time).
- `chmod`, `chown`: accepted and ignored when they ask for the modes of
  S3, else `EPERM`.

### S6. Plaintext

- The plaintext of the blobs read, and written data, is held only in
  yb's memory, locked against swapping and zeroized when dropped.
- Every file is opened in **direct I/O** mode: the kernel keeps no copy
  in its page cache.
- It is all dropped at unmount and when the key is removed (S8).
- While mounted, any program of the user can read a file already read
  without a touch, as with an unlocked vault; the documentation says
  so, and that unmounting locks it again.

### S7. Renaming and deleting

- `unlink`: removes the blob (no touch).
- `rename`: the name is authenticated with the blob (spec 0028), so a
  rename rewrites it: an unencrypted blob is resealed (no touch); an
  encrypted one is re-encrypted with one touch, whose assertion also
  opens it if it wasn't read yet (its salt and the new one).
  Renaming over an existing file (an editor's safe save) stores the new
  blob and removes both old ones in one write pass: interrupted, the
  target holds its old or its new content (invariant 0001).
- `mkdir`, `symlink`, `link`, `mknod`, xattrs: `EPERM` or `ENOTSUP`.

### S8. The key goes away

- Removing the security key, or another device appearing in its reader
  (invariant 0007), unmounts and exits: open handles fail with `EIO`,
  and the caches (PIN, management key, plaintext) are dropped.  The
  terminal says which files had uncommitted changes.
- At a normal unmount, files with uncommitted changes are committed
  first (with their touches), and the terminal says so.

### S9. Implementation notes

- The `fuser` crate (0.23) without its `libfuse` feature: pure Rust,
  mounts through the `fusermount3` helper at run time, so the build
  needs no new library and the nixpkgs recipe is unchanged.  `yb mount`
  says so when `fusermount3` is missing.
- Two blobs per assertion: a yb-core function that opens two blobs (or
  unwraps the management key and opens a blob) from one assertion;
  spec 0056 S4 already asks for two salts at a time.
- The filesystem logic (`StoreFs`: unlock, lookup, read, write, commit,
  rename, refresh) is separate from the `fuser` callbacks, and tested on
  the simulated YubiKey and eToken with the FIDO2 emulator.
- Linux only (`cfg(target_os = "linux")`); elsewhere the subcommand
  doesn't exist.

### S10. Tests

- `StoreFs` on simulated devices:
  - mounting takes one assertion (none read-only); a missed touch or a
    wrong PIN mounts nothing;
  - listing, attributes and unencrypted reads make no FIDO2 request;
  - an encrypted file's first read makes one assertion, which also
    opens a second encrypted file; later reads make none; E encrypted
    files read take at most ⌈E / 2⌉ assertions;
  - an unencrypted commit makes no assertion, an encrypted one exactly
    one; new files are stored encrypted;
  - `ENOSPC` at `write`; a conflicting commit refused; a commit with a
    missed touch is `EACCES` and writes nothing; an interrupted commit
    or rename leaves the old or new content (fault injection);
  - another program's write drops the cached content;
  - on an eToken without the cancel workaround, no Enter means no
    request to the token.
- A real mount in a VM test of this repository (not the staged
  nixpkgs test, which r-ryantm's updates must not change): `ls`, `cat`,
  `echo >`, `mv`, `rm`, `df` on a simulated key.
- By hand, on the test YubiKey and an eToken: vim (safe save), `cp`,
  removal while mounted.

## Invariants

- New: **0030 — a mount's plaintext stays in its locked memory** (S6):
  never on disk or in the page cache, dropped at unmount and at
  removal.
- New: **0031 — a mount asks at most one touch per encrypted blob for
  reading** (S4): once read, a blob is served from memory until unmount
  or until another program changes it.
- Extended: 0001 (a commit and a rename are whole or nothing), 0007
  (a mount acts only on its key), 0015 (every commit checks the cached
  management key), 0017 (the cached PIN is not tried with few attempts
  left), 0020 (a commit is one serializable operation).

## Open questions

1. **The eToken workaround (S4a):** does cancelling the touch request
   before the eToken's own timeout keep its CCID side working?  To
   establish on the token: its touch timeout, then cancels at several
   delays, checking PIV after each, with touch requests that need no
   PIN (no try at stake).  A wedge is undone by replugging.

## References

- Specs 0028 (the store's protection), 0048 (card lock), 0049
  (snapshots), 0056 S4–S5 (two salts per assertion, cached management
  key).
- Invariants 0001, 0007, 0015, 0017, 0019, 0020.
- `fuser`: <https://crates.io/crates/fuser>; FUSE direct I/O
  (`FOPEN_DIRECT_IO`) in the Linux kernel's FUSE documentation.
