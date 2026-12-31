<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# 0062 — `yb mount`: the store as a directory

**Status:** implemented
**App:** yb
**Implemented in:** 2026-12-22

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
- **Mounting takes the PIN and one touch**: the management key, cached
  for the session (spec 0056 S5).  With `--read-only`, the PIN alone.
- Listing and attributes take **no touch and no PIN**; so does reading,
  in a read-write mount, an unencrypted file sealed with the
  management-key salt.  **Every
  read checks the blob's seal** (S4): an unencrypted file sealed with
  its own salt costs a touch at its first read, like an encrypted one.
- **Each encrypted file costs one touch the first time it is read**, and
  is then kept in memory until unmount: reading it again takes no touch.
  (The same touch opens a second encrypted file not read yet, S4.)
- Writing an encrypted file takes one touch; an unencrypted one, none.
- On an eToken, every touch, asked by a read or a write, goes through
  spec 0063's short rounds: a slow or missed touch can't lock it up
  (S4a).
- Each file write reaches the key **whole or not at all**, at once, at
  `close` (or `fsync`): the store never holds half a file (invariant
  0001), and a write whose touch comes too late fails with `EACCES`
  and changes nothing.
- **Everything is cached for the whole session**, until yb exits: the
  PIN, the management key, and each blob's content once read (lazily,
  at its first `open`).  Nothing expires; a cached content is dropped
  only when another program changes that blob (S4b).
- **Other programs' changes are seen at the moments that matter**
  (close-to-open, S4b): an `open` gets the blob's current version, a
  commit never overwrites a change it didn't see, and editors' own
  "changed on disk" checks work (S5a).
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
- Shared memory maps: with direct I/O, `mmap(MAP_SHARED)` fails
  (`ENODEV`), so programs that need it (SQLite, some pagers) can't use
  files on the mount; the documentation says so.

## Specification

### S1. Command

```
yb [--serial <SERIAL>] mount [OPTIONS] <MOUNTPOINT>
```

- `<MOUNTPOINT>`: an existing empty directory owned by the user.
- `--read-only`: no write is possible (`EROFS`); the PIN is asked and
  verified, but the management key isn't unwrapped at mount (no touch,
  S2), so the first read of any file costs a touch (S4).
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
2. Ask for the PIN ("PIN:"), after the attempts check (invariant 0017).
   With `--read-only`, verify it (`Device::verify_pin`, no touch), so a
   wrong PIN mounts nothing there too.
3. Unless `--read-only`: one touch unwraps the management key.  Its
   assertion's second salt opens one encrypted blob (S4's choice), if
   any.  A deactivated eToken management key (spec 0060 S6) stops here,
   before the touch, with its message; `--read-only` still mounts (S4).
4. Mount, and print:
   ```
   PIN: ●●●●●●
   Touch your YubiKey…
   Mounted YubiKey 32283437 on /home/me/yb (5 files, 31,204 bytes free).
   Ctrl-C to unmount.
   ```
   The prompts name the device (`Touch your eToken…`), and on an
   eToken the first one is preceded by spec 0063's hint
   (`(eToken: if your touch isn't taken, touch again)`).  A missed touch
   or a wrong PIN: nothing is mounted, and the terminal says why.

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
| `statfs` | block size: one object's payload; blocks: the store's objects; free: the free objects (`df` works); name length 255 |

Names are blob names: at most 255 bytes, no `/` or NUL, so every name
the kernel accepts fits except longer ones (`ENAMETOOLONG`).

### S4. Reading

- **Unencrypted file:** read from the key at its first `open`, its
  checksum checked (corruption), then **its seal** (spec 0028), and then
  served from memory:
  - sealed with the management-key salt (written by a mount, a
    libyubiblob session, or `yb store` from this spec on, S9): the seal
    is checked with the session's cached management-key output, **no
    touch, no PIN**.  In a `--read-only` mount, that output is cached
    only after the first assertion (below), so until then such a read
    costs a touch too;
  - sealed with its own salt (written by a yb older than this spec, S9):
    checking the seal takes an assertion, so its first read costs **one
    touch**, as an encrypted file's does (and shares touches with them,
    two per touch, below).  A commit through the mount reseals it with the
    management-key salt, so later sessions read it without a touch.
- **Encrypted file, first read** (and an unencrypted one sealed with
  its own salt): its `open` takes one touch; the terminal shows
  `Touch your YubiKey… (cat wants notes.txt)` (the program's name from
  the request's process ID).  No touch within the touch limit (30 s):
  the `open` fails with `EACCES`, and the next `open` asks again.  The
  decrypted content is then kept until unmount.
- **Two per touch:** an assertion carries two `hmac-secret` salts.  An
  assertion without the cached management key spends one of them on it
  (the check against the card, D11, invariant 0015); with it, both open
  blobs, so each touch also opens one more blob not read yet that needs
  a touch (encrypted, or sealed with its own salt), the most recently
  modified one.  Reading every file of a store that needs a touch, N of
  them, takes at most ⌈N / 2⌉ touches in all; in a `--read-only` mount,
  the first such read's assertion unwraps the management key, which is
  then cached, so ⌈(N + 1) / 2⌉.
- **Every later read** is served from memory: no touch, no PIN, and no
  access to the key unless the change counter moved (S4b).
- A blob that fails its integrity check: `EIO`, and the terminal names
  it (as `yb fetch` reports it).
- On an eToken whose management key is deactivated (spec 0060 S6, a
  `--read-only` mount): every seal check needs an assertion, and every
  assertion checks the management key (D11), so every `open` fails with
  `EIO` before any touch, and the terminal gives spec 0060's message.
  Listing and attributes still work; the mount is good for seeing what
  the store holds, not for reading it.
- **Changes by other programs** (`yb`, KeePassYB) while mounted: S4b.

#### S4a. Touches on an eToken

Every touch request goes through yb-core's touch path (spec 0063): on an
eToken, short rounds, each cancelled and asked again, so no request
stays pending long enough to lock up the token's USB connection
(invariant 0028), with no card connection open meanwhile (invariant
0027).  A read from a program the user didn't start (a file indexer)
only shows a prompt; untouched, it ends after the touch limit (30 s)
with `EACCES`, and the token keeps working.  Consequences for the mount:

- While a touch request runs (up to 30 s), the eToken's PIV side doesn't
  answer: the mount serves one request at a time, so other operations
  on the mount wait for it to end, as do other programs using the token.
- A touch registers only while the token listens; between rounds it
  doesn't (spec 0063, about one second per round): the hint asks to
  touch again.
- A token that locks up anyway (another program's request) is recovered
  at yb's start (spec 0064); during a mount, its operations fail with
  `EIO`, and the terminal says to unmount and replug or restart.

#### S4b. Other programs' changes (close-to-open)

The store has no change counter (each object only has its own age): on
the key, the only way to know whether anything changed is a **whole
read** of its objects, under the card lock (spec 0048), which takes
1.55 s on an eToken with 19 objects (measured 2026-12-22, `yb ls`).  So
the host keeps the counter instead:

- **The change counter:** in
  `$XDG_RUNTIME_DIR/yb/<family>-<serial>.changes` (the device named as
  in S8a).  Every writer of the store, the CLI and libyubiblob,
  increments it under `flock` after each write to the key (store,
  remove, rename, format, management-key change), whether a mount runs
  or not; no message is sent and nothing waits.  The mount's own
  commits increment it too.
- **`open` and `readdir`** compare the counter with the value at the
  mount's last whole read (any difference counts: a recreated file
  reads as 0).  Unchanged: nothing is read from the key.
  Changed: one whole read; the cached content of each blob that changed
  (head objects, bytes or age differ, as spec 0049 S4 compares them) is
  dropped, so its next `open` is a first read again (a touch if needed).
- **One state per file, not per handle:** each blob open through the
  mount has one in-memory copy, shared by all its handles (a write
  through one is read through another, as with a regular file), and
  one **base**: the blob's version on the key that the copy derives
  from.  The base is set at the first `open` (after the check above),
  refreshed at a later `open` when the file has no uncommitted changes,
  and advanced by each of the mount's own commits to the version it
  wrote.  The mount records the counter's value after incrementing it
  for its own commit, so its own writes never trigger a whole read.
- **Commit:** exact, as now: under the lock, against the file's base
  (spec 0049's `unchanged_since`); a conflict is therefore always
  another writer's change, never one of the mount's own.
- **Between these,** `lookup` and `getattr` answer from the last whole
  read, except for a file with uncommitted changes: its size and
  `mtime` are those of its in-memory copy (a program that writes, then
  stats, sees what it wrote).  The kernel caches entries and attributes
  briefly.
- **Writers that don't increment the counter** (another user's yb, a yb
  older than this spec or with another `$XDG_RUNTIME_DIR`, `ykman piv
  objects import`): their changes show at the next whole read.  Nothing
  is lost meanwhile, since a commit is checked exactly against the key;
  a stale content can only be read.  `yb mount` does a whole read when
  it receives SIGUSR1 (`pkill -USR1 -f 'yb mount'`), and the
  documentation says so.

So after the first pass, `ls` and `grep -r` cost nothing on the key, and
a change made with yb or KeePassYB shows at the next `open`.

### S5. Writing

- Writes (`write`, `truncate`, `O_TRUNC`, `create`) go to the file's
  in-memory copy.  A `write` that would make the file larger than the
  store can hold fails with `ENOSPC` right away.
- **Commit, at once:** at `flush` (each `close`) and `fsync`, a modified
  file is stored whole, as `yb store` would, in one write pass under the
  card lock.  The terminal shows `Stored notes.txt (1,204 bytes).`
  - Encrypted file: one touch (a fresh salt, spec 0028), asked before
    the write pass opens the card (invariant 0027); the terminal shows
    `Touch your YubiKey… (vim saves notes.txt)` (the program's name from
    the request's process ID).
  - Unencrypted file: no touch.
- **A failed commit changes nothing on the key**, and `close` or `fsync`
  returns the error:
  - no touch within the touch limit (30 s): `EACCES`;
  - the store is full: `ENOSPC`;
  - **conflict**, the blob changed on the key since the file's base
    (another program wrote it after the base was set): `EIO`, and the
    terminal says so; nothing is overwritten (`unchanged_since`, spec
    0049);
  - other failures: `EIO`.

  The in-memory copy keeps the program's version, so a later `fsync`
  retries.  After a conflict, retries keep failing while the file keeps
  uncommitted changes (its base is unchanged); once every handle is
  closed, the copy is dropped (the terminal says so) and the next `open`
  takes the current version as its base, which is how an editor's
  "write anyway" overwrites (S5a).
- `flush` comes at every `close`, including of a duplicated descriptor:
  a commit happens only when the copy has uncommitted changes, so
  repeated flushes cost nothing.
- `O_APPEND`, `truncate` and `ftruncate` act on the in-memory copy.
- **`ENOSPC` at `write`:** when the copy's uncompressed size, with the
  blob's trailer, needs more objects than are free, not counting the
  objects of the blob's current version (spec 0031 keeps the old version
  until the new one is written, so a rewrite needs room for both).  A
  commit can still fail with `ENOSPC` (another writer used the room).
- **One request at a time:** the mount serves its FUSE requests one at a
  time, so a touch request (up to 30 s) or a PIN prompt (S8a) blocks
  every other operation on the mount meanwhile, from every program.
- `mtime` set by `utimensat` is kept for the next commit of that file;
  on an unmodified file it is ignored (no rewrite just for a time).  So
  tools that set it after closing (`cp -p`, `rsync`, `tar x`) leave the
  commit time, and `rsync` copies such files again each time; the
  documentation says so.
- `chmod`, `chown`: accepted and ignored when they ask for the modes of
  S3, else `EPERM`.

#### S5a. Editors

Editors detect a file changed underneath them by its `mtime` and size,
and ask the user; the mount only has to let that work:

- Vim, on focus or a command: "W11: Warning: File "notes.txt" has
  changed since editing started" (OK, or Load); writing anyway: "The
  file has been changed since reading it!!!  Do you really want to write
  to it (y/n)?".
- VS Code reloads a file without unsaved changes; with some, saving
  fails with "The content of the file is newer", offering Compare and
  Overwrite.

So: after another program's write, the next `open` or `readdir` (or the
expiry of the kernel's short attribute cache) shows the new `mtime` and
size, and the editor warns.  If the user overwrites, the editor opens the
file again to write it, its base is the current version, and the commit
goes through: the user decided, the mount doesn't second-guess it.
`EIO` remains for a true race, another write landing between the
editor's `open` and its `close`: nothing is overwritten, the editor
reports a failed save, and its next save goes through its own check
again.  The mount never invents files for conflicts (no
`notes.txt.conflict`).

### S6. Plaintext

- The plaintext of the blobs read, and written data, is held only in
  yb's memory, locked against swapping and zeroized when dropped.
- Every file is opened in **direct I/O** mode: the kernel keeps no copy
  in its page cache.
- It is all dropped at unmount and when the key is removed (S8).
- Deliberately, each touch also decrypts one more blob nobody asked for
  yet (two per touch, S4): fewer touches, at the cost of plaintext in
  memory sooner; consistent with the unlocked-vault model.
- While mounted, any process running as the user that can see the
  mount point can read a file already read without a touch, as with an
  unlocked vault, for as long as yb runs.  Other users, root included,
  can't (no `allow_other`); sandboxed programs (Flatpak, containers)
  often don't see the mount.  The documentation says so, and that
  unmounting (or removing the key) locks it again.

### S7. Renaming and deleting

- `unlink`: removes the blob (no touch).
- `unlink`: of a file open elsewhere: the blob is removed from the key;
  open handles keep reading and writing the in-memory copy, which is
  never committed again (a POSIX unlinked file), and is dropped at the
  last `close`.
- `rename`: the name is authenticated with the blob (spec 0028), so a
  rename rewrites it, with its in-memory content when it has
  uncommitted changes (they are committed with it): an unencrypted
  blob is resealed (no touch once read; a blob sealed with its own salt
  and not read yet needs its first read's touch first, S4); an
  encrypted one is re-encrypted with one touch, whose assertion also
  opens it if it wasn't read yet (its salt and the new one).  Open
  handles follow the file to its new name.
- **Renaming over an existing file** (an editor's safe save: write
  `notes.txt.tmp`, rename it to `notes.txt`): the result **keeps the
  target's encryption** (an unencrypted target, such as KeePassYB's
  `.kdbx`, spec 0056, stays unencrypted), and the source's content is
  re-protected accordingly.  It stores the new blob and removes both old
  ones in one write pass: interrupted, the target holds its old or its
  new content (invariant 0001).  Cost: the temporary file's own commit
  (one touch, as a created file is encrypted, S1), plus one touch for an
  encrypted target, none for an unencrypted one.
- `mkdir`, `symlink`, `link`, `mknod`, xattrs: `EPERM` or `ENOTSUP`.

### S8. The key goes away

- Removing the security key, or another device appearing in its reader
  (invariant 0007), unmounts and exits.  It is noticed by a thread
  waiting on the reader's state (PC/SC `SCardGetStatusChange`, which
  sends nothing to the key), and at every operation that reaches the
  key, which checks the device's serial first.  Open handles then fail
  with `EIO`, and the caches (PIN, management key, plaintext) are
  dropped.  The
  terminal says which files had uncommitted changes.
- At a normal unmount, files with uncommitted changes are committed
  first (with their touches), and the terminal says so.  Ctrl-C during
  a touch ends that request (spec 0063 S2: the write fails with
  `EACCES`, nothing changed) and starts the unmount; a second Ctrl-C
  exits at once, and the terminal names the files whose changes are
  lost.
- **Signals:** the mount installs its own handler, not the CLI's
  (spec 0063 S2's handler runs the default action when no touch is
  pending, which would kill the mount without unmounting): SIGINT,
  SIGTERM and SIGHUP set a flag and wake the main thread, which ends the
  FUSE session (fuser's `spawn_mount2`, the session dropped from the
  main thread); during a touch request they also cancel it, as in spec
  0063.
- SIGKILL can't be caught: committed data is safe (every commit is
  whole, invariant 0001) and uncommitted changes are lost.  With
  fusermount3 3.15 or later, the mount uses `auto_unmount`, and the
  helper removes the dead mount; with an older one, the mount point
  stays dead ("Transport endpoint is not connected") until
  `fusermount3 -u <MOUNTPOINT>`; the documentation says so.

### S8a. Other yb commands while mounted

> **Amended by spec 0066 S3.9 (yb 0.10.0):** the mount also holds the
> device's use lock, shared, so the commands refused below are also
> refused while an application has a session on the key; it takes the
> turn for each operation that reaches the key, and gives it up before
> its PIN prompt.  An operation that can't get the turn or the card in
> 90 s fails with `EBUSY`; the mount's start-up waits without bound, as
> any yb command.

- **The mount's lock:** for its whole life, the mount holds an exclusive
  `flock` on `$XDG_RUNTIME_DIR/yb/<family>-<serial>.mount` (`yubikey-
  32283437`, `etoken-605NBN60`: the family is part of the name, as a
  YubiKey and an eToken could share a serial), which records the mount
  point and the process ID.  (The change counter, S4b, is a separate
  file, which writers lock only briefly.)  The kernel releases the lock
  when the process ends, SIGKILL included, so a crash never leaves a
  stale "mounted".
  A second `yb mount` of the same key finds it held and refuses.
- **Allowed while mounted:** every command that reads or writes blobs
  (`ls`, `fetch`, `store`, `rm`, `fsck`), and libyubiblob: the card lock
  serializes writes (spec 0048), and the mount sees them (S4b).
- **Refused while mounted,** before anything is sent to the key:
  `yb format`, `yb rotate-management-key`, `yb management-key set`, and
  `yb self-test` (a build feature for tests, which resets the key): they
  destroy the store or change the management key the mount has cached: "eToken 605NBN60 is mounted at ~/yb (yb mount, process 4242):
  unmount it first".  They try the lock without waiting.
- **A PIN changed by another tool** (ykman, SafeNet Authentication
  Client) can't be prevented: on a PIN refusal, the mount drops its
  cached PIN, never tries it again (invariant 0026), and asks for the
  PIN again at its terminal; the request that needed it waits, then
  fails with `EACCES` if no PIN is given.
- **A management key changed by another tool** (ykman): the card
  refuses the cached key, the cache is dropped (invariant 0015), and the
  terminal says so ("the management key changed: writes are refused
  until you unmount"); every later commit fails with `EIO` without
  asking for a touch, and reads go on.
- The lock covers one user (`$XDG_RUNTIME_DIR` is per user): another
  account mounting the same key on the same machine isn't seen.  The
  lock file is opened `O_CLOEXEC`, so `fusermount3` doesn't inherit it.

### S9. Implementation notes

> **Amended by spec 0066 S3.9.7 (yb 0.10.0):** the mount opens its FIDO2
> device for each assertion instead of keeping it open for its life, and
> the session layer (so both libraries) registers its devices for the
> change counter.  Without `$XDG_RUNTIME_DIR`, the runtime directory
> falls back as spec 0066 S3.9.2 says, so writers no longer skip the
> counter and the mount starts.

- The change counter (S4b): the `.changes` file holds a 64-bit
  little-endian integer, read and incremented under a short `flock`; a
  missing or short file reads as 0.  Without `$XDG_RUNTIME_DIR`, writers
  skip it and `yb mount` refuses to start (it needs the directory for
  both files).  It is a **hook** in yb-core's write path, installed by
  the CLI and libyubiblob (keyed by the family and the serial they
  already know); simulated backends don't install it unless a test
  does, so unit tests and other library hosts write no file.
- New yb-core entry points, so that the mount doesn't improvise around
  `store_blob_with_checked`:
  - two blobs per assertion: open two blobs, or unwrap the management
    key and open a blob, from one assertion (spec 0056 S4 already asks
    for two salts at a time); with the cached management key, an
    assertion carries two blob salts and no management-key salt;
  - a store with a caller-supplied `mtime` (S5's `utimensat`; the
    `mtime` is authenticated with the blob, and today's write path sets
    it to the current time);
  - a rename: store under the new name and remove one or two old blobs
    in one locked write pass (S7);
  - an unencrypted write without a session cache uses the
    management-key salt: its one assertion asks for that salt only,
    whose output gives the seal key and the management key; so every
    front end (`yb store`, libyubiblob, the mount) seals unencrypted
    blobs alike.  Blobs stored before keep their own salt until
    rewritten.
- `fuser` 0.23 (on crates.io, 0.23.0): check, before relying on it, that
  it builds and mounts without libfuse (the nixpkgs recipe's build
  inputs must not change; its `cargoHash` changes anyway).
- The `fuser` crate without its `libfuse` feature: pure Rust,
  mounts through the `fusermount3` helper at run time, so the build
  needs no new library and the nixpkgs recipe is unchanged.  `yb mount`
  says so when `fusermount3` is missing.
- The filesystem logic (`StoreFs`: unlock, lookup, read, write, commit,
  rename, refresh) is separate from the `fuser` callbacks, and tested on
  the simulated YubiKey and eToken with the FIDO2 emulator.
- Linux only (`cfg(target_os = "linux")`); elsewhere the subcommand
  doesn't exist.
- During a rewrite, two heads briefly share a name: `find_head` picks
  the lowest index, `sanitize` keeps the newest per name; whole reads
  are therefore safe, and the rename pass must keep it so.

### S10. Tests

- `StoreFs` on simulated devices:
  - mounting takes one assertion (none read-only, where the PIN is
    verified); a missed touch or a wrong PIN mounts nothing;
  - listing, attributes and, in a read-write mount, reads of unencrypted
    blobs sealed with the management-key salt make no FIDO2 request;
  - two handles on one file share its copy; a commit through one
    doesn't make the other's commit conflict; the mount's own commit
    triggers no whole read; a written, uncommitted file's `getattr`
    shows its new size;
  - rename over an unencrypted target keeps it unencrypted; `unlink` of
    an open file keeps it readable through its handles and never
    recreates it;
  - an encrypted file's first read makes one assertion, which also
    opens a second file needing one; later reads make none; N such
    files read take at most ⌈N / 2⌉ assertions;
  - `yb store` seals an unencrypted blob with the management-key salt;
  - an unencrypted commit makes no assertion, an encrypted one exactly
    one; new files are stored encrypted;
  - `ENOSPC` at `write`; a conflicting commit refused; a commit with a
    missed touch is `EACCES` and writes nothing; an interrupted commit
    or rename leaves the old or new content (fault injection);
  - another program's write through yb-core increments the counter and
    is seen at the next `open` (the cached content dropped, the base
    updated) and `readdir`; with the counter unchanged, `open` and
    `readdir` read nothing from the key; a write that skips the counter
    is seen after SIGUSR1; an `open` after it, then a commit, overwrites
    it (an editor's "write anyway"); a write landing between a handle's
    `open` and its commit makes that commit `EIO` and writes nothing;
  - `yb format`, `rotate-management-key` and `management-key set` are
    refused while the key is mounted, a second mount too, and the lock
    is gone after the mount process is killed;
  - a refused cached PIN is dropped and not tried again;
  - on a simulated eToken with the FIDO2 emulator: a read's or a
    commit's touch runs in spec 0063's rounds; a missed touch gives
    `EACCES` after the limit and the next request works; no card
    connection while a touch request runs;
  - a `--read-only` mount makes no assertion at mount; its first
    read needing a touch unwraps the management key;
  - every read checks the seal: an unencrypted blob sealed with the
    management-key salt with no assertion, one sealed with its own salt
    with one (shared, two per assertion), and a bad seal is `EIO`;
  - a deactivated eToken management key refuses a read-write mount
    before any touch.
- FUSE-level tests (a spawned `yb mount`, the lock after a kill,
  SIGUSR1) need `/dev/fuse` and `fusermount3`, and are skipped without
  them; `StoreFs` tests need neither.
- A real mount in a VM test of this repository (not the staged
  nixpkgs test, which r-ryantm's updates must not change): `ls`, `cat`,
  `echo >`, `mv`, `rm`, `df` on a simulated key.
- By hand, on the test YubiKey and an eToken: vim (safe save), `cp`,
  removal while mounted.

## Implementation notes (2026-12-22)

- `yb/src/cli/mount/`: `mod.rs` (the command, the FUSE adapter, the main
  loop), `fs.rs` (`StoreFs`), `secret.rs` (locked, zeroized buffers).
  fuser's `Filesystem` must be `Send + Sync` and yb-core's FIDO2 device
  and context are neither: the main thread owns them and runs
  `StoreFs`, and the FUSE callbacks pass each request with its reply
  object over a channel, so the adapter never waits and unmounting can't
  deadlock.  Signals (a signal-hook thread, which also cancels a pending
  touch) and the key's removal (the reader list, checked while idle) are
  events on the same channel.
- yb-core: `runtime` (the mount's lock, the change counter, the
  registration of front ends), `WriteOptions` (`mtime`, `also_remove`),
  `PostQuantumProtection::unlock` and `fetch_batch`; unencrypted blobs
  sealed with the management-key salt without a session cache too.
- The unread blob a touch also opens: the newest encrypted one, equal
  times by name.
- A rename of an encrypted file not read yet takes two touches (one to
  read it, one to write it), not one as S7 hoped: one assertion for
  both would need a protection that takes a precomputed output.  A safe
  save renames a file the mount already holds, so it isn't affected.
- `yb self-test` is refused while mounted too (S8a).
- Tests: `yb/tests/mount_fs_tests.rs` (`StoreFs`, 14 tests),
  `yb/tests/mount_fuse_tests.rs` (a real mount on a simulated eToken and
  the emulator, 3 tests, skipped without `/dev/fuse`),
  `yb/tests/mount_guard_tests.rs`,
  `yb-fido2-emulator/tests/mount_core_tests.rs` and
  `runtime_files_tests.rs`.  The VM test of S10 is not written: the real
  mount runs in the tests above wherever `/dev/fuse` exists.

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
  left), 0020 (a commit is one serializable operation), 0026 (a cached
  PIN the key refuses is never tried again), 0027 and 0028 (the mount's
  touch requests on an eToken).

## Open questions

None.  Resolved:

- Other yb commands while mounted: S8a.
- Other programs' changes: a change counter on the host (S4b), not a
  timer, a whole read per `open` (1.55 s on an eToken), or routing yb and
  libyubiblob through the mount (a protocol and a second code path for
  little gain).
- No touch lock across processes for eTokens: spec 0063's short rounds
  answer another process's card command within a round, a lock would
  cover only yb's own programs, and it would outlive a fixed eToken.
- Unencrypted blobs: every seal is checked (S4); they are sealed with
  the management-key salt by every writer, the mount and `yb store`
  included, as libyubiblob already does (S9).
- The eToken touch workaround of the earlier draft's S4a: replaced by
  spec 0063's short touch rounds.

## References

- Specs 0028 (the store's protection), 0048 (card lock), 0049
  (snapshots), 0056 S4–S5 (two salts per assertion, cached management
  key), 0060 S6 (a deactivated eToken management key), 0063 (eToken
  touches), 0064 (recovery of a locked-up eToken).
- Invariants 0001, 0007, 0015, 0017, 0019, 0020, 0026, 0027, 0028.
- `fuser`: <https://crates.io/crates/fuser>; FUSE direct I/O
  (`FOPEN_DIRECT_IO`) in the Linux kernel's FUSE documentation.
