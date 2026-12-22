<!--
SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# `yb mount`: the store as a directory

`yb mount` shows the store of your security key (YubiKey 5 or Thales
eToken Fusion) as a directory, so that any program can use its blobs as
files: an editor, `ssh -i`, `gpg --import`, a script.  Linux only, for
now.  The design: [spec 0062](specs/0062-yb-mount.md).

```shell
mkdir -p ~/yb
yb mount ~/yb
```

```
PIN: ●●●●●●
Touch your YubiKey… (yb mount)
Mounted YubiKey 32283437 on /home/me/yb (5 files, 31,204 bytes free).
Ctrl-C to unmount.
```

It runs in the foreground: its terminal shows the prompts (PIN, touches)
and a line per write.  **Ctrl-C** (or `fusermount3 -u ~/yb`) unmounts.
It needs `fusermount3` (the `fuse3` package) and a store made by
`yb format` from 0.8.0 on; legacy stores are refused.

## Touches

- **Mounting:** the PIN and one touch.  The mount keeps the PIN and the
  management key until it ends.
- **Listing** and file attributes: nothing.
- **Reading an encrypted file:** one touch the first time.  The file is
  then kept in memory until you unmount, so reading it again takes
  nothing.  Each touch also opens one more encrypted file not read yet
  (two per touch).
- **Reading an unencrypted file:** nothing, when it was written by
  yb 0.9 or later (or by KeePassYB); a file written by an older
  `yb store` takes a touch the first time, as its seal is checked.
- **Saving an encrypted file:** one touch; an unencrypted one: nothing.
  Files you create through the mount are stored encrypted; a rewritten
  file keeps its own encryption.

Each save reaches the key whole, at `close` (or `fsync`): the store never
holds half a file.  If the touch doesn't come, the save fails
(`Permission denied`) and nothing changes on the key.

On an eToken, touches go through short rounds (see
[etoken.md](etoken.md)): if your touch isn't taken, touch again.  While a
touch request runs, the mount answers nothing else, and neither does the
eToken to other programs.

## Read-only

```shell
yb mount --read-only ~/yb
```

The PIN, no touch at mount; the first read of a file takes one (it caches
the management key), and writes fail with `Read-only file system`.

## While it is mounted

- **Any process running as you** that can see the mount point can read
  the files already read, without a touch, as with an unlocked password
  manager, for as long as `yb mount` runs.  Other users, root included,
  can't; sandboxed programs (Flatpak, containers) usually don't see it.
  Unmount, or remove the key, to lock it again.
- **Nothing reaches the disk:** files are served without the kernel's
  page cache, and kept in memory locked against swapping.  A consequence:
  programs that need a shared memory map of a file (SQLite, some pagers)
  can't use files on the mount.
- **Other yb commands work** beside it (`yb ls`, `yb fetch`, `yb store`,
  `yb rm`), and KeePassYB too: the mount sees their changes the next time
  a file is opened or the directory listed.  `yb format`,
  `yb rotate-management-key` and `yb management-key set` are refused
  while the key is mounted.
- A change made by something else (another user's yb, `ykman`, a yb
  older than 0.9) shows after `pkill -USR1 -f 'yb mount'`.

## Editors

Editors notice a file changed on disk by another program and ask you
(vim: "W11: Warning: File has changed since editing started"; VS Code:
"The content of the file is newer").  If you choose to overwrite, the
save goes through.  If another program writes the file while your editor
is saving it, the save fails and nothing is overwritten.

Swap and backup files are files like any other, each a write to the key
(and a touch when encrypted).  To keep them off the key:

```vim
" in ~/.vimrc, or: vim -n
set noswapfile nobackup nowritebackup
```

A safe save (write a temporary file, rename it over the old one) keeps
the old file's encryption, and costs the temporary file's touch, plus one
if the file is encrypted.

## Unmounting

- **Ctrl-C, SIGTERM, `fusermount3 -u`:** files with unsaved changes are
  saved first (with their touches); a second Ctrl-C exits at once and
  names the files whose changes are lost.
- **Removing the key:** the mount ends; the files open in programs fail.
- **`kill -9`:** what was saved is safe; with fusermount3 3.15 or later
  the mount point is cleaned up, else it stays dead ("Transport endpoint
  is not connected") until `fusermount3 -u ~/yb`.

## Limits

- No directories, links or extended attributes: the store is flat.
- Names up to 255 bytes, files up to 8 MiB minus one byte (and the
  store's room).
- `cp -p`, `rsync` and `tar x` set a file's time after closing it, which
  the mount ignores: `rsync` then copies such files again each time.
