// SPDX-FileCopyrightText: 2025 - 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! `yb-gen-man` — generate man pages from the live clap definition.
//!
//! Usage (from workspace root):
//!   cargo run -p yb --bin yb-gen-man [-- <output-dir>]
//!
//! Generates:
//!   <output-dir>/yb.1
//!   <output-dir>/yb-format.1
//!   <output-dir>/yb-store.1
//!   <output-dir>/yb-fetch.1
//!   <output-dir>/yb-list.1
//!   <output-dir>/yb-remove.1
//!   <output-dir>/yb-fsck.1
//!   <output-dir>/yb-rotate-management-key.1
//!   <output-dir>/yb-list-readers.1
//!   <output-dir>/yb-select.1

use std::path::PathBuf;

fn main() {
    let out_dir = PathBuf::from(
        std::env::args()
            .nth(1)
            .unwrap_or_else(|| "man/man1".to_owned()),
    );

    std::fs::create_dir_all(&out_dir).expect("cannot create output directory");

    let cmd = yb::command();

    // Top-level page.
    write_man(&out_dir, &cmd, "yb");

    // One page per subcommand (skip "help" which is auto-injected by clap).
    for sub in cmd.get_subcommands() {
        let name = sub.get_name();
        if name == "help" {
            continue;
        }
        let page_name = format!("yb-{name}");
        write_man(&out_dir, sub, &page_name);
    }
}

/// Extra roff sections appended after the clap-generated content.
/// Returns `(description_override, extra_roff)` where `description_override`
/// replaces the one-liner DESCRIPTION when non-empty.
fn extra_sections(page: &str) -> (&'static str, &'static str) {
    match page {
        "yb" => (
            r#".PP
\fByb\fR stores and retrieves arbitrary binary blobs on a security key: a
YubiKey, or a Thales eToken Fusion.  The security key's FIDO2 application
protects the store, with the PIN and a touch for each blob.  Without the security key the data cannot be
decrypted.
.PP
The store is a flat sequence of PIV objects provisioned by \fByb format\fR.
Each object is written at exactly the size its content requires (9-byte
sentinel when empty; when occupied, up to 3,063 bytes on a YubiKey, 32,763
on an eToken Fusion).  Large blobs are
automatically split across multiple objects (chunk chaining); the number of
objects can be tuned at format time (\fB\-\-object\-count\fR).
.PP
\fBstore\fR, \fBremove\fR and \fBfetch\fR ask for the PIN ("PIN:") and a
touch (\fBfetch\fR: one per blob).  \fByb\fR keeps one PIN for the PIV and
FIDO2 applications (see \fByb\-format\fR(1)); with
\fByb format \-\-separate\-pins\fR, this is the FIDO2 PIN.  \fBlist\fR and \fBfsck\fR need neither:
they check each blob's checksum.
.PP
Legacy stores, made by earlier versions of \fByb\fR (and, for now, by
\fByb format\fR on Windows), are still read and written, with a warning:
they are less secure, as they rely on public-key cryptography (ECDH) that a
future quantum computer could break.  They use the PIV PIN instead of the
FIDO2 PIN; their
\fBlist\fR and \fBfsck\fR check each blob's signature without any PIN."#,
            r#".SH ENVIRONMENT
.TP
\fBYB_PIN\fR
The PIN: the FIDO2 PIN for a store, the PIV PIN for a legacy store or
the guided format.  Takes precedence over the interactive prompt.
Superseded by \fB\-\-pin\-stdin\fR when both are set.
.TP
\fBYB_MANAGEMENT_KEY\fR
PIV management key as a hex string.  Read by the non-guided \fByb format\fR,
\fByb management\-key set\fR, and writes to a legacy store whose key
\fByb\fR does not keep.
.TP
\fBYB_COMPLETE\fR
Shell name (\fBbash\fR, \fBzsh\fR, \fBfish\fR).  When set, \fByb\fR emits shell
completion code to stdout and exits.
.SH EXAMPLES
.PP
Set up a security key, guided (from a terminal):
.RS
.nf
yb format
.fi
.RE
.PP
The same, from a script, on a security key with its own management key
and a FIDO2 PIN:
.RS
.nf
YB_MANAGEMENT_KEY=... yb format \-\-yes
.fi
.RE
.PP
Store an encrypted file:
.RS
.nf
yb store secret.key
.fi
.RE
.PP
Retrieve it to the current directory:
.RS
.nf
yb fetch secret.key
.fi
.RE
.PP
List all blobs with details:
.RS
.nf
yb list \-\-long
.fi
.RE
.SH EXIT STATUS
.TP
\fB0\fR
Success.
.TP
\fB1\fR
An error other than those below.
.TP
\fB2\fR
A blob name or pattern matched nothing (\fBfetch\fR; \fBremove\fR
without \fB\-f\fR).
.TP
\fB3\fR
The store has no room for the blobs (\fBstore\fR); nothing was written.
.TP
\fB4\fR
An integrity check failed (checksum, seal or management key); nothing
was returned or written.
.SH SECURITY
The store is encrypted with keys computed by the security key, with the
PIN and a touch.  Legacy stores are less secure: they rely on public-key
cryptography (ECDH) that a future quantum computer could break.
.PP
\fBDo not\fR use the factory-default PIN or management key in production.
\fByb\fR refuses to operate with default credentials unless
\fB\-\-allow\-defaults\fR is passed.
.SH SEE ALSO
\fByb\-format\fR(1),
\fByb\-store\fR(1),
\fByb\-fetch\fR(1),
\fByb\-list\fR(1),
\fByb\-remove\fR(1),
\fByb\-fsck\fR(1),
\fByb\-rotate\-management\-key\fR(1),
\fByb\-list\-readers\fR(1),
\fByb\-select\fR(1),
\fBykman\fR(1)"#,
        ),

        "yb-format" => (
            r#".PP
Prepare a security key for use with \fByb\fR(1).
\fBformat\fR creates an empty store: the security key's FIDO2
application protects it, with the PIN and a touch for each blob.  Any existing \fByb\fR data on the card is erased.  It is the only
kind of store \fBformat\fR makes, except on Windows (see below).
.PP
Run without format options from a terminal, \fBformat\fR is \fBguided\fR:
it names the security key and its store, asks for each credential when it
needs it and checks it at once, shows the plan in one sentence, and asks
for confirmation before writing anything.  When the plan destroys blobs,
the confirmation is the device's serial number.
.PP
The guided format keeps \fBone PIN\fR for the PIV and FIDO2 applications:
it first shows what the security key reports (a factory PIN, PUK or
management key, whether a FIDO2 PIN is set), asks for the current values
it can't know (the PIV PIN, the management key, the FIDO2 PIN), and asks
for a new common PIN (6 to 8 characters) when a PIN is the factory one,
no FIDO2 PIN is set, or the two differ.  Factory values in use are
refused: they are the same on every device, and published.  \fB\-\-allow\-factory\-credentials\fR
keeps a factory PIN or PUK; \fB\-\-separate\-pins\fR keeps two different
PINs.  A YubiKey's factory PUK is replaced.  An eToken's PUK is never
asked for, checked or changed: yb warns you to make sure it isn't the
factory one, since anyone who knows it can reset your PIN.  \fByb\fR never tries a factory value by itself: a
try is spent only on a value you typed, or chose with Enter where the
prompt says what Enter means.
.PP
The management key always ends up kept on the security key, unlocked by
the PIV PIN, so that you never type it again; anyone with the PIV PIN can
then delete blobs, though not read or forge them.  A key \fByb\fR already
keeps is used silently; otherwise the guided format asks for it ("Enter:
factory default").  Then: keep (not for the factory key), set your own,
or automatic (the default, a random key).  Your own key has 16, 24 or 32
characters, or 32, 48 or 64 hex digits, whose length sets the algorithm
(AES-128, AES-192, AES-256).  A random key gets the strongest algorithm
the device supports (AES-256 on a YubiKey from firmware 5.4);
\fB\-\-management\-key\-algorithm\fR forces one.  An eToken keeps its
algorithm and length: another would deactivate its management key for
good, so \fByb\fR never writes one.
.PP
Any format option, or \fB\-\-yes\fR, selects the flag-driven mode, as does
running without a terminal: the management key from
\fBYB_MANAGEMENT_KEY\fR (not the factory one), and a FIDO2 PIN already
set.  \fB\-\-allow\-factory\-credentials\fR, \fB\-\-separate\-pins\fR and
\fB\-\-management\-key\-algorithm\fR keep the guided mode.
.PP
The store keeps a copy of the PIV management key, encrypted with a key
the security key computes with the FIDO2 PIN and a touch; a write
decrypts it and checks it against the card.  The guided format also keeps
the key in the PRINTED PIV object, unlocked by the PIV PIN (ykman's
"PIN-protected" mode), so that the PIV application can still be managed
after a FIDO2 reset.
.PP
Pass \fB\-\-plan\fR to run the checks and print the plan without writing
anything.
.PP
\fB\-\-post\-quantum\fR, from earlier versions, is still accepted, with a
warning, and has no effect.  \fB\-\-key\-slot\fR, \fB\-\-generate\fR,
\fB\-\-subject\fR and \fB\-\-protect\fR made legacy stores; they are
refused.
.PP
On Windows, where the FIDO2 application cannot be used yet, \fBformat\fR
still creates legacy stores, with a warning: they are less secure, as
they rely on public-key cryptography (ECDH) that a future quantum computer
could break.  This lasts until the store comes to Windows.
.PP
\fBformat\fR must be run once before \fBstore\fR, \fBfetch\fR, or any other
command that accesses the store."#,
            r#".SH EXAMPLES
.PP
First-time setup, guided:
.RS
.nf
yb format
.fi
.RE
.PP
From a script, on a security key with its own management key and a
FIDO2 PIN:
.RS
.nf
YB_MANAGEMENT_KEY=... yb format \-\-yes
.fi
.RE
.PP
Show what that would do, without writing anything:
.RS
.nf
YB_MANAGEMENT_KEY=... yb format \-\-plan
.fi
.RE
.PP
A smaller store (10 objects):
.RS
.nf
YB_MANAGEMENT_KEY=... yb format \-\-yes \-c 10
.fi
.RE
.SH SEE ALSO
\fByb\fR(1), \fByb\-store\fR(1), \fByb\-fsck\fR(1), \fBykman\fR(1)"#,
        ),

        "yb-store" => (
            r#".PP
Write one or more binary blobs to the security key.
Each blob is identified by a short name (at most 32 bytes).  When a
blob with the same name already exists it is replaced safely: the new
copy is written first, then the old one removed, so an interruption
leaves the old or the new content.  This needs room for both copies.
\fByb store\fR refuses, writing nothing, when the store lacks free
objects (exit status 3).  On an eToken Fusion, which reports its free
memory, it also refuses, writing nothing, when the blobs do not fit in
it.  A YubiKey's memory (about 51 KB, shared with certificates) cannot be
checked beforehand, so a store can still run out of it while writing: the
blobs then keep their previous content, and the next \fByb\fR command
frees the space the interrupted write used.
.PP
Blobs are compressed before storage by default.  \fByb\fR tries both
brotli (level 11) and xz (preset 9) and keeps the smaller result;
if neither algorithm reduces the size the blob is stored uncompressed.
Pass \fB\-\-no\-compress\fR to skip compression entirely (useful for
already-compressed data such as JPEG, ZIP, or existing brotli/xz
archives).
.PP
Blobs are encrypted by default, with a key the security key computes
with the FIDO2 PIN and a touch (on a legacy store: the key in the store's
PIV slot).  Pass \fB\-\-unencrypted\fR to skip encryption (use with care):
the blob is then sealed, so that tampering is still detected."#,
            r#".SH EXAMPLES
.PP
Store a file (blob name = basename):
.RS
.nf
yb store secret.key
.fi
.RE
.PP
Store with an explicit name:
.RS
.nf
yb store \-n mykey /path/to/key.pem
.fi
.RE
.PP
Store several files at once:
.RS
.nf
yb store a.key b.key c.key
.fi
.RE
.PP
Pipe from stdin:
.RS
.nf
pass show mysite | yb store \-\-name mysite
.fi
.RE
.PP
The PIN and the content on one standard input, with no file (for
programs driving \fByb\fR): the first line is the PIN, the rest is the
blob, byte for byte:
.RS
.nf
{ printf '%s\\n' "$PIN"; cat vault.kdbx; } | yb \-\-pin\-stdin store \-n vault.kdbx
.fi
.RE
.PP
Store unencrypted (plain-text blob):
.RS
.nf
yb store \-\-unencrypted config.toml
.fi
.RE
.PP
Store without compression (e.g. already-compressed binary):
.RS
.nf
yb store \-\-no\-compress archive.tar.xz
.fi
.RE
.SH SEE ALSO
\fByb\fR(1), \fByb\-fetch\fR(1), \fByb\-remove\fR(1), \fByb\-fsck\fR(1)"#,
        ),

        "yb-fetch" => (
            r#".PP
Retrieve one or more blobs from the security key.
Names and glob patterns are accepted; each matched blob is written to a
file in the current directory (or \fIOUTPUT_DIR\fR) using the blob name as
the filename.
.PP
Use \fB\-\-stdout\fR or \fB\-\-output\fR when exactly one blob is selected and
you need direct control over the destination.
.PP
Each matched blob is checked before anything is written: its seal, with
the FIDO2 PIN and a touch per blob (on a legacy store: its signature,
with the public key of the store's certificate, no PIN needed).  If any
blob is corrupted or was tampered with, \fByb fetch\fR fails and fetches
nothing.  On a legacy store, an unsigned blob (written by a yb version
before 0.3) is fetched with a warning."#,
            r#".SH EXAMPLES
.PP
Fetch a single blob to the current directory:
.RS
.nf
yb fetch secret.key
.fi
.RE
.PP
Fetch to a specific file:
.RS
.nf
yb fetch \-o /tmp/key.pem mykey
.fi
.RE
.PP
Print to stdout (pipe-friendly):
.RS
.nf
yb fetch \-\-stdout mypassword | xclip
.fi
.RE
.PP
Fetch all blobs matching a glob into a directory:
.RS
.nf
yb fetch \-O ./restore '*.key'
.fi
.RE
.SH SEE ALSO
\fByb\fR(1), \fByb\-store\fR(1), \fByb\-list\fR(1)"#,
        ),

        "yb-list" => (
            r#".PP
List the names of all blobs currently stored on the security key.
An optional glob pattern filters the output.
.PP
The default output is one name per line, suitable for scripting.
\fB\-\-long\fR adds an encryption flag, chunk count, modification time,
and plaintext size.
.PP
Every blob is checked automatically, without any PIN: its checksum (on a
legacy store, its signature).  If a blob is CORRUPTED the word
\fBCORRUPTED\fR is appended to its output line and \fByb list\fR exits
with status 1 (4 on a store; 1 on a legacy store).  On a legacy
store, unsigned blobs (written by a yb version before 0.3, without a
signature trailer) are marked
\fBUNSIGNED\fR, and blobs encrypted with the legacy, unauthenticated
AES-CBC scheme of older versions \fBLEGACY\fR (store them again)."#,
            r#".SH LONG FORMAT
In long format each line contains:
.TP
Flag
\fB\-\fR for an encrypted blob, \fBP\fR for a plaintext (unencrypted) blob.
.TP
Chunks
Number of PIV objects consumed by this blob.
.TP
Date
Modification time (month, day, time for recent blobs; year for older).
.TP
Size
Plaintext size in bytes.
.TP
Name
Blob name, followed by \fBCORRUPTED\fR if signature verification failed,
or \fBUNSIGNED\fR if the blob has no signature and \fBLEGACY\fR if it
uses the legacy AES-CBC encryption.
Names containing characters outside the portable set
\fBa\-z A\-Z 0\-9 . \- _ + , / :\fR are wrapped in POSIX single quotes
so the marker is never ambiguous.
.SH EXAMPLES
.PP
List all blobs:
.RS
.nf
yb list
.fi
.RE
.PP
Long listing, newest first:
.RS
.nf
yb list \-l \-t
.fi
.RE
.PP
Filter by glob:
.RS
.nf
yb list '*.key'
.fi
.RE
.PP
Alert on corruption (for scripts):
.RS
.nf
yb list || echo "WARNING: store corruption detected" >&2
.fi
.RE
.SH SEE ALSO
\fByb\fR(1), \fByb\-fsck\fR(1), \fByb\-fetch\fR(1), \fByb\-remove\fR(1)"#,
        ),

        "yb-remove" => (
            r#".PP
Delete one or more blobs from the security key.
Blob names and glob patterns are accepted; all matching blobs are
removed in a single write pass.
.PP
The operation is destructive and cannot be undone without the original
plaintext."#,
            r#".SH EXAMPLES
.PP
Remove a single blob:
.RS
.nf
yb remove secret.key
.fi
.RE
.PP
Remove all blobs whose names end in \fB.bak\fR:
.RS
.nf
yb remove '*.bak'
.fi
.RE
.PP
Remove if present, silently do nothing if absent:
.RS
.nf
yb remove \-\-ignore\-missing maybe.key
.fi
.RE
.SH SEE ALSO
\fByb\fR(1), \fByb\-list\fR(1), \fByb\-fsck\fR(1)"#,
        ),

        "yb-fsck" => (
            r#".PP
Report the state of the security key (PIN and PUK, management key, store
slot, FIDO2 PIN), then read the store header and all PIV objects without
decrypting any blob, check every blob (its checksum; on a legacy store,
its signature) and print an integrity summary.  No PIN is required,
except with \fB\-\-seals\fR (the FIDO2 PIN and a touch per blob) and, on a
legacy store, \fB\-\-check\-key\fR, which checks that the key in the store
slot matches its certificate.
.PP
\fBfsck\fR runs on any security key, including a factory-fresh one or one
without a store.  It exits with status 1 when the report shows an error
(blocked PIN, unsupported management key mode, key/certificate mismatch,
a certificate without an EC P-256 key, an unreadable store, a CORRUPTED
blob), and 0 otherwise; warnings (e.g. factory-default credentials) do
not change the exit status.  When the security key does not keep its
management key, a hint says how to have it kept
(\fByb rotate\-management\-key\fR).  It does not repair damage; use
\fByb remove\fR to clean up corrupt blobs."#,
            r#".SH OUTPUT
Default output (no flags), on a YubiKey with a legacy store:
.PP
.RS
.nf
YubiKey <serial> \(em firmware <version>

PIV application \(em protects this store
  PIN              set, 3/3 tries left
  PUK              set, 3/3 tries left
  Management key   set, 3DES, kept on the YubiKey (PRINTED), unlocked by the PIV PIN
  Store key        slot 0x82: EC P-256, generated on card, certificate CN=YBLOB ECCP256
  Key/certificate  not checked (use \-\-check\-key)

FIDO2 application \(em not used by this store

Store: legacy, <n> objects, age <n>
  Blobs            <n> stored, <n> objects free (~<n> bytes used by the store)

  blob-name-1          VERIFIED
  blob-name-2          UNSIGNED
  old-blob             CORRUPTED

Integrity: <n> verified, <n> unsigned, <n> corrupted
.fi
.RE
.PP
A store (not a legacy one) shows the PIV
application as holding the store's objects, and the FIDO2 application as
protecting it, with the FIDO2 PIN's attempts left (read without using
one); each blob's verdict is \fBCHECKSUM OK\fR or \fBCORRUPTED\fR.  Without \fB\-\-seals\fR,
fsck asks for no PIN and no touch; \fB\-\-seals\fR checks, with the
FIDO2 PIN, the store's credential, the management key and every blob's
seal, under "Checked with the FIDO2 PIN".
.PP
Possible per-blob verdicts on a legacy store:
.TP
\fBVERIFIED\fR
ECDSA signature is present and cryptographically valid.
.TP
\fBUNSIGNED\fR
No signature trailer (written by a yb version before 0.3).
.TP
\fBUNVERIFIABLE\fR
Signature present, but it cannot be checked here: the store's key slot
has no readable certificate, or the signature was made by a newer version
of yb (update yb to check it).
.TP
\fBCORRUPTED\fR
Signature present but verification failed (the blob's bytes or its
metadata were altered), or payload is truncated.
.PP
A verdict may be followed by \fBLEGACY\fR: the blob is encrypted with the
legacy, unauthenticated AES-CBC scheme of older versions; storing it again
encrypts it with AES-GCM.
.PP
\fBfsck\fR also reports, as an error, an object that records another
object count than the store's (it does not belong to the store, and yb
ignores it), and warns when the store's 24-bit age counter nears its end
(stores then fail; reformatting resets it).
.PP
With \fB\-\-nvm\fR, a line on the security key's memory is printed after
the integrity summary.  On a YubiKey: the bytes used by the yb store, by
other PIV objects, and the estimated free space; this issues approximately
290 read-only APDUs and may take a few seconds on real hardware.  On an
eToken Fusion: the bytes used by the yb store, and the free memory the
token reports.
.PP
With \fB\-\-verbose\fR, structural warnings (orphaned continuation chunks,
duplicate blob names) are printed after the integrity summary, followed
by a raw per-object dump showing all metadata fields.
.SH EXAMPLES
.PP
Integrity audit:
.RS
.nf
yb fsck
.fi
.RE
.PP
Audit with the security key's memory:
.RS
.nf
yb fsck \-\-nvm
.fi
.RE
.PP
Full object dump for debugging:
.RS
.nf
yb fsck \-\-verbose
.fi
.RE
.PP
Also check the store key against its certificate (asks for the PIN):
.RS
.nf
yb fsck \-\-check\-key
.fi
.RE
.SH SEE ALSO
\fByb\fR(1), \fByb\-list\fR(1), \fByb\-format\fR(1), \fByb\-remove\fR(1)"#,
        ),

        "yb-rotate-management-key" => (
            r#".PP
Replace the PIV management key with a new random key, kept on the
security key and unlocked by the PIN.  The store and its blobs are not touched:
the management key only authorizes writes.
.PP
Keeping the management key on the security key is a convenience, not extra
security: you never need to keep or type it, since \fByb\fR reads it when
a write needs it.  On a security key that already keeps its key this way, the
command replaces it (rotation); on one that does not, it sets this up,
without erasing the store.
.PP
A store (not a legacy one) uses the security key's own management
key: change it with ykman, then run \fByb management\-key set\fR.
.PP
The new key gets the strongest algorithm the security key supports
(AES-256 on a YubiKey from firmware 5.4; an eToken keeps its own, as
another would deactivate its management key), or the one given with
\fB\-\-management\-key\-algorithm\fR.  The current key
is taken from \fBYB_MANAGEMENT_KEY\fR, else from the security key, else the
factory default.  The command refuses while the PIN or PUK is still the
factory default (unless \fB\-\-allow\-defaults\fR is given), since the
new key would be kept behind that PIN.
.PP
The new key is written to the security key before the switch, so an
interruption never leaves a key that exists nowhere; the next \fByb\fR
write finishes any leftover cleanup.  The key is never printed."#,
            r#".SH EXAMPLES
.PP
Replace the management key:
.RS
.nf
yb rotate\-management\-key
.fi
.RE
.SH SEE ALSO
\fByb\fR(1), \fByb\-format\fR(1), \fByb\-fsck\fR(1), \fBykman\fR(1)"#,
        ),

        "yb-select" => (
            r#".PP
Interactively select one security key from all connected devices and print
its serial number to stdout.  Intended for use in scripts:
.PP
.RS
.nf
yb \-\-serial "$(yb select)" store myfile
.fi
.RE
.PP
If only one security key is connected the serial is printed immediately
without displaying the picker.  If multiple security keys are connected and
the process is attached to a TTY, a single-line carousel is rendered on
stderr: use \fB\(la\fR/\fB\(ra\fR (or \fBj\fR/\fBk\fR) to cycle through devices
and \fBEnter\fR to confirm.  The currently highlighted device flashes its
LED to help identify it physically.  Press \fBEsc\fR or \fBCtrl\-C\fR to cancel.
.PP
If multiple security keys are connected but stderr is not a TTY, the command
exits with an error."#,
            r#".SH EXAMPLES
.PP
Print the serial number of the selected security key:
.RS
.nf
yb select
.fi
.RE
.PP
Print the PC/SC reader name instead:
.RS
.nf
yb select \-\-reader
.fi
.RE
.PP
Use in a script to target a specific security key:
.RS
.nf
yb \-\-serial "$(yb select)" store secret.key
.fi
.RE
.SH SEE ALSO
\fByb\fR(1), \fByb\-list\-readers\fR(1)"#,
        ),

        "yb-list-readers" => (
            r#".PP
Print all PC/SC reader names visible to the pcscd daemon, one per line.
This command does not require a security key to be connected and bypasses
\fBContext\fR construction entirely, so it works even when no card is present."#,
            r#".SH EXAMPLES
.PP
List readers:
.RS
.nf
yb list-readers
.fi
.RE
.PP
Use the reader name with another command:
.RS
.nf
yb \-r "Yubico YubiKey OTP+FIDO+CCID 00 00" list
.fi
.RE
.SH SEE ALSO
\fByb\fR(1), \fBpcsc_scan\fR(1)"#,
        ),

        _ => ("", ""),
    }
}

fn write_man(dir: &std::path::Path, cmd: &clap::Command, page_name: &str) {
    let man = clap_mangen::Man::new(cmd.clone())
        .title(page_name.to_uppercase())
        .section("1")
        .date("2026-03")
        .source("yb")
        .manual("User Commands");

    let mut buf = Vec::new();
    man.render(&mut buf).expect("man page rendering failed");

    // Append extra sections if available.
    let (desc_extra, extra) = extra_sections(page_name);
    if !desc_extra.is_empty() || !extra.is_empty() {
        // Insert desc_extra after the .SH DESCRIPTION line (replace the clap one-liner).
        let text = String::from_utf8(buf).expect("man page is not utf-8");
        let patched = if !desc_extra.is_empty() {
            patch_description(&text, desc_extra)
        } else {
            text
        };
        let mut result = patched;
        if !extra.is_empty() {
            result.push('\n');
            result.push_str(extra);
            result.push('\n');
        }
        buf = result.into_bytes();
    }

    let dest = dir.join(format!("{page_name}.1"));
    std::fs::write(&dest, &buf).expect("cannot write man page");
    eprintln!("Written: {}", dest.display());
}

/// Replace the one-liner DESCRIPTION body with `extra`.
/// The clap-generated DESCRIPTION section looks like:
///   .SH DESCRIPTION\n<one line>\n
/// We keep the .SH DESCRIPTION header and replace the body.
fn patch_description(src: &str, extra: &str) -> String {
    // Find .SH DESCRIPTION, then replace everything until the next .SH
    let marker = ".SH DESCRIPTION\n";
    if let Some(desc_start) = src.find(marker) {
        let body_start = desc_start + marker.len();
        // Find the next section header after DESCRIPTION.
        let next_sh = src[body_start..].find("\n.SH ");
        let (before_body, after_body) = if let Some(rel) = next_sh {
            let abs = body_start + rel + 1; // keep the leading \n of next .SH
            (&src[..body_start], &src[abs..])
        } else {
            (&src[..body_start], "")
        };
        format!("{before_body}{extra}\n{after_body}")
    } else {
        src.to_owned()
    }
}
