<!--
SPDX-FileCopyrightText: 2025 - 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)

SPDX-License-Identifier: MIT
-->

# yblob Storage Format Specification

This document describes the binary format used to store named blobs in a
YubiKey PIV application.  It is intended to be self-contained: any
implementation that can read and write YubiKey PIV data objects can
interoperate with a yblob store without depending on the `yb` tool.

---

## 1. Overview

A yblob store occupies a contiguous range of **PIV data objects** (retired key
certificate slots).  Each PIV object holds exactly one **chunk** — a
variable-length binary record that is either empty or carries part of a blob's
payload.

Large blobs are split across multiple chunks, linked by index into a singly
linked list.  Each chunk is written at exactly the size its content requires
(9 bytes for an empty sentinel, up to 3,063 bytes for an occupied chunk).

The format is self-describing: every chunk encodes the total object count, so
any single object is sufficient to reconstruct the full store layout.  Each
object's actual byte length is inferred from the `GET DATA` response.

Two kinds of store exist.  **Stores of the current mechanism** ("v2",
magic `0xF2EDF0B2`, section 11), the only kind `yb format` makes (spec
0058; on Windows, legacy stores for now), are safe against future quantum
computers because they use only symmetric cryptography: they reuse the
legacy chunks, with a descriptor in object `0x5F_0000` and keys from the
security key's FIDO2 application.  Sections 2–10 describe **legacy
stores** (magic `0xF2ED5F0B`), protected by the PIV application: less
secure, they rely on public-key cryptography that is not (yet)
quantum-safe; yb still reads and writes them.  A reader tells them apart
by object `0x5F_0000`'s magic.  The format's own names (the `file`
description, the `yb-pq-v1` labels, `PQ_MAGIC` in the code) keep the
earlier word "post-quantum".

---

## 2. PIV Object Allocation

### Object IDs

Chunks are stored in consecutive PIV data object IDs starting at `0x5F_0000`:

| Index | PIV object ID |
|-------|---------------|
| 0     | `0x5F_0000`   |
| 1     | `0x5F_0001`   |
| …     | …             |
| N−1   | `0x5F_00(N-1)`|

The default store uses 32 objects (`0x5F_0000`–`0x5F_001F`).

Where a store's objects live, and how many there may be, depends on the
device family, not on the format (spec 0054): nothing in the objects
records it.

| Family | Object IDs | Legacy store | Store of the current mechanism |
|---|---|---|---|
| YubiKey | from `0x5F_0000` | up to 32 objects | descriptor + up to 32 chunks (`0x5F_0000`–`0x5F_0020`) |
| Thales eToken Fusion | `0x5F_FF20`–`0x5F_FF33` | up to 20 objects | descriptor + up to 19 chunks |

### Object size

Each PIV object is written at exactly the size its content requires:

| Chunk type | Minimum | Maximum |
|---|---|---|
| Empty sentinel | 9 bytes | 9 bytes |
| Head chunk | 23 + name_len + 1 bytes | the device's maximum |
| Continuation chunk | 12 bytes | the device's maximum |

The device's maximum object size is 3,063 bytes on a YubiKey: its APDU
buffer (3,072 bytes) minus 9 bytes of BER-TLV framing overhead (`5C 03 …`
+ `53 82 HH LL`).  It is 32,763 bytes on a Thales eToken Fusion (tested),
whose free memory (about 110 KB, reported by the token) bounds the whole
store instead.  Blob sizes are 24-bit, so larger objects need no format
change.

Object sizes are not encoded in the chunk header; each object's length is
inferred from the byte length returned by the PIV `GET DATA` command.

### YubiKey NVM budget

The YubiKey 5 PIV application allocates 51,200 bytes of NVM shared across all
data objects.  Standard-slot certificates (slots 9A, 9C, 9D, 9E, and the
pre-loaded attestation certificate) typically consume 3–5 KB, leaving roughly
46–48 KB for a yblob store.  A freshly formatted 32-object store occupies only
32 × 9 = 288 bytes of NVM; objects grow as blobs are written.  In practice,
32 fully occupied objects consume up to 32 × 3,063 ≈ 98 KB — the NVM pool
(51,200 bytes) is the binding constraint long before all slots are full.

---

## 3. Chunk Layout

All integers are **little-endian**.  Each chunk is written at the exact size
its content requires (see section 2).  Fields are laid out at fixed offsets;
no trailing padding bytes are written.

### 3.1 Common header (present in every chunk)

```
Offset  Size  Type    Field
──────  ────  ──────  ──────────────────────────────────────────────────────
0x00     4    u32 LE  MAGIC = 0xF2ED5F0B
0x04     1    u8      OBJECT_COUNT  — total number of chunks in this store
0x05     1    u8      STORE_KEY_SLOT — PIV slot of the ECDH encryption key
0x06     3    u24 LE  OBJECT_AGE    — monotonic write counter; 0 = empty slot
```

A chunk with `OBJECT_AGE == 0` is **empty** (free).  All fields beyond
`OBJECT_AGE` are zero and carry no meaning.

### 3.2 Occupied chunk header (present when `OBJECT_AGE != 0`)

```
Offset  Size  Type    Field
──────  ────  ──────  ──────────────────────────────────────────────────────
0x09     1    u8      CHUNK_POS   — position of this chunk in its blob chain
                                    (0 = head, 1 = first continuation, …)
0x0A     1    u8      NEXT_CHUNK  — index of the next chunk in the chain;
                                    equals this chunk's own index if last
```

### 3.3 Head chunk extra fields (present when `CHUNK_POS == 0`)

```
Offset  Size  Type    Field
──────  ────  ──────  ──────────────────────────────────────────────────────
0x0B     4    u32 LE  BLOB_MTIME      — modification time, Unix seconds
0x0F     3    u24 LE  BLOB_SIZE       — byte length of the stored payload
                                        (encrypted size if encrypted)
0x12     1    u8      BLOB_KEY_SLOT   — PIV slot used for encryption;
                                        0x00 = unencrypted
0x13     3    u24 LE  BLOB_PLAIN_SIZE — byte length of the plaintext before
                                        encryption (equals BLOB_SIZE when
                                        unencrypted)
0x16     1    u8      BLOB_NAME_LEN   — byte length of the blob name (1–255)
0x17   N_len  UTF-8   BLOB_NAME       — blob name, not NUL-terminated
```

Payload bytes begin immediately after `BLOB_NAME`:

```
0x17 + BLOB_NAME_LEN  …  end of object
```

Head payload capacity (bytes available for payload data in a head chunk):

```
min(MAX_OBJECT_SIZE, needed) − 0x17 − BLOB_NAME_LEN
```

where `MAX_OBJECT_SIZE = 3,063` and `needed` is the total content size.

### 3.4 Continuation chunk payload

Continuation chunks (`CHUNK_POS >= 1`) carry no blob metadata.  Payload
begins at a fixed offset:

```
Offset  Size  Field
──────  ────  ─────────────────────────────────────────────────────────────
0x0B    …     Payload bytes (continuation payload capacity = MAX_OBJECT_SIZE − 0x0B = 3,052 bytes)
```

---

## 4. Blob Assembly

To read a blob named `N`:

1. Scan all chunks in the store for a head chunk (`CHUNK_POS == 0`,
   `OBJECT_AGE != 0`) whose `BLOB_NAME` equals `N`.
2. Starting from that head chunk, follow the `NEXT_CHUNK` index chain,
   collecting payload bytes from each chunk in order, until a chunk whose
   `NEXT_CHUNK` equals its own index (end-of-chain sentinel).
3. Concatenate all payload bytes.  Trim the result to exactly `BLOB_SIZE`
   bytes — bytes beyond that offset belong to the signature trailer
   (section 6) and must not be passed to the decryption step.
4. If `BLOB_KEY_SLOT != 0`, decrypt the concatenated bytes as described in
   section 5.

---

## 5. Encryption Format

Encrypted blob payloads use a hybrid scheme: ECDH key agreement on the
YubiKey, HKDF-SHA256 key derivation, and AES-256-GCM authenticated
encryption.

Two wire formats exist, distinguished by the first byte of the stored payload.

### 5.1 Format v2 — AES-256-GCM (current)

```
Offset   Size  Field
───────  ────  ──────────────────────────────────────────────────────────────
0         1    VERSION = 0x02
1        65    EPHEMERAL_PUBKEY — X9.62 uncompressed P-256 point (first byte
                                  is always 0x04)
66       12    NONCE — random 96-bit GCM nonce
78        N    CIPHERTEXT — AES-256-GCM ciphertext + 16-byte authentication tag
```

Total overhead: 1 + 65 + 12 + 16 = **94 bytes**.  Stored payload length
equals plaintext length + 94.

### 5.2 Format v1 — AES-256-CBC (legacy, read-only)

Blobs written by earlier versions of yb (Python implementation) start with
`0x04` (the X9.62 uncompressed-point prefix byte) and have no version field:

```
Offset   Size  Field
───────  ────  ──────────────────────────────────────────────────────────────
0        65    EPHEMERAL_PUBKEY — X9.62 uncompressed P-256 point
65       16    IV — AES-CBC initialisation vector
81        N    CIPHERTEXT — AES-256-CBC + PKCS7 padding
```

Format detection: if the first byte is `0x02`, use v2; if `0x04`, use v1.
New implementations should write v2 only.

### 5.3 Decryption procedure

1. Extract `EPHEMERAL_PUBKEY` from the stored payload.
2. Issue a PIV GENERAL AUTHENTICATE (ECDH) command to the YubiKey using the
   slot identified by `BLOB_KEY_SLOT`, with `EPHEMERAL_PUBKEY` as the peer
   point.  The YubiKey returns the raw shared secret bytes (X coordinate of
   the ECDH result point).
3. Derive a 32-byte AES key:
   ```
   aes_key = HKDF-SHA256(ikm=shared_secret, salt=none, info="hybrid-encryption", len=32)
   ```
4. **v2**: Decrypt with AES-256-GCM using `NONCE` and `aes_key`.  The GCM
   tag covers the ciphertext; authentication failure means the blob is
   corrupt or tampered.
   **v1**: Decrypt with AES-256-CBC using `IV` and `aes_key`, then strip
   PKCS7 padding.

---

## 6. Signature Trailer (yb2 format)

Blobs written by `yb` version 0.3 and later (yb2 format) carry a
65-byte ECDSA signature trailer appended immediately after the last
payload byte at offset `BLOB_SIZE` within the assembled chunk chain.

```
Offset from BLOB_SIZE  Size  Field
─────────────────────  ────  ────────────────────────────────────────
0                        1   SIG_VERSION = 0x01 or 0x02
1                       32   SIG_R — r component, raw big-endian u256
33                      32   SIG_S — s component, raw big-endian u256
```

The trailer is **not** a separate chunk type.  It occupies unused bytes
in the last slot's payload region.  If the last slot has fewer than 65
bytes of free space after the payload, one additional continuation slot
(a "spill slot") is allocated to hold the remainder.

### Signed data

Version 2 (written since spec 0033) covers the blob's metadata and its
bytes:

```
SHA-256( "yb-blob-sig-v2\0"
       ‖ u8 BLOB_NAME_LEN ‖ BLOB_NAME
       ‖ u8 BLOB_KEY_SLOT ‖ u8 C-bit (1 if compressed, else 0)
       ‖ u32le BLOB_PLAIN_SIZE ‖ u32le BLOB_SIZE ‖ u32le BLOB_MTIME
       ‖ payload_bytes[0 .. BLOB_SIZE] )
```

Version 1 (spec 0017; still verified, no longer written) covers the
bytes only:

```
SHA-256( payload_bytes[0 .. BLOB_SIZE] )
```

where `payload_bytes` is the concatenation of all chunk payloads,
trimmed to `BLOB_SIZE`.  For encrypted blobs this is the raw ciphertext
(including the GCM tag and ephemeral public key).

### Signing algorithm

P-256 ECDSA.  The signing key is the private key in the PIV slot
identified by `STORE_KEY_SLOT` (the same slot used for ECDH encryption).
`SIG_R` and `SIG_S` are the raw 32-byte big-endian representations of
the two ECDSA integers — not DER-encoded.

### Verification

To verify, reconstruct the DER `SEQUENCE { INTEGER r, INTEGER s }` from
`SIG_R` and `SIG_S`, then verify against the SHA-256 digest using the
P-256 public key from the X.509 certificate in `STORE_KEY_SLOT`.  No
PIN or management key is required.

### Backward compatibility

Implementations that do not understand the trailer must trim the
assembled chain to `BLOB_SIZE` bytes (step 3 of section 4) — they will
never see the trailer bytes.  This is already required by the format.

Older blobs (yb0/yb1 format) have no trailer; the assembled chain is
exactly `BLOB_SIZE` bytes (or padded with zeros on yb0).

---

## 7. Age Counter and Ordering

`OBJECT_AGE` is a store-wide monotonic counter.  Each new chunk written
receives `max(all current ages) + 1`.  This allows detection of the most
recently written copy when duplicate blob names exist (which should not occur
in a well-formed store but can arise after an interrupted write).

The store age is the maximum `OBJECT_AGE` value across all chunks.

---

## 8. Invariants and Constraints

| Property | Value |
|----------|-------|
| Magic | `0xF2ED5F0B` (LE u32 at offset 0x00) |
| Object size range | 9–3,063 bytes (written at exact content size; no padding) |
| Object count range | 1–32 |
| Object IDs | `0x5F_0000` + index (contiguous) |
| Blob name encoding | UTF-8, no NUL bytes, no `/`, length 1–255 bytes |
| OBJECT_AGE = 0 | empty slot; all other fields are zero |
| CHUNK_POS = 0 | head chunk; blob metadata fields are present |
| CHUNK_POS ≥ 1 | continuation chunk; blob metadata fields are absent |
| NEXT_CHUNK = own index | end-of-chain sentinel (last chunk of a blob) |
| BLOB_KEY_SLOT = 0 | unencrypted blob |
| BLOB_KEY_SLOT ≠ 0 | encrypted; value is the PIV slot used for ECDH |
| Bytes at offset BLOB_SIZE | signature trailer (section 6) if present; ignored by fetch |
| All integers | little-endian |

---

## 9. File Magic

The yblob format is registered in the
[`file` magic database](https://github.com/file/file): legacy stores
([bug #666](https://bugs.astron.com/view.php?id=666), merged June 2025)
and stores of the current mechanism (section 11;
[bug #813](https://bugs.astron.com/view.php?id=813), merged October 2026):

```
# YBLOB mini object storage
0    lelong    0xF2ED5F0B    yblob object store image data

# YBLOB post-quantum object storage
0    lelong    0xF2EDF0B2    yblob post-quantum object store image data
>5   ubyte     1             \b, store descriptor
>>6  ubyte     x             \b, version %u
>>4  ubyte     x             \b, %u chunks
>5   ubyte     0             \b, chunk
>>9  ubyte     x             \b, in use
>>9  default   x             \b, empty
```

The second rule tells the store descriptor (`TYPE`, byte 0x05, is
1; section 11) from a chunk (byte 0x05 is 0), and an empty chunk
(exactly 9 bytes) from one in use.  A raw PIV object dump is identified automatically:

```shell
$ file legacy.bin descriptor.bin chunk00.bin chunk01.bin
legacy.bin:     yblob object store image data
descriptor.bin: yblob post-quantum object store image data, store descriptor, version 1, 16 chunks
chunk00.bin:    yblob post-quantum object store image data, chunk, in use
chunk01.bin:    yblob post-quantum object store image data, chunk, empty
```

---

## 10. Example: Reading a Store

```
1. Read PIV object 0x5F_0000.
   object_size = len(response)          # 9 (empty) to 3063 (full)

2. Parse common header:
   magic        = LE32(response[0:4])   # must be 0xF2ED5F0B
   object_count = response[4]           # e.g. 20
   key_slot     = response[5]           # e.g. 0x82

3. For i in 1..object_count:
     Read PIV object 0x5F_0000 + i.
     Parse common header (same structure).

4. For each chunk with OBJECT_AGE != 0 and CHUNK_POS == 0:
     This is a blob head.  Read BLOB_NAME, BLOB_SIZE, BLOB_KEY_SLOT, etc.

5. To fetch blob named "my-key":
     Find the head chunk where BLOB_NAME == "my-key".
     Follow NEXT_CHUNK links, collecting payload bytes.
     Concatenate; trim to BLOB_SIZE bytes.
     If BLOB_KEY_SLOT != 0: decrypt (section 5).
```

---

## 11. Stores of the Current Mechanism (v2)

Spec 0028.  No asymmetric cryptography protects the blobs: every key
comes from the YubiKey's FIDO2 `hmac-secret` extension, "K2(salt)",
computed on the card with the FIDO2 PIN and a touch, for a non-resident
credential (ES256, `credProtect` 3, RP ID `yb`).  `HKDF(K2, label)` is
HKDF-SHA256 with `ikm = K2`, no salt, `info = label`, 32 bytes.  All
integers are little-endian.

### 11.1 Objects

| Object | Content |
|---|---|
| `0x5F_0000` | store descriptor (11.2) |
| `0x5F_0001` … `0x5F_0000 + N` | chunks 0 … N−1 (N = 1–32) |

Chunk `i` is object `0x5F_0001 + i`; `NEXT_CHUNK` holds chunk indices.
Every object starts with the magic `0xF2EDF0B2` ("Fred FOB 2"), so that
readers of legacy stores refuse them.

### 11.2 Store descriptor

```
Offset   Size  Field
───────  ────  ───────────────────────────────────────────────────────
0x00      4    MAGIC = 0xF2EDF0B2
0x04      1    OBJECT_COUNT: number of chunks N (1–32)
0x05      1    TYPE = 0x01 (descriptor)
0x06      1    VERSION = 0x01
0x07      1    MGMT_ALGO: PIV algorithm of the management key
               (0x03 3DES, 0x08 AES-128, 0x0A AES-192, 0x0C AES-256)
0x08      1    CRED_ID_LEN (1–255)
0x09      L    CRED_ID: the FIDO2 credential ID (opaque; 64 bytes on a
               YubiKey 5.7)
0x09+L   32    MGMT_SALT
0x29+L   12    MGMT_NONCE
0x35+L    K    MGMT_WRAPPED: the PIV management key (K = its length)
0x35+L+K 16    MGMT_TAG
```

`MGMT_WRAPPED ‖ MGMT_TAG = AES-256-GCM(HKDF(K2(MGMT_SALT), "yb-pq-v1
management key"), MGMT_NONCE, management key, ad = bytes 0x00 …
0x29+L−1)`.  The descriptor is written last when a store is formatted.

### 11.3 Chunks

As in section 3, except: `MAGIC` is `0xF2EDF0B2`; byte 0x05 is `0x00`
(no store key slot); head byte 0x12 is `BLOB_FLAGS`, bit 0 = encrypted.

### 11.4 Blob bytes and trailer

The chain holds `STORED[0 .. BLOB_SIZE]`, then the trailer.

- Unencrypted: `STORED` is the payload (compressed or not, C-bit).
- Encrypted: `STORED = 0x03 ‖ NONCE (12) ‖ CIPHERTEXT ‖ TAG (16)`.

```
Offset  Size  Field
──────  ────  ─────────────────────────────────────────────────────────
0        1    TRAILER_VERSION = 0x03
1       32    SALT: this blob's hmac-secret salt (random per write)
33      32    CHECKSUM
65      32    SEAL (unencrypted blobs only)
```

With `META = u8 BLOB_NAME_LEN ‖ BLOB_NAME ‖ u8 BLOB_FLAGS ‖ u8 C-bit ‖
u32 BLOB_PLAIN_SIZE ‖ u32 BLOB_SIZE ‖ u32 BLOB_MTIME ‖ SALT`:

- `CHECKSUM = SHA-256("yb-pq-v1 checksum\0" ‖ META ‖ STORED)`: detects
  corruption without the PIN; anyone can compute it.
- Encrypted: `CIPHERTEXT ‖ TAG = AES-256-GCM(HKDF(K2(SALT), "yb-pq-v1
  blob encryption"), NONCE, payload, ad = "yb-pq-v1 blob\0" ‖ META)`.
  The tag is the seal.
- Unencrypted: `SEAL = HMAC-SHA256(HKDF(K2(SALT), "yb-pq-v1 blob seal"),
  CHECKSUM)`.

Reading a blob: check the checksum; then, with one assertion carrying
the salts `SALT ‖ MGMT_SALT`, unwrap the management key and check that
the card accepts it (a PIV reset is detected there), then check the seal
or decrypt.

### 11.5 File magic

Not yet in the `file` database (to register, as for section 9).

