/* SPDX-FileCopyrightText: Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
 * SPDX-License-Identifier: MIT */

#ifndef YUBIBLOB_H
#define YUBIBLOB_H

/* Generated from rust/yubiblob by cbindgen: do not edit. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/**
 * The interface's version.  At startup, check that
 * `yubiblob_abi_version() == YUBIBLOB_ABI_VERSION`, and that
 * `(int)yubiblob_abi_minor() >= YUBIBLOB_ABI_MINOR` (signed: compilers
 * warn of an unsigned number compared with a minor of 0).
 */
#define YUBIBLOB_ABI_VERSION 4

/**
 * Raised when functions, flags, statuses or values are added.  Accept a
 * status or a value that you don't know.
 */
#define YUBIBLOB_ABI_MINOR 0

/**
 * What a getter of a `YUBIBLOB_FAMILY_*`, `_KIND_*`, `_PIN_*` or
 * `_VERDICT_*` returns for NULL.
 */
#define YUBIBLOB_INVALID UINT32_MAX

/**
 * `yubiblob_session_open`: keep the store's management key from the first
 * touch on.  Unencrypted blobs are then written and removed without PIN
 * or touch, until `yubiblob_session_forget_management_key`.
 */
#define YUBIBLOB_OPEN_CACHE_MANAGEMENT_KEY 8

/**
 * `yubiblob_session_store`: encrypt the blob; reading it takes the PIN.
 */
#define YUBIBLOB_STORE_ENCRYPT 1

/**
 * `yubiblob_session_store`: compress the blob if that makes it smaller.
 */
#define YUBIBLOB_STORE_COMPRESS 2

/**
 * `yubiblob_session_store`: fail with `YUBIBLOB_ERR_CHANGED` if the blob
 * changed on the security key since the session last read it.
 */
#define YUBIBLOB_STORE_IF_UNCHANGED 4

/**
 * `yubiblob_session_remove`: as `YUBIBLOB_STORE_IF_UNCHANGED`.
 */
#define YUBIBLOB_REMOVE_IF_UNCHANGED 1

#define YUBIBLOB_FAMILY_YUBIKEY 0

/**
 * A Thales SafeNet eToken Fusion.
 */
#define YUBIBLOB_FAMILY_ETOKEN_FUSION 1

/**
 * A legacy store, protected by the PIV PIN, made by older versions of yb.
 */
#define YUBIBLOB_KIND_LEGACY 0

/**
 * A store, protected by the FIDO2 PIN and touches: what `yb format` makes.
 */
#define YUBIBLOB_KIND_STORE 1

/**
 * The store asks for the PIV PIN.
 */
#define YUBIBLOB_PIN_PIV 0

/**
 * The store asks for the FIDO2 PIN.
 */
#define YUBIBLOB_PIN_FIDO2 1

/**
 * The blob's signature verifies (a legacy store).
 */
#define YUBIBLOB_VERDICT_VERIFIED 0

/**
 * Written before yb signed blobs.
 */
#define YUBIBLOB_VERDICT_UNSIGNED 1

/**
 * The blob can't be checked here.
 */
#define YUBIBLOB_VERDICT_UNVERIFIABLE 2

/**
 * The blob is damaged or was tampered with.
 */
#define YUBIBLOB_VERDICT_CORRUPTED 3

/**
 * The blob's checksum is right: not damaged, but a forgery would not show.
 */
#define YUBIBLOB_VERDICT_CHECKSUM_OK 4

/**
 * The touch tells the session's key from the others connected.
 */
#define YUBIBLOB_TOUCH_SELECT 0

/**
 * The touch confirms a read or a write of the store.
 */
#define YUBIBLOB_TOUCH_CONFIRM 1

/**
 * A blob, as listed.  Borrowed: it lives as long as its list, like its
 * name.
 */
typedef struct yubiblob_blob_t yubiblob_blob_t;

/**
 * The blobs of a store, sorted by name.  Owned: `yubiblob_blobs_free`.
 */
typedef struct yubiblob_blobs_t yubiblob_blobs_t;

/**
 * A blob's content.  Owned: `yubiblob_buffer_free`.
 */
typedef struct yubiblob_buffer_t yubiblob_buffer_t;

/**
 * Ends one call from another thread.  Owned: `yubiblob_cancel_token_free`,
 * once the call it was given to has returned.
 */
typedef struct yubiblob_cancel_token_t yubiblob_cancel_token_t;

/**
 * A connected security key.  Borrowed: it lives as long as the list or the
 * session it came from, like the strings it gives.
 */
typedef struct yubiblob_device_t yubiblob_device_t;

/**
 * The security keys connected.  Owned: `yubiblob_devices_free`.
 */
typedef struct yubiblob_devices_t yubiblob_devices_t;

/**
 * A session on one security key's store: the store as last read.  Owned:
 * `yubiblob_session_close`.  Any thread may use it, one at a time.
 *
 * Until it is closed, `yb format` and yb's key commands refuse to run on
 * that security key.
 */
typedef struct yubiblob_session_t yubiblob_session_t;

/**
 * What a function that can fail returns: `YUBIBLOB_OK`, or a
 * `YUBIBLOB_ERR_*`.  Out parameters are written only on success.
 */
typedef int32_t yubiblob_status_t;

/**
 * Called when the security key waits for a touch: show a prompt.  `reason`
 * is a `YUBIBLOB_TOUCH_*`.
 *
 * It runs on the thread of the call, during the call.  It may cancel the
 * call's token and read `yubiblob_session_device`; any other call on a
 * security key or on the session fails.  It must not let a C++ exception
 * or a `longjmp` out.
 */
typedef void (*yubiblob_touch_waiting_t)(uint32_t reason, void *user);

/**
 * Called when the security key no longer waits for the touch, whatever the
 * outcome: remove the prompt.  Same rules as `yubiblob_touch_waiting_t`.
 */
typedef void (*yubiblob_touch_done_t)(void *user);

#define YUBIBLOB_OK 0

/**
 * No blob of that name.
 */
#define YUBIBLOB_ERR_NOT_FOUND 1

/**
 * The content doesn't fit; nothing was written.
 */
#define YUBIBLOB_ERR_STORE_FULL 2

/**
 * The security key ran out of memory while writing; blobs keep their
 * previous content.
 */
#define YUBIBLOB_ERR_CARD_FULL 3

/**
 * The PIN is wrong; `yubiblob_last_error_pin_tries()` tells the attempts
 * left.
 */
#define YUBIBLOB_ERR_WRONG_PIN 4

/**
 * The PIN is blocked.
 */
#define YUBIBLOB_ERR_PIN_BLOCKED 5

/**
 * No security key, none with that id, or the session's is gone.
 */
#define YUBIBLOB_ERR_NO_DEVICE 6

/**
 * Several security keys, and none named.
 */
#define YUBIBLOB_ERR_SEVERAL_DEVICES 7

/**
 * The security key isn't set up for yb (`yb format`), or its store can't
 * be read.
 */
#define YUBIBLOB_ERR_NO_STORE 8

/**
 * The security key was removed during the call.
 */
#define YUBIBLOB_ERR_CARD_REMOVED 9

/**
 * The blob is damaged.
 */
#define YUBIBLOB_ERR_CORRUPTED 10

/**
 * A write to a legacy store behind a factory PIN or PUK.
 */
#define YUBIBLOB_ERR_DEFAULT_CREDENTIALS 11

/**
 * A bad argument, or a call made from inside a touch callback.
 */
#define YUBIBLOB_ERR_INVALID_ARGUMENT 12

/**
 * Anything else; see `yubiblob_last_error_message()`.
 */
#define YUBIBLOB_ERR_INTERNAL 13

/**
 * A blob's seal doesn't verify, or the management key doesn't match;
 * nothing was returned or written.
 */
#define YUBIBLOB_ERR_TAMPERED 14

/**
 * The security key wasn't touched in time, or the touch was refused.
 */
#define YUBIBLOB_ERR_NO_TOUCH 15

/**
 * 3 PIN attempts or fewer are left: the PIN was not tried.
 */
#define YUBIBLOB_ERR_FEW_PIN_ATTEMPTS 16

/**
 * The security key must be unplugged and plugged back.
 */
#define YUBIBLOB_ERR_REPLUG 17

/**
 * The credential that protects the store is gone.
 */
#define YUBIBLOB_ERR_NO_CREDENTIAL 18

/**
 * The security key's FIDO2 side can't be found or opened.
 */
#define YUBIBLOB_ERR_NO_FIDO2_ACCESS 19

/**
 * `yubiblob_session_fetch_unencrypted` on an encrypted blob.
 */
#define YUBIBLOB_ERR_ENCRYPTED 20

/**
 * An `IF_UNCHANGED` flag, and the blob changed; nothing was written, and
 * the session has read the store again.
 */
#define YUBIBLOB_ERR_CHANGED 21

/**
 * This machine lacks what yb needs; the message says what.
 */
#define YUBIBLOB_ERR_UNAVAILABLE 22

/**
 * The PIN is needed and none was given; nothing was sent to the key.
 */
#define YUBIBLOB_ERR_PIN_REQUIRED 23

/**
 * The call's cancel token was canceled; nothing was written.
 */
#define YUBIBLOB_ERR_CANCELED 24

/**
 * A store of this kind isn't supported on this platform.
 */
#define YUBIBLOB_ERR_UNSUPPORTED 25

/**
 * Another program is in the way; nothing was written.
 */
#define YUBIBLOB_ERR_BUSY 26

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/**
 * The library's `YUBIBLOB_ABI_VERSION`.
 */
uint32_t yubiblob_abi_version(void);

/**
 * The library's `YUBIBLOB_ABI_MINOR`.
 */
uint32_t yubiblob_abi_minor(void);

/**
 * The library's release, e.g. "0.8.0", for people.  Static.
 */
const char *yubiblob_version(void);

/**
 * What the calling thread's last failure was, for people, in English;
 * empty before any.  It names no serial number and no secret.  Valid until
 * that thread's next failing call; a success doesn't clear it.
 */
const char *yubiblob_last_error_message(void);

/**
 * The PIN attempts left after the calling thread's last failure, if it was
 * `YUBIBLOB_ERR_WRONG_PIN`; -1 if unknown.
 */
int32_t yubiblob_last_error_pin_tries(void);

/**
 * Whether canceling ends a pending touch at once (Linux).  Elsewhere, the
 * call ends with `YUBIBLOB_ERR_CANCELED` once the touch is given or times
 * out.
 */
bool yubiblob_touch_cancel_supported(void);

/**
 * The security keys connected; none is not a failure.  Uses them: waits at
 * most 90 s for other programs, then `YUBIBLOB_ERR_BUSY`.
 *
 * # Safety
 * `cancel` is NULL or a token; `out` can be written.
 */
yubiblob_status_t yubiblob_devices_list(const struct yubiblob_cancel_token_t *cancel,
                                        struct yubiblob_devices_t **out);

/**
 * # Safety
 * `devices` is NULL or a list.
 */
size_t yubiblob_devices_count(const struct yubiblob_devices_t *devices);

/**
 * The `i`th security key; NULL out of range.
 *
 * # Safety
 * `devices` is NULL or a list.
 */
const struct yubiblob_device_t *yubiblob_devices_get(const struct yubiblob_devices_t *devices,
                                                     size_t i);

/**
 * # Safety
 * `devices` is NULL or a list, freed once.
 */
void yubiblob_devices_free(struct yubiblob_devices_t *devices);

/**
 * Its name for `yubiblob_session_open`, e.g. "yubikey/32283437".
 *
 * # Safety
 * `device` is NULL or a device.
 */
const char *yubiblob_device_id(const struct yubiblob_device_t *device);

/**
 * The serial number printed on it.
 *
 * # Safety
 * `device` is NULL or a device.
 */
const char *yubiblob_device_serial(const struct yubiblob_device_t *device);

/**
 * A `YUBIBLOB_FAMILY_*`.
 *
 * # Safety
 * `device` is NULL or a device.
 */
uint32_t yubiblob_device_family(const struct yubiblob_device_t *device);

/**
 * Its product name; NULL when it tells none.
 *
 * # Safety
 * `device` is NULL or a device.
 */
const char *yubiblob_device_label(const struct yubiblob_device_t *device);

/**
 * # Safety
 * `device` is NULL or a device.
 */
const char *yubiblob_device_firmware(const struct yubiblob_device_t *device);

/**
 * Whether it is set up for yb.
 *
 * # Safety
 * `device` is NULL or a device.
 */
bool yubiblob_device_has_store(const struct yubiblob_device_t *device);

/**
 * A token for one call.  A canceled token stays canceled: make a new one
 * for each call.
 *
 * # Safety
 * `out` can be written.
 */
yubiblob_status_t yubiblob_cancel_token_new(struct yubiblob_cancel_token_t **out);

/**
 * End the call this token was given to, with `YUBIBLOB_ERR_CANCELED`:
 * before its turn, or at a touch.  A call past its touch completes.  From
 * any thread.
 *
 * # Safety
 * `token` is NULL or a token that isn't freed meanwhile.
 */
void yubiblob_cancel_token_cancel(const struct yubiblob_cancel_token_t *token);

/**
 * # Safety
 * `token` is NULL or a token that isn't freed meanwhile.
 */
bool yubiblob_cancel_token_is_canceled(const struct yubiblob_cancel_token_t *token);

/**
 * # Safety
 * `token` is NULL or a token that no call and no thread uses, freed once.
 */
void yubiblob_cancel_token_free(struct yubiblob_cancel_token_t *token);

/**
 * Open a session on `device` (a `yubiblob_device_id`, or a serial number;
 * NULL: the only one connected), reading its store.  `flags`:
 * `YUBIBLOB_OPEN_*`.
 *
 * Every call that takes `cancel` uses the security key: it blocks, waits
 * at most 90 s for other programs (then `YUBIBLOB_ERR_BUSY`), and may ask
 * for a touch.  `cancel` is a token that ends it, or NULL.
 *
 * # Safety
 * `device` is NULL or a string; `cancel` is NULL or a token; `out` can be
 * written.
 */
yubiblob_status_t yubiblob_session_open(const char *device,
                                        uint32_t flags,
                                        const struct yubiblob_cancel_token_t *cancel,
                                        struct yubiblob_session_t **out);

/**
 * Close a session.  Not from one of its touch callbacks, where this does
 * nothing.
 *
 * # Safety
 * `session` is NULL or a session, closed once.
 */
void yubiblob_session_close(struct yubiblob_session_t *session);

/**
 * Read the store again.
 *
 * # Safety
 * `session` is a session; `cancel` is NULL or a token.
 */
yubiblob_status_t yubiblob_session_refresh(struct yubiblob_session_t *session,
                                           const struct yubiblob_cancel_token_t *cancel);

/**
 * Forget the management key that `YUBIBLOB_OPEN_CACHE_MANAGEMENT_KEY`
 * keeps.
 *
 * # Safety
 * `session` is NULL or a session.
 */
void yubiblob_session_forget_management_key(struct yubiblob_session_t *session);

/**
 * Who is told of this session's touches; each `waiting` is followed by a
 * `done`.  One may be NULL; both: nobody is told.
 *
 * # Safety
 * `session` is a session; until it is closed or this is called again, the
 * callbacks can be called with `user`, on any thread that uses the session.
 */
yubiblob_status_t yubiblob_session_set_touch_observer(struct yubiblob_session_t *session,
                                                      yubiblob_touch_waiting_t waiting,
                                                      yubiblob_touch_done_t done,
                                                      void *user);

/**
 * The session's security key.  Lives as long as the session.
 *
 * # Safety
 * `session` is NULL or a session.
 */
const struct yubiblob_device_t *yubiblob_session_device(const struct yubiblob_session_t *session);

/**
 * A `YUBIBLOB_KIND_*`.
 *
 * # Safety
 * `session` is NULL or a session.
 */
uint32_t yubiblob_session_store_kind(const struct yubiblob_session_t *session);

/**
 * Which PIN to ask the user for: a `YUBIBLOB_PIN_*`.
 *
 * # Safety
 * `session` is NULL or a session.
 */
uint32_t yubiblob_session_pin_kind(const struct yubiblob_session_t *session);

/**
 * The largest content, in bytes, that `yubiblob_session_store` with these
 * `flags` would fit under `name` now, before any compression.  Replacing a
 * blob needs room for the new copy beside the old one.
 *
 * # Safety
 * `session` is a session; `name` is a string; `out` can be written.
 */
yubiblob_status_t yubiblob_session_room_for(const struct yubiblob_session_t *session,
                                            const char *name,
                                            uint32_t flags,
                                            uint64_t *out);

/**
 * The blobs, sorted by name.
 *
 * # Safety
 * `session` is a session; `out` can be written.
 */
yubiblob_status_t yubiblob_session_list(const struct yubiblob_session_t *session,
                                        struct yubiblob_blobs_t **out);

/**
 * # Safety
 * `blobs` is NULL or a list.
 */
size_t yubiblob_blobs_count(const struct yubiblob_blobs_t *blobs);

/**
 * The `i`th blob; NULL out of range.
 *
 * # Safety
 * `blobs` is NULL or a list.
 */
const struct yubiblob_blob_t *yubiblob_blobs_get(const struct yubiblob_blobs_t *blobs, size_t i);

/**
 * # Safety
 * `blobs` is NULL or a list, freed once.
 */
void yubiblob_blobs_free(struct yubiblob_blobs_t *blobs);

/**
 * # Safety
 * `blob` is NULL or a blob.
 */
const char *yubiblob_blob_name(const struct yubiblob_blob_t *blob);

/**
 * The size of its content, in bytes.
 *
 * # Safety
 * `blob` is NULL or a blob.
 */
uint64_t yubiblob_blob_size(const struct yubiblob_blob_t *blob);

/**
 * When it was stored, in Unix seconds.
 *
 * # Safety
 * `blob` is NULL or a blob.
 */
int64_t yubiblob_blob_mtime(const struct yubiblob_blob_t *blob);

/**
 * Changes with every write of the blob.
 *
 * # Safety
 * `blob` is NULL or a blob.
 */
uint64_t yubiblob_blob_generation(const struct yubiblob_blob_t *blob);

/**
 * # Safety
 * `blob` is NULL or a blob.
 */
bool yubiblob_blob_encrypted(const struct yubiblob_blob_t *blob);

/**
 * What a check without the PIN says of it: a `YUBIBLOB_VERDICT_*`.
 *
 * # Safety
 * `blob` is NULL or a blob.
 */
uint32_t yubiblob_blob_verdict(const struct yubiblob_blob_t *blob);

/**
 * An unencrypted blob, without PIN or touch: also when the PIN is blocked.
 * `verdict` (or NULL) says what was checked; `YUBIBLOB_VERDICT_CHECKSUM_OK`
 * doesn't exclude a forgery: use such content only if it has its own
 * integrity check.
 *
 * # Safety
 * `session` is a session; `name` is a string; `verdict` is NULL or can be
 * written; `out` can be written.
 */
yubiblob_status_t yubiblob_session_fetch_unencrypted(const struct yubiblob_session_t *session,
                                                     const char *name,
                                                     uint32_t *verdict,
                                                     struct yubiblob_buffer_t **out);

/**
 * A blob's content.
 *
 * The PIN, here and below, is UTF-8, `pin_len` bytes long, without a NUL;
 * a length of 0 is no PIN.  Where one is needed and none is given:
 * `YUBIBLOB_ERR_PIN_REQUIRED`, at once.
 *
 * # Safety
 * `session` is a session; `name` is a string; `pin` has `pin_len` bytes;
 * `cancel` is NULL or a token; `out` can be written.
 */
yubiblob_status_t yubiblob_session_fetch(struct yubiblob_session_t *session,
                                         const char *name,
                                         const uint8_t *pin,
                                         size_t pin_len,
                                         const struct yubiblob_cancel_token_t *cancel,
                                         struct yubiblob_buffer_t **out);

/**
 * Store a blob, replacing one of that name once the new one is written.
 * `flags`: `YUBIBLOB_STORE_*`.
 *
 * # Safety
 * `session` is a session; `name` is a string; `data` has `len` bytes;
 * `pin` has `pin_len` bytes; `cancel` is NULL or a token.
 */
yubiblob_status_t yubiblob_session_store(struct yubiblob_session_t *session,
                                         const char *name,
                                         const uint8_t *data,
                                         size_t len,
                                         uint32_t flags,
                                         const uint8_t *pin,
                                         size_t pin_len,
                                         const struct yubiblob_cancel_token_t *cancel);

/**
 * Remove a blob.  `flags`: `YUBIBLOB_REMOVE_*`.
 *
 * # Safety
 * `session` is a session; `name` is a string; `pin` has `pin_len` bytes;
 * `cancel` is NULL or a token.
 */
yubiblob_status_t yubiblob_session_remove(struct yubiblob_session_t *session,
                                          const char *name,
                                          uint32_t flags,
                                          const uint8_t *pin,
                                          size_t pin_len,
                                          const struct yubiblob_cancel_token_t *cancel);

/**
 * A buffer's bytes: never NULL for a buffer, even an empty one.
 *
 * # Safety
 * `buffer` is NULL or a buffer.
 */
const uint8_t *yubiblob_buffer_data(const struct yubiblob_buffer_t *buffer);

/**
 * # Safety
 * `buffer` is NULL or a buffer.
 */
size_t yubiblob_buffer_len(const struct yubiblob_buffer_t *buffer);

/**
 * Overwrite a buffer's bytes, and free it.
 *
 * # Safety
 * `buffer` is NULL or a buffer, freed once.
 */
void yubiblob_buffer_free(struct yubiblob_buffer_t *buffer);

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus

#endif  /* YUBIBLOB_H */
