/* SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
 *
 * SPDX-License-Identifier: MIT
 *
 * libyubiblob from C and C++ (spec 0066 S3.7): built against yubiblob.h,
 * linked with libyubiblob, run on a YubiKey (simulated by
 * scripts/check-libyubiblob, or real).  Stores a blob, lists, fetches,
 * tries a wrong PIN, removes.  It compiles as both languages.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "yubiblob.h"

#define CHECK(call)                                                              \
    do {                                                                         \
        yubiblob_status_t status_ = (call);                                      \
        if (status_ != YUBIBLOB_OK) {                                            \
            fprintf(stderr, "%s: status %d: %s\n", #call, (int)status_,          \
                    yubiblob_last_error_message());                              \
            return 1;                                                            \
        }                                                                        \
    } while (0)

#define EXPECT(cond)                                                             \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "failed: %s\n", #cond);                              \
            return 1;                                                            \
        }                                                                        \
    } while (0)

static void waiting(uint32_t reason, void* user)
{
    (void)reason;
    ++*(int*)user;
}

static void done(void* user)
{
    --*(int*)user;
}

int main(int argc, char** argv)
{
    const char* pin = argc > 1 ? argv[1] : "654321";
    const uint8_t* p = (const uint8_t*)pin;
    size_t pin_len = strlen(pin);
    const char content[] = "hello from C";

    EXPECT(yubiblob_abi_version() == YUBIBLOB_ABI_VERSION);
    EXPECT((int)yubiblob_abi_minor() >= YUBIBLOB_ABI_MINOR);
    printf("libyubiblob %s\n", yubiblob_version());

    yubiblob_devices_t* devices = NULL;
    CHECK(yubiblob_devices_list(NULL, &devices));
    EXPECT(yubiblob_devices_count(devices) >= 1);
    const yubiblob_device_t* device = yubiblob_devices_get(devices, 0);
    EXPECT(yubiblob_device_has_store(device));

    yubiblob_cancel_token_t* cancel = NULL;
    CHECK(yubiblob_cancel_token_new(&cancel));
    yubiblob_session_t* s = NULL;
    CHECK(yubiblob_session_open(yubiblob_device_id(device), 0, cancel, &s));
    EXPECT(strcmp(yubiblob_device_id(device),
                  yubiblob_device_id(yubiblob_session_device(s)))
           == 0);
    yubiblob_devices_free(devices);

    EXPECT(yubiblob_session_store_kind(s) == YUBIBLOB_KIND_LEGACY);
    EXPECT(yubiblob_session_pin_kind(s) == YUBIBLOB_PIN_PIV);
    int touches = 0;
    CHECK(yubiblob_session_set_touch_observer(s, waiting, done, &touches));

    uint32_t flags = YUBIBLOB_STORE_ENCRYPT | YUBIBLOB_STORE_COMPRESS;
    uint64_t room = 0;
    CHECK(yubiblob_session_room_for(s, "smoke-test", flags, &room));
    EXPECT(room >= sizeof content);
    CHECK(yubiblob_session_store(s, "smoke-test", (const uint8_t*)content, sizeof content,
                                 flags, p, pin_len, cancel));

    yubiblob_blobs_t* blobs = NULL;
    CHECK(yubiblob_session_list(s, &blobs));
    int found = 0;
    for (size_t i = 0; i < yubiblob_blobs_count(blobs); i++) {
        const yubiblob_blob_t* b = yubiblob_blobs_get(blobs, i);
        if (strcmp(yubiblob_blob_name(b), "smoke-test") == 0) {
            found = 1;
            EXPECT(yubiblob_blob_encrypted(b));
            EXPECT(yubiblob_blob_size(b) == sizeof content);
            EXPECT(yubiblob_blob_verdict(b) == YUBIBLOB_VERDICT_VERIFIED);
        }
    }
    yubiblob_blobs_free(blobs);
    EXPECT(found);

    yubiblob_buffer_t* data = NULL;
    CHECK(yubiblob_session_fetch(s, "smoke-test", p, pin_len, NULL, &data));
    EXPECT(yubiblob_buffer_len(data) == sizeof content);
    EXPECT(memcmp(yubiblob_buffer_data(data), content, sizeof content) == 0);
    yubiblob_buffer_free(data);
    data = NULL;

    /* No PIN, a wrong one, then the right one (which resets the counter). */
    EXPECT(yubiblob_session_fetch(s, "smoke-test", NULL, 0, NULL, &data)
           == YUBIBLOB_ERR_PIN_REQUIRED);
    EXPECT(yubiblob_session_fetch(s, "smoke-test", (const uint8_t*)"000000", 6, NULL, &data)
           == YUBIBLOB_ERR_WRONG_PIN);
    EXPECT(yubiblob_last_error_pin_tries() >= 0);
    EXPECT(data == NULL);
    CHECK(yubiblob_session_fetch(s, "smoke-test", p, pin_len, NULL, &data));
    yubiblob_buffer_free(data);

    CHECK(yubiblob_session_remove(s, "smoke-test", YUBIBLOB_REMOVE_IF_UNCHANGED, p, pin_len,
                                  NULL));
    EXPECT(touches == 0); /* each announced touch ended */
    EXPECT(yubiblob_session_fetch(s, "smoke-test", p, pin_len, NULL, &data)
           == YUBIBLOB_ERR_NOT_FOUND);

    /* A canceled token ends the call. */
    yubiblob_cancel_token_cancel(cancel);
    EXPECT(yubiblob_session_refresh(s, cancel) == YUBIBLOB_ERR_CANCELED);
    yubiblob_cancel_token_free(cancel);

    yubiblob_session_close(s);
    printf("libyubiblob from %s: ok\n",
#ifdef __cplusplus
           "C++"
#else
           "C"
#endif
    );
    return 0;
}
