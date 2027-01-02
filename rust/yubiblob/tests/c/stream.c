/* SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
 *
 * SPDX-License-Identifier: MIT
 *
 * Test tool: a stream of `yb self-test --jobs N --client` through the C
 * interface (spec 0066 S3.13.3), the same as tests/clients/stream.rs.  One
 * session, which keeps the management key; one request a line on its
 * input, one answer a line on its output.  Built by
 * scripts/check-self-test-jobs.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "yubiblob.h"

/* The longest request: a blob of 16 KiB in hexadecimal, and its name. */
#define MAX_LINE (2 * 16384 + 1024)

/* A request's answer, when it isn't "ok" alone. */
static void answer_failure(yubiblob_status_t status)
{
    switch (status) {
    case YUBIBLOB_ERR_NOT_FOUND:
        puts("missing");
        break;
    case YUBIBLOB_ERR_STORE_FULL:
        puts("full");
        break;
    case YUBIBLOB_ERR_CHANGED:
        puts("changed");
        break;
    default:
        printf("error status %d: %s\n", (int)status, yubiblob_last_error_message());
    }
}

static int digit(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

/* Decode in place; the length, or -1. */
static long from_hex(char* text)
{
    size_t n = strlen(text);
    if (n % 2 != 0) {
        return -1;
    }
    for (size_t i = 0; i < n; i += 2) {
        int high = digit(text[i]);
        int low = digit(text[i + 1]);
        if (high < 0 || low < 0) {
            return -1;
        }
        text[i / 2] = (char)(high << 4 | low);
    }
    return (long)(n / 2);
}

static void answer(yubiblob_session_t* s, const uint8_t* pin, size_t pin_len, char* line)
{
    const char* request = strtok(line, " ");
    const char* name = strtok(NULL, " ");
    yubiblob_status_t status = YUBIBLOB_OK;

    if (request == NULL) {
        puts("error not a request");
    } else if (strcmp(request, "refresh") == 0) {
        status = yubiblob_session_refresh(s, NULL);
        if (status == YUBIBLOB_OK) {
            puts("ok");
        }
    } else if (strcmp(request, "list") == 0) {
        yubiblob_blobs_t* blobs = NULL;
        status = yubiblob_session_list(s, &blobs);
        if (status == YUBIBLOB_OK) {
            fputs("ok", stdout);
            for (size_t i = 0; i < yubiblob_blobs_count(blobs); i++) {
                printf(" %s", yubiblob_blob_name(yubiblob_blobs_get(blobs, i)));
            }
            putchar('\n');
            yubiblob_blobs_free(blobs);
        }
    } else if (name == NULL) {
        puts("error not a request");
    } else if (strcmp(request, "fetch") == 0) {
        yubiblob_buffer_t* content = NULL;
        status = yubiblob_session_fetch(s, name, pin, pin_len, NULL, &content);
        if (status == YUBIBLOB_OK) {
            const uint8_t* data = yubiblob_buffer_data(content);
            fputs("ok ", stdout);
            for (size_t i = 0; i < yubiblob_buffer_len(content); i++) {
                printf("%02x", data[i]);
            }
            putchar('\n');
            yubiblob_buffer_free(content);
        }
    } else if (strcmp(request, "remove") == 0) {
        status = yubiblob_session_remove(s, name, 0, pin, pin_len, NULL);
        if (status == YUBIBLOB_OK) {
            puts("ok");
        }
    } else if (strcmp(request, "store") == 0) {
        const char* options = strtok(NULL, " ");
        char* hex = strtok(NULL, " ");
        long len = options != NULL && hex != NULL ? from_hex(hex) : -1;
        if (len < 0) {
            puts("error not a request");
        } else {
            uint32_t flags = 0;
            if (strchr(options, 'e') != NULL) {
                flags |= YUBIBLOB_STORE_ENCRYPT;
            }
            if (strchr(options, 'u') != NULL) {
                flags |= YUBIBLOB_STORE_IF_UNCHANGED;
            }
            status = yubiblob_session_store(s, name, (const uint8_t*)hex, (size_t)len, flags,
                                            pin, pin_len, NULL);
            if (status == YUBIBLOB_OK) {
                puts("ok");
            }
        }
    } else {
        puts("error not a request");
    }
    if (status != YUBIBLOB_OK) {
        answer_failure(status);
    }
    fflush(stdout);
}

int main(int argc, char** argv)
{
    static char line[MAX_LINE];
    const char* pin = getenv("YB_PIN");
    if (argc != 2 || pin == NULL) {
        fprintf(stderr, "usage: YB_PIN=... stream <serial>\n");
        return 2;
    }
    yubiblob_session_t* s = NULL;
    yubiblob_status_t status =
        yubiblob_session_open(argv[1], YUBIBLOB_OPEN_CACHE_MANAGEMENT_KEY, NULL, &s);
    if (status != YUBIBLOB_OK) {
        fprintf(stderr, "open: status %d: %s\n", (int)status, yubiblob_last_error_message());
        return 1;
    }
    while (fgets(line, sizeof line, stdin) != NULL) {
        line[strcspn(line, "\n")] = '\0';
        answer(s, (const uint8_t*)pin, strlen(pin), line);
    }
    yubiblob_session_close(s);
    return 0;
}
