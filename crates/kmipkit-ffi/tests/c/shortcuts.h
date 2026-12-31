/*
 * What the common tests of the shortcuts share (common_shortcuts.c,
 * common_post_quantum.c): how a call is checked, and the servers, which
 * KMIP_TEST_SHORTCUTS names, `word=port` each, as many as are asked for.
 */
#ifndef SHORTCUTS_H
#define SHORTCUTS_H

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kmipkit.h"

static int failures = 0;

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__,  \
                    #condition);                                              \
            failures++;                                                       \
        }                                                                     \
    } while (0)

/* A call that has to go well, and says why if it does not. */
#define GOES(call)                                                            \
    do {                                                                      \
        kmip_error *error = NULL;                                             \
        if ((call) != KMIP_STATUS_OK) {                                       \
            fprintf(stderr, "%s:%d: %s: %s\n", __FILE__, __LINE__, #call,     \
                    kmip_error_message(error));                               \
            failures++;                                                       \
        }                                                                     \
        kmip_error_free(error);                                               \
    } while (0)

/* `call` fails with `status` and says `words`, with a space for each `_`. */
#define REFUSED(call, status, words)                                          \
    do {                                                                      \
        kmip_error *error = NULL;                                             \
        const kmip_status got = (call);                                       \
        is_said(__LINE__, got, status, error, words);                         \
        kmip_error_free(error);                                               \
    } while (0)

static void is_said(int line, kmip_status got, kmip_status wanted, const kmip_error *error,
                    const char *words)
{
    char spaced[256];
    snprintf(spaced, sizeof spaced, "%s", words);
    for (char *at = spaced; *at != '\0'; at++) {
        *at = *at == '_' ? ' ' : *at;
    }
    const char *message = error == NULL ? "" : kmip_error_message(error);
    if (got != wanted || strstr(message, spaced) == NULL) {
        fprintf(stderr, "%s:%d: status %u and not %u, or it does not say \"%s\": %s\n", __FILE__,
                line, (unsigned)got, (unsigned)wanted, spaced, message);
        failures++;
    }
}

/* The options of the next server of `words`. */
static kmip_options to(const char *words)
{
    static char all[8192];
    if (all[0] == '\0') {
        snprintf(all, sizeof all, " %s", getenv("KMIP_TEST_SHORTCUTS"));
    }
    char wanted[128];
    snprintf(wanted, sizeof wanted, " %s=", words);
    char *found = strstr(all, wanted);
    if (found == NULL) {
        fprintf(stderr, "no more servers of %s\n", words);
        exit(2);
    }
    found[1] = '!'; /* taken */
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = (uint16_t)atoi(found + strlen(wanted));
    options.ca_file = getenv("KMIP_TEST_CA");
    options.certificate_file = getenv("KMIP_TEST_CERT");
    options.key_file = getenv("KMIP_TEST_KEY");
    const bool new = strstr(words, "3.0") != NULL || strcmp(words, "post-quantum") == 0;
    options.version = new ? KMIP_VERSION_3_0 : KMIP_VERSION_2_1;
    return options;
}

static kmip_client *on(const char *words)
{
    const kmip_options options = to(words);
    kmip_client *client = NULL;
    GOES(kmip_connect(&options, &client, &error));
    return client;
}

#endif
