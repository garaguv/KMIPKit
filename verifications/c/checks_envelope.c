/*
 * Envelope encryption (kmip_envelope_*, docs/envelope.md) against the server:
 * data sealed here with a data key that a KMS key protects with Encrypt and
 * Decrypt in AES-GCM, opened again, refused when changed, and moved to
 * another KMS key, one message or a folder of files at once. The library
 * does the work: a check that does not pass says what a program that seals
 * data cannot do on this server.
 *
 * The counterpart of verifications/rust/src/checks/envelope.rs: the same
 * checks, in the same order, with the same rows, variants and texts.
 */

/* mkdtemp, which macOS hides from a program that asks for POSIX alone */
#define _POSIX_C_SOURCE 200809L
#define _DARWIN_C_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "checks.h"

#define AREA AREA_AGILITY

/* The data the checks seal. */
static const char PLAINTEXT[] = "kmipkit envelope";
/* The context the data is sealed with. */
static const char CONTEXT[] = "table=users;column=iban";

#define FILES 3

/* An Active AES-256 key that may Encrypt and Decrypt, destroyed when the
 * check ends. */
static bool kms_key(session *s, const char **id)
{
    return kit_active_aes(s, 256, CIPHER_USAGE, id);
}

/* An envelope of `key`; NULL, with the failure recorded, if it cannot be. */
static kmip_envelope *envelope_of(session *s, const char *key)
{
    kmip_envelope *envelope = NULL;
    if (!session_settle(s, "Envelope",
                        kmip_envelope_new(&(kmip_id){.text = key}, &envelope, &s->error), NULL)) {
        return NULL;
    }
    return envelope;
}

static bool seal(session *s, kmip_envelope *envelope, kmip_bytes *sealed)
{
    kmip_buffer buffer = KMIP_BUFFER_INIT;
    if (session_client(s) == NULL ||
        !session_settle(s, "Seal",
                        kmip_envelope_seal(envelope, s->client, (const uint8_t *)PLAINTEXT,
                                           strlen(PLAINTEXT), (const uint8_t *)CONTEXT,
                                           strlen(CONTEXT), &buffer, &s->error),
                        NULL)) {
        return false;
    }
    *sealed = keep_buffer(s, buffer);
    return true;
}

/* Opens `sealed` with the context of the checks and fails unless it is the
 * data sealed. */
static bool opens(session *s, const char *step, kmip_envelope *envelope, kmip_bytes sealed,
                  const char *what)
{
    kmip_buffer buffer = KMIP_BUFFER_INIT;
    if (session_client(s) == NULL ||
        !session_settle(s, step,
                        kmip_envelope_open(envelope, s->client, sealed.data, sealed.len,
                                           (const uint8_t *)CONTEXT, strlen(CONTEXT), &buffer,
                                           &s->error),
                        NULL)) {
        return false;
    }
    const kmip_bytes opened = keep_buffer(s, buffer);
    return ensure(s,
                  opened.len == strlen(PLAINTEXT) &&
                      memcmp(opened.data, PLAINTEXT, opened.len) == 0,
                  "%s", what);
}

/* An Open that must be refused as not authentic, and not for another
 * reason. */
static bool refused(session *s, const char *step, kmip_envelope *envelope, kmip_bytes sealed,
                    const char *context)
{
    kmip_buffer buffer = KMIP_BUFFER_INIT;
    if (session_client(s) == NULL) {
        return false;
    }
    const kmip_status status =
        kmip_envelope_open(envelope, s->client, sealed.data, sealed.len,
                           (const uint8_t *)context, strlen(context), &buffer, &s->error);
    if (status == KMIP_STATUS_INTEGRITY) {
        kmip_error_free(s->error);
        s->error = NULL;
        return true;
    }
    if (status == KMIP_STATUS_OK) {
        keep_buffer(s, buffer);
        return fail_wrong(s, "%s was not refused", step);
    }
    return session_settle(s, step, status, NULL);
}

static bool seal_and_open(session *s, const void *argument)
{
    (void)argument;
    const char *key = NULL;
    kmip_bytes sealed = {0};
    if (!kms_key(s, &key)) {
        return false;
    }
    kmip_envelope *envelope = envelope_of(s, key);
    const bool passed = envelope != NULL && seal(s, envelope, &sealed) &&
                        opens(s, "Open", envelope, sealed, "the data opened is not the data sealed");
    kmip_envelope_free(envelope);
    return passed;
}

static bool changed(session *s, const void *argument)
{
    (void)argument;
    const char *key = NULL;
    kmip_bytes sealed = {0};
    if (!kms_key(s, &key)) {
        return false;
    }
    kmip_envelope *envelope = envelope_of(s, key);
    bool passed = envelope != NULL && seal(s, envelope, &sealed) &&
                  refused(s, "Open with another context", envelope, sealed, "another context");
    if (passed) {
        /* The session keeps the buffer, which the library allocated: it may be changed. */
        ((uint8_t *)sealed.data)[sealed.len - 1] ^= 1;
        passed = refused(s, "Open of a changed byte", envelope, sealed, CONTEXT);
    }
    kmip_envelope_free(envelope);
    return passed;
}

static bool rewrap(session *s, const void *argument)
{
    (void)argument;
    const char *first_key = NULL;
    const char *second_key = NULL;
    kmip_bytes sealed = {0};
    if (!kms_key(s, &first_key) || !kms_key(s, &second_key)) {
        return false;
    }
    kmip_envelope *first = envelope_of(s, first_key);
    kmip_envelope *second = first != NULL ? envelope_of(s, second_key) : NULL;
    bool passed = second != NULL && seal(s, first, &sealed);
    if (passed) {
        kmip_buffer buffer = KMIP_BUFFER_INIT;
        passed = session_client(s) != NULL &&
                 session_settle(s, "Rewrap",
                                kmip_envelope_rewrap(first, s->client, sealed.data, sealed.len,
                                                     &(kmip_id){.text = second_key}, &buffer,
                                                     &s->error),
                                NULL);
        passed = passed && opens(s, "Open with the second key", second, keep_buffer(s, buffer),
                                 "the data opened after the rewrap is not the data sealed");
    }
    kmip_envelope_free(first);
    kmip_envelope_free(second);
    return passed;
}

static bool write_file(session *s, const char *path, kmip_bytes data)
{
    FILE *file = fopen(path, "wb");
    const bool written = file != NULL && fwrite(data.data, 1, data.len, file) == data.len;
    const bool closed = file != NULL && fclose(file) == 0;
    return ensure(s, written && closed, "a sealed file: %s cannot be written", path);
}

/* kmip_envelope_rewrap_files, settled: the report, or NULL with the failure
 * recorded. */
static kmip_rewrap_report *rewrap_all(session *s, const char *step, kmip_envelope *envelope,
                                      const char *const *files)
{
    kmip_rewrap_report *report = NULL;
    if (session_client(s) == NULL ||
        !session_settle(s, step,
                        kmip_envelope_rewrap_files(envelope, s->client, files, FILES, &report,
                                                   &s->error),
                        NULL)) {
        return NULL;
    }
    return report;
}

/* Seals three files with one key, rewraps them to another, and runs the
 * rewrap again. */
static bool files_moved(session *s, const char *const *files)
{
    const char *old_key = NULL;
    const char *new_key = NULL;
    if (!kms_key(s, &old_key) || !kms_key(s, &new_key)) {
        return false;
    }
    kmip_envelope *first = envelope_of(s, old_key);
    kmip_envelope *moving = first != NULL ? envelope_of(s, new_key) : NULL;
    bool passed = moving != NULL &&
                  session_settle(s, "Envelope",
                                 kmip_envelope_accept(moving, &(kmip_id){.text = old_key},
                                                      &s->error),
                                 NULL);
    for (size_t index = 0; passed && index < FILES; index++) {
        kmip_bytes sealed = {0};
        passed = seal(s, first, &sealed) && write_file(s, files[index], sealed);
    }
    kmip_rewrap_report *report =
        passed ? rewrap_all(s, "Rewrap the files", moving, files) : NULL;
    if (report != NULL) {
        const size_t failed = kmip_rewrap_report_failed_count(report);
        if (failed > 0) {
            const kmip_error *error = kmip_rewrap_report_failed_error(report, 0);
            passed = fail_wrong(s, "%zu of the files failed, %s: %s", failed,
                                kmip_rewrap_report_failed_path(report, 0),
                                kmip_error_message(error));
        } else {
            passed = ensure(s, kmip_rewrap_report_rewrapped(report) == FILES,
                            "%zu files rewrapped of %d", kmip_rewrap_report_rewrapped(report),
                            FILES);
        }
        kmip_rewrap_report_free(report);
    } else {
        passed = false;
    }
    if (passed) {
        kmip_rewrap_report *again = rewrap_all(s, "Rewrap the files again", moving, files);
        passed = again != NULL &&
                 ensure(s,
                        kmip_rewrap_report_rewrapped(again) == 0 &&
                            kmip_rewrap_report_failed_count(again) == 0,
                        "the second run rewrapped %zu files and failed %zu",
                        kmip_rewrap_report_rewrapped(again),
                        kmip_rewrap_report_failed_count(again));
        kmip_rewrap_report_free(again);
    }
    if (passed) {
        size_t length = 0;
        uint8_t *data = read_file(files[0], &length);
        passed = ensure(s, data != NULL, "a rewrapped file: %s cannot be read", files[0]);
        if (passed) {
            const kmip_bytes sealed = {keep_memory(s, data), length};
            kmip_envelope *only_new = envelope_of(s, new_key);
            passed = only_new != NULL &&
                     opens(s, "Open with the new key", only_new, sealed,
                           "a file opened after the rewrap is not the data sealed");
            kmip_envelope_free(only_new);
        }
    }
    kmip_envelope_free(first);
    kmip_envelope_free(moving);
    return passed;
}

static bool rewrap_files(session *s, const void *argument)
{
    (void)argument;
    const char *temporary = getenv("TMPDIR");
    char *folder = keep_format(s, "%s/kmipkit-interop-XXXXXX",
                               temporary != NULL && *temporary != '\0' ? temporary : "/tmp");
    if (!ensure(s, mkdtemp(folder) != NULL, "the folder of the files: %s cannot be made",
                folder)) {
        return false;
    }
    const char *files[FILES];
    for (size_t index = 0; index < FILES; index++) {
        files[index] = keep_format(s, "%s/%zu.sealed", folder, index);
    }
    const bool passed = files_moved(s, files);
    for (size_t index = 0; index < FILES; index++) {
        unlink(files[index]);
    }
    rmdir(folder);
    return passed;
}

void checks_envelope(session *s)
{
    check(s, AREA, "Envelope: seal and open", "an Active AES-256 key",
          "Create; Activate; Encrypt (the data key, AES-GCM); Decrypt", seal_and_open, NULL);
    check(s, AREA, "Envelope: a changed byte or another context is refused",
          "an Active AES-256 key", "Create; Activate; Encrypt; Decrypt (twice)", changed, NULL);
    check(s, AREA, "Envelope: rewrap to another key", "two Active AES-256 keys",
          "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt",
          rewrap, NULL);
    check(s, AREA, "Envelope: rewrap of files, resumable",
          "three files sealed with one Active AES-256 key, moved to another",
          "Create; Activate (two keys); Encrypt (three files); Decrypt and Encrypt (each file); "
          "Decrypt",
          rewrap_files, NULL);
}
