/*
 * Envelope encryption (kmip_envelope_*, docs/envelope.md) against the server:
 * data sealed here with a data key that a KMS key protects with Encrypt and
 * Decrypt in AES-GCM, opened again, refused when changed, and moved to
 * another KMS key, one message or a folder of files at once. The library
 * does the work: a check that does not pass says what a program that seals
 * data cannot do on this server.
 *
 * The counterpart of verifications/runners/rust/src/checks/envelope.rs: the same
 * checks, in the same order, with the same rows, variants and texts.
 */

/* nftw; and mkdtemp, which macOS hides from a program that asks for POSIX alone */
#define _XOPEN_SOURCE 700
#define _DARWIN_C_SOURCE

#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "checks.h"

#define AREA AREA_ENVELOPE

/* The data the checks seal. */
static const char PLAINTEXT[] = "kmipkit envelope";
/* The context the data is sealed with. */
static const char CONTEXT[] = "table=users;column=iban";

#define FILES 3

bool kms_key(session *s, const char **id)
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

static void release_envelope(void *envelope)
{
    kmip_envelope_free(envelope);
}

bool kept_envelope(session *s, const char *key, kmip_envelope **envelope)
{
    *envelope = envelope_of(s, key);
    if (*envelope == NULL) {
        return false;
    }
    keep_other(s, *envelope, release_envelope);
    return true;
}

static int remove_one(const char *path, const struct stat *what, int kind, struct FTW *where)
{
    (void)what;
    (void)kind;
    (void)where;
    remove(path);
    return 0; /* the others go all the same */
}

static void remove_folder(void *path)
{
    /* What is in a folder first, and no link is followed. */
    nftw(path, remove_one, 8, FTW_DEPTH | FTW_PHYS);
    free(path);
}

const char *new_folder(session *s)
{
    const char *temporary = getenv("TMPDIR");
    char *folder = keep_format(s, "%s/kmipkit-interop-XXXXXX",
                               temporary != NULL && *temporary != '\0' ? temporary : "/tmp");
    if (!ensure(s, mkdtemp(folder) != NULL, "the folder of the files: %s cannot be made",
                folder)) {
        return NULL;
    }
    keep_other(s, copy_text(folder), remove_folder);
    return folder;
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

/* Whether `status` is a refusal as not authentic, and not for another
 * reason. */
static bool is_refused(session *s, const char *step, kmip_status status)
{
    if (status == KMIP_STATUS_INTEGRITY) {
        kmip_error_free(s->error);
        s->error = NULL;
        return true;
    }
    if (status == KMIP_STATUS_OK) {
        return fail_wrong(s, "%s was not refused", step);
    }
    return session_settle(s, step, status, NULL);
}

static bool bytes_refused(session *s, const char *step, kmip_envelope *envelope,
                          kmip_bytes sealed, kmip_bytes context)
{
    kmip_buffer buffer = KMIP_BUFFER_INIT;
    if (session_client(s) == NULL) {
        return false;
    }
    const kmip_status status = kmip_envelope_open(envelope, s->client, sealed.data, sealed.len,
                                                  context.data, context.len, &buffer, &s->error);
    kmip_buffer_free(&buffer);
    return is_refused(s, step, status);
}

bool envelope_refused(session *s, const char *step, kmip_envelope *envelope, kmip_bytes sealed,
                      const char *context)
{
    return bytes_refused(s, step, envelope, sealed, text_bytes(context));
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
                  envelope_refused(s, "Open with another context", envelope, sealed, "another context");
    if (passed) {
        /* The session keeps the buffer, which the library allocated: it may be changed. */
        ((uint8_t *)sealed.data)[sealed.len - 1] ^= 1;
        passed = envelope_refused(s, "Open of a changed byte", envelope, sealed, CONTEXT);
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

bool write_file(session *s, const char *path, kmip_bytes data)
{
    FILE *file = fopen(path, "wb");
    const bool written = file != NULL && fwrite(data.data, 1, data.len, file) == data.len;
    const bool closed = file != NULL && fclose(file) == 0;
    return ensure(s, written && closed, "a file of this program: %s cannot be written", path);
}

/* kmip_envelope_rewrap_files, settled: the report, or NULL with the failure
 * recorded. */
static kmip_rewrap_report *rewrap_all(session *s, const char *step, kmip_envelope *envelope,
                                      const char *const *files, size_t count)
{
    kmip_rewrap_report *report = NULL;
    if (session_client(s) == NULL ||
        !session_settle(s, step,
                        kmip_envelope_rewrap_files(envelope, s->client, files, count, &report,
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
        passed ? rewrap_all(s, "Rewrap the files", moving, files, FILES) : NULL;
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
        kmip_rewrap_report *again = rewrap_all(s, "Rewrap the files again", moving, files, FILES);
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
    const char *folder = new_folder(s);
    if (folder == NULL) {
        return false;
    }
    const char *files[FILES];
    for (size_t index = 0; index < FILES; index++) {
        files[index] = keep_format(s, "%s/%zu.sealed", folder, index);
    }
    return files_moved(s, files);
}

/* The bytes 0, 1, 2... 255, 0... */
static kmip_bytes data_of(session *s, size_t size)
{
    uint8_t *out = keep_new(s, size + 1);
    for (size_t i = 0; i < size; i++) {
        out[i] = (uint8_t)i;
    }
    return bytes_of(out, size);
}

static void release_info(void *info)
{
    kmip_sealed_info_free(info);
}

static const kmip_sealed_info *info_of(session *s, kmip_bytes sealed)
{
    kmip_sealed_info *info = NULL;
    if (!session_settle(s, "Read the header",
                        kmip_envelope_info(sealed.data, sealed.len, &info, &s->error), NULL)) {
        return NULL;
    }
    keep_other(s, info, release_info);
    return info;
}

static bool two_suites(session *s, const void *argument)
{
    (void)argument;
    static const uint64_t takes[] = {16, 28};
    const char *key = NULL;
    bool passed = kms_key(s, &key);
    for (uint32_t suite = 1; passed && suite <= 2; suite++) {
        kmip_envelope *envelope = NULL, *any = NULL;
        kmip_bytes sealed;
        passed = kept_envelope(s, key, &envelope) &&
                 session_settle(s, "Envelope", kmip_envelope_set_suite(envelope, suite, &s->error),
                                NULL) &&
                 seal(s, envelope, &sealed);
        const kmip_sealed_info *info = passed ? info_of(s, sealed) : NULL;
        if (info == NULL) {
            return false;
        }
        /* The tag of its only segment and, in the suite 2, the nonce. */
        const uint64_t more = info->sealed_size - info->header_size - info->plaintext_size;
        /* Who opens does not say which: the data does. */
        passed = ensure(s, more == takes[suite - 1],
                        "the suite %u takes %llu bytes in a segment, not %llu", (unsigned)suite,
                        (unsigned long long)more, (unsigned long long)takes[suite - 1]) &&
                 kept_envelope(s, key, &any) &&
                 opens(s, "Open", any, sealed,
                       keep_format(s,
                                   "what was sealed with the suite %u is not what was opened",
                                   (unsigned)suite));
    }
    return passed;
}

/* A hook that counts the Encrypt that are sent, in the int `user`. */
static void count_encrypts(void *user, const uint8_t *message, size_t length,
                           kmip_verdict *verdict)
{
    (void)verdict; /* it is sent as it is */
    kmip_item *read = NULL;
    if (kmip_item_decode(KMIP_ENCODING_TTLV, message, length, NULL, &read, NULL) != KMIP_STATUS_OK) {
        return;
    }
    for (size_t i = 0; i < kmip_item_count(read); i++) {
        *(int *)user += child_enumeration(kmip_item_at(read, i), KMIP_TAG_OPERATION) ==
                        KMIP_OPERATION_ENCRYPT;
    }
    kmip_item_free(read);
}

/* A data key for more than one message. */
static bool data_key_again(session *s, const void *argument)
{
    (void)argument;
    const char *key = NULL;
    kmip_envelope *envelope = NULL;
    int asked = 0;
    kmip_bytes sealed[5];
    if (!kms_key(s, &key) || !kept_envelope(s, key, &envelope) ||
        !session_settle(s, "Envelope",
                        kmip_envelope_set_reuse_data_key(envelope, 5, 60000, &s->error), NULL) ||
        session_client(s) == NULL ||
        !session_settle(s, "Hook",
                        kmip_client_set_request_hook(s->client, count_encrypts, &asked, &s->error),
                        NULL)) {
        return false;
    }
    bool passed = true;
    for (size_t i = 0; passed && i < 5; i++) {
        passed = seal(s, envelope, &sealed[i]);
    }
    /* The connection has the hook: no other check has to inherit it. */
    session_reconnect(s);
    passed = passed &&
             ensure(s, asked == 1, "5 messages asked the server to encrypt %d data keys, not 1",
                    asked);
    for (size_t i = 0; passed && i < 5; i++) {
        passed = opens(s, "Open", envelope, sealed[i], "a message is not what was sealed");
    }
    return passed;
}

/* ---- Streams that give or take what they want: the common cases
 * ---- envelope_streams_in_pieces, _writer_that_fails, _reader_that_fails and
 * ---- _cleared_from_a_stream. */

/* Gives at most `most` bytes in each read, and fails when `fails` were given. */
typedef struct source {
    kmip_bytes left;
    size_t most;
    size_t fails; /* 0: never */
} source;

/* What a function of a stream that fails says: any number but 0. */
#define FAILED 28

static int32_t give(void *context, uint8_t *buffer, size_t capacity, size_t *read)
{
    source *from = context;
    if (from->fails != 0 && from->left.len <= from->fails) {
        return FAILED;
    }
    size_t some = from->left.len < from->most ? from->left.len : from->most;
    some = some < capacity ? some : capacity;
    memcpy(buffer, from->left.data, some);
    from->left.data += some;
    from->left.len -= some;
    *read = some;
    return 0;
}

/* Keeps what it is given, or fails once it has 1000 bytes. */
typedef struct target {
    text kept;
    bool fails;
    kmip_envelope *forgets; /* its data keys, each time; NULL: none */
} target;

static int32_t take(void *context, const uint8_t *bytes, size_t length)
{
    target *to = context;
    if (to->forgets != NULL &&
        kmip_envelope_clear_data_keys(to->forgets, NULL) != KMIP_STATUS_OK) {
        return FAILED;
    }
    if (to->fails && to->kept.length + length > 1000) {
        return FAILED;
    }
    text_add_bytes(&to->kept, (const char *)bytes, length);
    return 0;
}

/* The bytes that a target kept, for the session to keep. */
static kmip_bytes kept_by(session *s, target *to)
{
    const kmip_bytes bytes = keep_bytes(s, (const uint8_t *)to->kept.data, to->kept.length);
    free(to->kept.data);
    to->kept = (text){0};
    return bytes;
}

typedef kmip_status stream_call(kmip_envelope *, kmip_client *, kmip_read_function, void *,
                                kmip_write_function, void *, const uint8_t *, size_t,
                                kmip_error **);

static bool through(session *s, const char *step, stream_call *call, kmip_envelope *envelope,
                    kmip_bytes from, size_t most, kmip_bytes context, kmip_bytes *out)
{
    source reads = {from, most, 0};
    target writes = {0};
    const bool passed =
        session_client(s) != NULL &&
        session_settle(s, step,
                       call(envelope, s->client, give, &reads, take, &writes, context.data,
                            context.len, &s->error),
                       NULL);
    *out = kept_by(s, &writes);
    return passed;
}

/* A line of the common case: the segment, the size, the most bytes in each
 * read, and the context in hexadecimal (-: none). */
static bool in_pieces(session *s, const char *key, const char *row)
{
    unsigned segment = 0;
    size_t size = 0, most = 0;
    char digits[65] = "";
    if (!ensure(s, sscanf(row, "%u %zu %zu %64s", &segment, &size, &most, digits) == 4,
                "this program does not read the line %s", row)) {
        return false;
    }
    uint8_t *context = keep_new(s, sizeof digits);
    size_t length = 0;
    for (size_t i = 0; digits[0] != '-' && digits[i] != '\0' && digits[i + 1] != '\0'; i += 2) {
        const char pair[] = {digits[i], digits[i + 1], '\0'};
        context[length++] = (uint8_t)strtoul(pair, NULL, 16);
    }
    kmip_envelope *envelope = NULL;
    const kmip_bytes plain = data_of(s, size);
    kmip_bytes sealed, opened;
    if (!kept_envelope(s, key, &envelope) ||
        !session_settle(s, "Envelope",
                        kmip_envelope_set_segment_size(envelope, segment, &s->error), NULL) ||
        !through(s, "Seal", kmip_envelope_seal_stream, envelope, plain, most,
                 bytes_of(context, length), &sealed) ||
        !through(s, "Open", kmip_envelope_open_stream, envelope, sealed, most,
                 bytes_of(context, length), &opened) ||
        !ensure(s, opened.len == size && memcmp(opened.data, plain.data, size) == 0,
                "%s: what was opened is not what was sealed", row)) {
        return false;
    }
    const kmip_sealed_info *info = info_of(s, sealed);
    if (info == NULL || !ensure(s, info->segment_size == segment && info->plaintext_size == size,
                                "%s: the header says others", row)) {
        return false;
    }
    /* The context has a byte more, a zero, after it. */
    return bytes_refused(s, "Open with a byte more of context", envelope, sealed,
                         bytes_of(context, length + 1));
}

static bool streams_in_pieces(session *s, const void *argument)
{
    (void)argument;
    const char *key = NULL;
    if (!kms_key(s, &key)) {
        return false;
    }
    strings rows = common_data("envelope_streams_in_pieces");
    bool passed =
        ensure(s, rows.count > 0, "this program does not find tests/common/cases.txt");
    for (size_t i = 0; passed && i < rows.count; i++) {
        passed = in_pieces(s, key, rows.items[i]);
    }
    strings_free(&rows);
    return passed;
}

/* A function of C says a number and no words: the error has the number, and
 * the program keeps its own words. */
static bool says_the_number(session *s, kmip_status status)
{
    kmip_error *error = s->error;
    s->error = NULL;
    char number[16];
    snprintf(number, sizeof number, "(%d)", FAILED);
    const char *said = error_message(status, error);
    const bool passed =
        ensure(s, status != KMIP_STATUS_OK, "it did not fail with %s", number) &&
        ensure(s, strstr(said, number) != NULL, "the error does not say %s: %s", number, said);
    kmip_error_free(error);
    if (passed) {
        note(s, "the error has the number that the function of the program gave");
    }
    return passed;
}

static bool stream_that_fails(session *s, const void *writes)
{
    const char *key = NULL;
    kmip_envelope *envelope = NULL;
    if (!kms_key(s, &key) || !kept_envelope(s, key, &envelope) || session_client(s) == NULL) {
        return false;
    }
    const kmip_bytes plain = data_of(s, 100000);
    /* One gives 1000 bytes and fails; the other takes them all. */
    source from = {plain, writes != NULL ? plain.len : 1000,
                   writes != NULL ? 0 : plain.len - 1000};
    target to = {.fails = writes != NULL};
    const bool passed = says_the_number(
        s, kmip_envelope_seal_stream(envelope, s->client, give, &from, take, &to, NULL, 0,
                                     &s->error));
    free(to.kept.data);
    return passed;
}

static bool cleared_from_a_stream(session *s, const void *argument)
{
    (void)argument;
    const char *key = NULL;
    kmip_envelope *envelope = NULL;
    if (!kms_key(s, &key) || !kept_envelope(s, key, &envelope) ||
        !session_settle(s, "Envelope",
                        kmip_envelope_set_reuse_data_key(envelope, 10, 60000, &s->error), NULL) ||
        session_client(s) == NULL) {
        return false;
    }
    const kmip_bytes plain = data_of(s, 1000);
    source from = {plain, plain.len, 0};
    target to = {.forgets = envelope};
    const bool passed =
        session_settle(s, "Seal",
                       kmip_envelope_seal_stream(envelope, s->client, give, &from, take, &to, NULL,
                                                 0, &s->error),
                       NULL);
    const kmip_bytes sealed = kept_by(s, &to);
    kmip_buffer opened = KMIP_BUFFER_INIT;
    return passed && session_client(s) != NULL &&
           session_settle(s, "Open",
                          kmip_envelope_open(envelope, s->client, sealed.data, sealed.len, NULL, 0,
                                             &opened, &s->error),
                          NULL) &&
           ensure(s, bytes_equal(keep_buffer(s, opened), plain),
                  "what was opened is not what was sealed");
}

/* ---- The common cases envelope_of_a_large_file and envelope_same_file_twice. */

#define PIECE 65536

/* The bytes of data_of(), in a file: up to 1 GiB, so not in memory. */
static bool write_data(session *s, const char *path, uint64_t size)
{
    const kmip_bytes piece = data_of(s, PIECE);
    FILE *file = fopen(path, "wb");
    bool written = file != NULL;
    for (uint64_t left = size; written && left > 0;) {
        const size_t some = left < PIECE ? (size_t)left : PIECE;
        written = fwrite(piece.data, 1, some, file) == some;
        left -= some;
    }
    const bool closed = file != NULL && fclose(file) == 0;
    return ensure(s, written && closed, "a file of this program: %s cannot be written", path);
}

static bool same_files(session *s, const char *one, const char *other)
{
    uint8_t *a = keep_new(s, PIECE), *b = keep_new(s, PIECE);
    FILE *first = fopen(one, "rb"), *second = fopen(other, "rb");
    bool same = first != NULL && second != NULL;
    for (size_t read = PIECE; same && read == PIECE;) {
        read = fread(a, 1, PIECE, first);
        same = fread(b, 1, PIECE, second) == read && memcmp(a, b, read) == 0;
    }
    same = same && ferror(first) == 0 && ferror(second) == 0;
    if (first != NULL) {
        fclose(first);
    }
    if (second != NULL) {
        fclose(second);
    }
    return same;
}

static bool file_moved(session *s, kmip_envelope *envelope, char *const files[4])
{
    static const uint8_t context[] = "a file", another[] = "another";
    if (!write_data(s, files[0], option_number("file-size", 5 * 1024 * 1024 + 1)) ||
        session_client(s) == NULL ||
        !session_settle(s, "Seal",
                        kmip_envelope_seal_file(envelope, s->client, files[0], files[1], context,
                                                sizeof context - 1, &s->error),
                        NULL) ||
        !session_settle(s, "Open",
                        kmip_envelope_open_file(envelope, s->client, files[1], files[2], context,
                                                sizeof context - 1, &s->error),
                        NULL) ||
        !ensure(s, same_files(s, files[0], files[2]),
                "the file that was opened is not the one that was sealed")) {
        return false;
    }
    return is_refused(s, "Open with another context",
                      kmip_envelope_open_file(envelope, s->client, files[1], files[3], another,
                                              sizeof another - 1, &s->error)) &&
           ensure(s, access(files[3], F_OK) != 0, "a file that does not open was left");
}

static bool large_file(session *s, const void *argument)
{
    (void)argument;
    static const char *const names[] = {"plain", "sealed", "opened", "none"};
    const char *key = NULL;
    kmip_envelope *envelope = NULL;
    if (!kms_key(s, &key) || !kept_envelope(s, key, &envelope)) {
        return false;
    }
    const char *folder = new_folder(s);
    if (folder == NULL) {
        return false;
    }
    char *files[4];
    for (size_t i = 0; i < 4; i++) {
        files[i] = keep_format(s, "%s/%s", folder, names[i]);
    }
    return file_moved(s, envelope, files);
}

static bool twice(session *s, const char *sealed_file, const char *broken_file)
{
    const char *old_key = NULL, *new_key = NULL;
    kmip_envelope *old_one = NULL, *moving = NULL;
    kmip_bytes sealed;
    if (!kms_key(s, &old_key) || !kms_key(s, &new_key) || !kept_envelope(s, old_key, &old_one) ||
        !seal(s, old_one, &sealed) || !write_file(s, sealed_file, sealed) ||
        !write_file(s, broken_file, text_bytes("no sealed data")) ||
        !kept_envelope(s, new_key, &moving) ||
        !session_settle(s, "Envelope", kmip_envelope_accept(moving, &(kmip_id){.text = old_key}, &s->error), NULL)) {
        return false;
    }
    const char *const files[] = {sealed_file, broken_file, sealed_file, broken_file};
    kmip_rewrap_report *report = rewrap_all(s, "Rewrap the files", moving, files, 4);
    if (report == NULL) {
        return false;
    }
    const size_t rewrapped = kmip_rewrap_report_rewrapped(report);
    const size_t already = kmip_rewrap_report_already(report);
    const size_t failed = kmip_rewrap_report_failed_count(report);
    kmip_rewrap_report_free(report);
    return ensure(s, rewrapped == 1 && already == 0 && failed == 1,
                  "rewrapped, already and failed are (%zu, %zu, %zu), not (1, 0, 1)", rewrapped,
                  already, failed);
}

static bool same_file_twice(session *s, const void *argument)
{
    (void)argument;
    const char *folder = new_folder(s);
    return folder != NULL && twice(s, keep_format(s, "%s/sealed", folder),
                                   keep_format(s, "%s/broken", folder));
}

void checks_envelope(session *s)
{
    static const char *const needs[] = {"Encrypt", "Decrypt", NULL};
    /* [data-envelope/seal-and-open]
     * What is sealed with a new data key, which a key of the KMS encrypts, is opened again.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Encrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <IVLength type="Integer" value="96"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(32 bytes)"/>
     *     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
     *     <AuthenticatedEncryptionAdditionalData type="ByteString"
     *         value="4B4B45560101000000010000"/>
     *   </RequestPayload> */
    check_if(s, AREA, "Envelope: seal and open", "an Active AES-256 key",
          "Create; Activate; Encrypt (the data key, AES-GCM); Decrypt", needs, seal_and_open, NULL);
    /* [data-envelope/a-changed-byte-or-another-context]
     * Sealed data are refused if one byte changes, or if they are opened for something else than
     * they were sealed for.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Decrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <IVLength type="Integer" value="96"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(32 bytes)"/>
     *     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
     *     <AuthenticatedEncryptionAdditionalData type="ByteString"
     *         value="4B4B45560101000000010000"/>
     *     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
     *   </RequestPayload> */
    check_if(s, AREA, "Envelope: a changed byte or another context is refused",
          "an Active AES-256 key", "Create; Activate; Encrypt; Decrypt (twice)", needs, changed, NULL);
    /* [data-envelope/rewrap-to-another-key]
     * The data key goes to another key of the KMS, and the data are opened with it without being
     * encrypted again.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Encrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <IVLength type="Integer" value="96"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(32 bytes)"/>
     *     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
     *     <AuthenticatedEncryptionAdditionalData type="ByteString"
     *         value="4B4B45560101000000010000"/>
     *   </RequestPayload> */
    check_if(s, AREA, "Envelope: rewrap to another key", "two Active AES-256 keys",
          "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt",
          needs, rewrap, NULL);
    /* [data-envelope/rewrap-of-files-resumable]
     * Files that are moved to another key of the KMS, and a run that was stopped goes on where it
     * was.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Decrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <IVLength type="Integer" value="96"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(32 bytes)"/>
     *     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
     *     <AuthenticatedEncryptionAdditionalData type="ByteString"
     *         value="4B4B45560101000000010000"/>
     *     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
     *   </RequestPayload> */
    check_if(s, AREA, "Envelope: rewrap of files, resumable",
          "three files sealed with one Active AES-256 key, moved to another",
          "Create; Activate (two keys); Encrypt (three files); Decrypt and Encrypt (each file); "
          "Decrypt",
          needs, rewrap_files, NULL);
    /* [data-envelope/the-two-suites]
     * Both formats of sealed data are opened, and each has the size that is documented.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Encrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <IVLength type="Integer" value="96"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(32 bytes)"/>
     *     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
     *     <AuthenticatedEncryptionAdditionalData type="ByteString"
     *         value="4B4B45560101000000010000"/>
     *   </RequestPayload> */
    check_if(s, AREA, "Envelope: the two suites", "an Active AES-256 key",
             "Create; Activate; Encrypt and Decrypt (for each suite)", needs, two_suites, NULL);
    /* [data-envelope/a-data-key-used-again]
     * Five messages with one data key ask the KMS to encrypt once, and the five are opened.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Encrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <IVLength type="Integer" value="96"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(32 bytes)"/>
     *     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
     *     <AuthenticatedEncryptionAdditionalData type="ByteString"
     *         value="4B4B45560101000000010000"/>
     *   </RequestPayload> */
    check_if(s, AREA, "Envelope: a data key used again", "5 messages with one data key",
             "Create; Activate; Encrypt (one data key); Decrypt (5 times)", needs, data_key_again,
             NULL);
    /* [data-envelope/streams-read-in-pieces]
     * A stream of any size, read in pieces of any length, is opened as it was, and is refused in
     * another context.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Encrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <IVLength type="Integer" value="96"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(32 bytes)"/>
     *     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
     *     <AuthenticatedEncryptionAdditionalData type="ByteString"
     *         value="4B4B45560101000000000010"/>
     *   </RequestPayload> */
    check_if(s, AREA, "Envelope: streams read in pieces", "the 11 sizes of the common test",
             "Create; Activate; Encrypt; Decrypt (for each size)", needs, streams_in_pieces, NULL);
    /* [data-envelope/a-writer-that-takes-a-part-each-time]
     * A destination that takes a part of what it is given each time has it all at the end.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Encrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <IVLength type="Integer" value="96"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(32 bytes)"/>
     *     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
     *     <AuthenticatedEncryptionAdditionalData type="ByteString"
     *         value="4B4B45560101000000010000"/>
     *   </RequestPayload> */
    not_run(s, AREA, "Envelope: a writer that takes a part each time",
            "100000 bytes, 1000 at most each time", "Create; Activate; Encrypt; Decrypt",
            "C has no such thing");
    /* [data-envelope/a-writer-that-fails]
     * When the destination fails, the program has its error, and not one of the library.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Encrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <IVLength type="Integer" value="96"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(32 bytes)"/>
     *     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
     *     <AuthenticatedEncryptionAdditionalData type="ByteString"
     *         value="4B4B45560101000000010000"/>
     *   </RequestPayload> */
    check_if(s, AREA, "Envelope: a writer that fails", "after 1000 bytes of 100000",
             "Create; Activate; Encrypt", needs, stream_that_fails, "writes");
    /* [data-envelope/a-reader-that-fails]
     * When the source fails, the program has its error, and not one of the library.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Encrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <IVLength type="Integer" value="96"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(32 bytes)"/>
     *     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
     *     <AuthenticatedEncryptionAdditionalData type="ByteString"
     *         value="4B4B45560101000000010000"/>
     *   </RequestPayload> */
    check_if(s, AREA, "Envelope: a reader that fails", "after 1000 bytes",
             "Create; Activate; Encrypt", needs, stream_that_fails, NULL);
    /* [data-envelope/data-keys-forgotten-in-the-middle]
     * A stream that began goes on though the program tells the envelope to forget its data keys.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Encrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <IVLength type="Integer" value="96"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(32 bytes)"/>
     *     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
     *     <AuthenticatedEncryptionAdditionalData type="ByteString"
     *         value="4B4B45560101000000010000"/>
     *   </RequestPayload> */
    check_if(s, AREA, "Envelope: data keys forgotten in the middle of a stream",
             "a writer that forgets them each time", "Create; Activate; Encrypt; Decrypt", needs,
             cleared_from_a_stream, NULL);
    /* [data-envelope/a-large-file]
     * A file of --file-size bytes is sealed and opened in pieces, the same. In another context it
     * is refused, and nothing is left of it.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Encrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <IVLength type="Integer" value="96"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(32 bytes)"/>
     *     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
     *     <AuthenticatedEncryptionAdditionalData type="ByteString"
     *         value="4B4B45560101000000010000"/>
     *   </RequestPayload> */
    check_if(s, AREA, "Envelope: a large file", "of --file-size bytes",
             "Create; Activate; Encrypt; Decrypt (twice)", needs, large_file, NULL);
    /* [data-envelope/the-same-file-twice-in-a-rewrap]
     * A file that is named twice is moved once, and one that is no sealed data is told as a failure
     * each time.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Decrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <IVLength type="Integer" value="96"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(32 bytes)"/>
     *     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
     *     <AuthenticatedEncryptionAdditionalData type="ByteString"
     *         value="4B4B45560101000000010000"/>
     *     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
     *   </RequestPayload> */
    check_if(s, AREA, "Envelope: the same file twice in a rewrap",
             "with a file that is no sealed data, twice",
             "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key)", needs,
             same_file_twice, NULL);
}
