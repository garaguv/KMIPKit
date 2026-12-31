/*
 * Envelope encryption through the C ABI (kmip_envelope_*), against the
 * fake server of tests/c.rs with Encrypt and Decrypt that authenticate
 * their additional data. The environment is that of abi.c, and
 * KMIP_TEST_VECTORS, the directory of the test vectors
 * (docs/envelope/vectors), and KMIP_TEST_CASES, the list of the common tests.
 */

/* strdup; and mkdtemp, which macOS hides from a program of POSIX only */
#define _POSIX_C_SOURCE 200809L
#define _DARWIN_C_SOURCE

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "cases.h"
#include "kmipkit.h"

static _Atomic int failures = 0;

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__,  \
                    #condition);                                              \
            failures++;                                                       \
        }                                                                     \
    } while (0)

#define OK(call)                                                              \
    do {                                                                      \
        kmip_error *error = NULL;                                             \
        kmip_status status = (call);                                          \
        if (status != KMIP_STATUS_OK) {                                       \
            fprintf(stderr, "%s:%d: %s -> %s: %s\n", __FILE__, __LINE__,      \
                    #call, kmip_status_name(status),                          \
                    error ? kmip_error_message(error) : "(no details)");      \
            failures++;                                                       \
        }                                                                     \
        kmip_error_free(error);                                               \
    } while (0)

/* The status of a call whose last argument is `&error`, a `kmip_error *`
 * of the caller's that is freed and emptied after it. */
static kmip_status settled(kmip_status status, kmip_error **error)
{
    kmip_error_free(*error);
    *error = NULL;
    return status;
}

#define STATUS(call) settled((call), &error)

static const char *env(const char *name)
{
    const char *value = getenv(name);
    if (value == NULL) {
        fprintf(stderr, "%s is not set: run this through `cargo test -p kmipkit-ffi`\n", name);
        exit(2);
    }
    return value;
}

static kmip_options options(void)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = (uint16_t)atoi(env("KMIP_TEST_PORT"));
    options.ca_file = env("KMIP_TEST_CA");
    options.certificate_file = env("KMIP_TEST_CERT");
    options.key_file = env("KMIP_TEST_KEY");
    options.timeout_ms = 10000;
    return options;
}

/* An Active AES key; the caller frees the identifier. */
static char *kms_key(kmip_client *client)
{
    kmip_attributes *attributes = kmip_attributes_new();
    CHECK(kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                          KMIP_CRYPTOGRAPHIC_ALGORITHM_AES));
    CHECK(kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256));
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_create_response response = KMIP_CREATE_RESPONSE_INIT;
    OK(kmip_create(client, &request, &response, &error));
    char *id = response.unique_identifier.text ? strdup(response.unique_identifier.text) : NULL;
    kmip_response_free(&response);
    kmip_attributes_free(attributes);
    kmip_activate_request activate = KMIP_ACTIVATE_REQUEST_INIT;
    activate.unique_identifier.text = id;
    kmip_activate_response activated = KMIP_ACTIVATE_RESPONSE_INIT;
    OK(kmip_activate(client, &activate, &activated, &error));
    kmip_response_free(&activated);
    return id;
}

static const uint8_t CONTEXT[] = "table=users;column=iban";
#define CONTEXT_LEN (sizeof CONTEXT - 1)

static void test_bytes(kmip_client *client, const char *key, const char *other)
{
    kmip_error *error = NULL;
    kmip_envelope *envelope = NULL;
    OK(kmip_envelope_new(&(kmip_id){.text = key}, &envelope, &error));
    OK(kmip_envelope_set_segment_size(envelope, 16, &error));
    uint8_t data[100];
    for (size_t i = 0; i < sizeof data; i++) {
        data[i] = (uint8_t)i;
    }
    const size_t sizes[] = {0, 1, 15, 16, 17, 33, 100};
    for (size_t s = 0; s < sizeof sizes / sizeof sizes[0]; s++) {
        kmip_buffer sealed = KMIP_BUFFER_INIT, opened = KMIP_BUFFER_INIT;
        OK(kmip_envelope_seal(envelope, client, data, sizes[s], CONTEXT, CONTEXT_LEN, &sealed,
                              &error));
        OK(kmip_envelope_open(envelope, client, sealed.data, sealed.len, CONTEXT, CONTEXT_LEN,
                              &opened, &error));
        CHECK(opened.len == sizes[s]);
        CHECK(sizes[s] == 0 || memcmp(opened.data, data, sizes[s]) == 0);
        kmip_sealed_info *info = NULL;
        OK(kmip_envelope_info(sealed.data, sealed.len, &info, &error));
        CHECK(info != NULL && info->plaintext_size == sizes[s] && info->segment_size == 16 &&
              info->sealed_size == sealed.len && strcmp(info->key, key) == 0);
        kmip_sealed_info_free(info);
        if (sizes[s] == 17) {
            /* Every bit changed is refused. */
            for (size_t bit = 0; bit < sealed.len * 8; bit++) {
                sealed.data[bit / 8] ^= (uint8_t)(1u << (bit % 8));
                kmip_buffer none = KMIP_BUFFER_INIT;
                kmip_status status = STATUS(kmip_envelope_open(
                    envelope, client, sealed.data, sealed.len, CONTEXT, CONTEXT_LEN, &none,
                    &error));
                CHECK(status == KMIP_STATUS_INTEGRITY || status == KMIP_STATUS_CONFIGURATION);
                kmip_buffer_free(&none);
                sealed.data[bit / 8] ^= (uint8_t)(1u << (bit % 8));
            }
            /* Another context; a byte less. */
            kmip_buffer none = KMIP_BUFFER_INIT;
            CHECK(STATUS(kmip_envelope_open(envelope, client, sealed.data, sealed.len,
                                            (const uint8_t *)"x", 1, &none, &error)) ==
                  KMIP_STATUS_INTEGRITY);
            CHECK(STATUS(kmip_envelope_open(envelope, client, sealed.data, sealed.len - 1,
                                            CONTEXT, CONTEXT_LEN, &none, &error)) ==
                  KMIP_STATUS_INTEGRITY);
            /* Rewrapped for the other key: opens with an envelope of it. */
            kmip_buffer rewrapped = KMIP_BUFFER_INIT;
            OK(kmip_envelope_rewrap(envelope, client, sealed.data, sealed.len,
                                    &(kmip_id){.text = other}, &rewrapped, &error));
            CHECK(STATUS(kmip_envelope_open(envelope, client, rewrapped.data, rewrapped.len,
                                            CONTEXT, CONTEXT_LEN, &none, &error)) ==
                  KMIP_STATUS_CONFIGURATION);
            kmip_envelope *of_other = NULL;
            OK(kmip_envelope_new(&(kmip_id){.text = other}, &of_other, &error));
            OK(kmip_envelope_open(of_other, client, rewrapped.data, rewrapped.len, CONTEXT,
                                  CONTEXT_LEN, &none, &error));
            CHECK(none.len == 17 && memcmp(none.data, data, 17) == 0);
            kmip_buffer_free(&none);
            kmip_buffer_free(&rewrapped);
            kmip_envelope_free(of_other);
        }
        kmip_buffer_free(&opened);
        kmip_buffer_free(&sealed);
    }
    /* What the caller must give. */
    kmip_buffer none = KMIP_BUFFER_INIT;
    CHECK(STATUS(kmip_envelope_seal(NULL, client, data, 1, NULL, 0, &none, &error)) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(STATUS(kmip_envelope_seal(envelope, client, NULL, 1, NULL, 0, &none, &error)) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(STATUS(kmip_envelope_new(NULL, &envelope, &error)) == KMIP_STATUS_INVALID_ARGUMENT);
    /* The place for the result is looked at first: what is not sealed data
     * would fail as such. */
    kmip_buffer unset = {0};
    const uint8_t sealed[] = "not sealed data";
    CHECK(STATUS(kmip_envelope_seal(envelope, client, data, 1, NULL, 0, NULL, &error)) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(STATUS(kmip_envelope_seal(envelope, client, data, 1, NULL, 0, &unset, &error)) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(STATUS(kmip_envelope_open(envelope, client, sealed, sizeof sealed, NULL, 0, NULL,
                                    &error)) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(STATUS(kmip_envelope_rewrap(envelope, client, sealed, sizeof sealed,
                                      &(kmip_id){.text = "another"}, NULL, &error)) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_envelope_free(envelope);
}

/* A stream in memory. */
struct memory {
    uint8_t bytes[4096];
    size_t len;
    size_t at;
};

static int32_t read_memory(void *context, uint8_t *buffer, size_t capacity, size_t *read)
{
    struct memory *memory = context;
    size_t left = memory->len - memory->at;
    *read = left < capacity ? left : capacity;
    memcpy(buffer, memory->bytes + memory->at, *read);
    memory->at += *read;
    return 0;
}

static int32_t write_memory(void *context, const uint8_t *bytes, size_t length)
{
    struct memory *memory = context;
    if (memory->len + length > sizeof memory->bytes) {
        return 1;
    }
    memcpy(memory->bytes + memory->len, bytes, length);
    memory->len += length;
    return 0;
}

static int32_t failing_write(void *context, const uint8_t *bytes, size_t length)
{
    (void)context, (void)bytes, (void)length;
    return 7;
}

static void common_envelope_stream_fails_with_another_call(kmip_client *client, const char *key)
{
    for (int keeps = 0; keeps < 2; keeps++) {
        kmip_envelope *envelope = NULL;
        OK(kmip_envelope_new(&(kmip_id){.text = key}, &envelope, &error));
        if (keeps) {
            kmip_buffer sealed = KMIP_BUFFER_INIT;
            OK(kmip_envelope_set_reuse_data_key(envelope, 100, 3600000, &error));
            OK(kmip_envelope_seal(envelope, client, (const uint8_t *)"first", 5, CONTEXT, CONTEXT_LEN,
                                  &sealed, &error));
            kmip_buffer_free(&sealed);
        }
        /* The program says why itself, and this is of the whole call. */
        struct memory plain = {.len = 10};
        kmip_error *failure = NULL;
        CHECK(kmip_envelope_seal_stream(envelope, client, read_memory, &plain, failing_write, NULL,
                                        CONTEXT, CONTEXT_LEN, &failure) != KMIP_STATUS_OK);
        CHECK(kmip_error_nothing_was_sent(failure) == (keeps == 1));
        kmip_error_free(failure);
        kmip_envelope_free(envelope);
    }
}

static void test_streams(kmip_client *client, const char *key)
{
    kmip_error *error = NULL;
    kmip_envelope *envelope = NULL;
    OK(kmip_envelope_new(&(kmip_id){.text = key}, &envelope, &error));
    OK(kmip_envelope_set_segment_size(envelope, 64, &error));
    static struct memory plain, sealed, opened;
    for (size_t i = 0; i < 1000; i++) {
        plain.bytes[i] = (uint8_t)(i * 7);
    }
    plain.len = 1000;
    OK(kmip_envelope_seal_stream(envelope, client, read_memory, &plain, write_memory, &sealed,
                                 CONTEXT, CONTEXT_LEN, &error));
    OK(kmip_envelope_open_stream(envelope, client, read_memory, &sealed, write_memory, &opened,
                                 CONTEXT, CONTEXT_LEN, &error));
    CHECK(opened.len == 1000 && memcmp(opened.bytes, plain.bytes, 1000) == 0);
    /* A failing function fails the call, as a stream that cannot be written. */
    sealed.at = 0;
    CHECK(STATUS(kmip_envelope_open_stream(envelope, client, read_memory, &sealed, failing_write,
                                           NULL, CONTEXT, CONTEXT_LEN, &error)) ==
          KMIP_STATUS_CONFIGURATION);
    CHECK(STATUS(kmip_envelope_open_stream(envelope, client, NULL, &sealed, write_memory,
                                           &opened, CONTEXT, CONTEXT_LEN, &error)) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_envelope_free(envelope);
}

static void write_file(const char *path, const char *text)
{
    FILE *file = fopen(path, "wb");
    CHECK(file != NULL);
    if (file != NULL) {
        fputs(text, file);
        fclose(file);
    }
}

static int file_is(const char *path, const char *text)
{
    char buffer[256] = {0};
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return 0;
    }
    size_t read = fread(buffer, 1, sizeof buffer - 1, file);
    fclose(file);
    return read == strlen(text) && memcmp(buffer, text, read) == 0;
}

static void test_files(kmip_client *client, const char *key, const char *other)
{
    kmip_error *error = NULL;
    char directory[] = "/tmp/kmipkit-envelope-XXXXXX";
    CHECK(mkdtemp(directory) != NULL);
    char plain[96], sealed[96], opened[96], broken[96];
    snprintf(plain, sizeof plain, "%s/plain", directory);
    snprintf(sealed, sizeof sealed, "%s/sealed", directory);
    snprintf(opened, sizeof opened, "%s/opened", directory);
    snprintf(broken, sizeof broken, "%s/broken", directory);
    write_file(plain, "the invoice of March, sealed in a file");

    kmip_envelope *envelope = NULL;
    OK(kmip_envelope_new(&(kmip_id){.text = key}, &envelope, &error));
    OK(kmip_envelope_accept(envelope, &(kmip_id){.text = other}, &error));
    OK(kmip_envelope_seal_file(envelope, client, plain, sealed, CONTEXT, CONTEXT_LEN, &error));
    OK(kmip_envelope_open_file(envelope, client, sealed, opened, CONTEXT, CONTEXT_LEN, &error));
    CHECK(file_is(opened, "the invoice of March, sealed in a file"));
    struct stat status;
    CHECK(stat(opened, &status) == 0 && (status.st_mode & 077) == 0);
    kmip_sealed_info *info = NULL;
    OK(kmip_envelope_info_file(sealed, &info, &error));
    CHECK(info != NULL && info->plaintext_size == 38);
    kmip_sealed_info_free(info);

    /* Another context: the target keeps what it had. */
    write_file(opened, "before");
    CHECK(STATUS(kmip_envelope_open_file(envelope, client, sealed, opened, (const uint8_t *)"x",
                                         1, &error)) == KMIP_STATUS_INTEGRITY);
    CHECK(file_is(opened, "before"));
    CHECK(STATUS(kmip_envelope_open_file(envelope, client, broken, opened, CONTEXT, CONTEXT_LEN,
                                         &error)) == KMIP_STATUS_CONFIGURATION);

    /* Rewrapped in place. */
    OK(kmip_envelope_rewrap_file(envelope, client, sealed, sealed, &(kmip_id){.text = other},
                                 &error));
    OK(kmip_envelope_info_file(sealed, &info, &error));
    CHECK(info != NULL && strcmp(info->key, other) == 0);
    kmip_sealed_info_free(info);
    OK(kmip_envelope_open_file(envelope, client, sealed, opened, CONTEXT, CONTEXT_LEN, &error));
    CHECK(file_is(opened, "the invoice of March, sealed in a file"));
    kmip_envelope_free(envelope);
    unlink(plain), unlink(sealed), unlink(opened);
    CHECK(rmdir(directory) == 0); /* nothing else was left there */
}

/* Files moved to a new key: a second run leaves alone what the first
 * did, and a broken file is reported while the others move. */
static void test_rewrap_files(kmip_client *client, const char *key, const char *other)
{
    kmip_error *error = NULL;
    char directory[] = "/tmp/kmipkit-rewrap-XXXXXX";
    CHECK(mkdtemp(directory) != NULL);
    char plain[96], first[96], second[96], broken[96];
    snprintf(plain, sizeof plain, "%s/plain", directory);
    snprintf(first, sizeof first, "%s/first", directory);
    snprintf(second, sizeof second, "%s/second", directory);
    snprintf(broken, sizeof broken, "%s/broken", directory);
    write_file(plain, "a row of the old key");
    write_file(broken, "not sealed data");
    kmip_envelope *old = NULL;
    OK(kmip_envelope_new(&(kmip_id){.text = key}, &old, &error));
    OK(kmip_envelope_seal_file(old, client, plain, first, CONTEXT, CONTEXT_LEN, &error));
    OK(kmip_envelope_seal_file(old, client, plain, second, CONTEXT, CONTEXT_LEN, &error));
    kmip_envelope_free(old);

    kmip_envelope *envelope = NULL;
    OK(kmip_envelope_new(&(kmip_id){.text = other}, &envelope, &error));
    OK(kmip_envelope_accept(envelope, &(kmip_id){.text = key}, &error));
    const char *some[] = {first};
    kmip_rewrap_report *report = NULL;
    /* Nowhere to receive the report: refused before any file changes. */
    CHECK(STATUS(kmip_envelope_rewrap_files(envelope, client, some, 1, NULL, &error)) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    OK(kmip_envelope_rewrap_files(envelope, client, some, 1, &report, &error));
    CHECK(kmip_rewrap_report_rewrapped(report) == 1);
    kmip_rewrap_report_free(report);
    report = NULL;
    /* One given twice is done, and reported, once. */
    const char *all[] = {first, broken, second, broken, first};
    OK(kmip_envelope_rewrap_files(envelope, client, all, 5, &report, &error));
    CHECK(kmip_rewrap_report_rewrapped(report) == 1);
    CHECK(kmip_rewrap_report_already(report) == 1);
    CHECK(kmip_rewrap_report_failed_count(report) == 1);
    CHECK(strcmp(kmip_rewrap_report_failed_path(report, 0), broken) == 0);
    CHECK(kmip_error_status(kmip_rewrap_report_failed_error(report, 0)) == KMIP_STATUS_INTEGRITY);
    CHECK(kmip_rewrap_report_failed_path(report, 1) == NULL);
    kmip_rewrap_report_free(report);
    kmip_sealed_info *info = NULL;
    OK(kmip_envelope_info_file(second, &info, &error));
    CHECK(info != NULL && strcmp(info->key, other) == 0);
    kmip_sealed_info_free(info);
    CHECK(STATUS(kmip_envelope_rewrap_files(envelope, client, NULL, 1, &report, &error)) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_envelope_free(envelope);
    unlink(plain), unlink(first), unlink(second), unlink(broken);
    CHECK(rmdir(directory) == 0);
}

/* The test vectors: what each says of itself, or that it is refused. */
static void common_envelope_vectors(void)
{
    kmip_error *error = NULL;
    const char *directory = env("KMIP_TEST_VECTORS");
    char path[512];
    snprintf(path, sizeof path, "%s/vectors.txt", directory);
    FILE *list = fopen(path, "r");
    CHECK(list != NULL);
    if (list == NULL) {
        return;
    }
    char line[1024];
    int checked = 0;
    while (fgets(line, sizeof line, list) != NULL) {
        char kind[16], file[128], segment[16], plaintext[512] = "";
        if (line[0] == '#' ||
            sscanf(line, "%15s %127s %15s %*s %*s %*s %511s", kind, file, segment, plaintext) < 2) {
            continue;
        }
        snprintf(path, sizeof path, "%s/%s", directory, file);
        kmip_sealed_info *info = NULL;
        kmip_status status = STATUS(kmip_envelope_info_file(path, &info, &error));
        if (strcmp(kind, "invalid") == 0) {
            CHECK(status == KMIP_STATUS_INTEGRITY);
        } else {
            size_t size = strcmp(plaintext, "-") == 0 ? 0 : strlen(plaintext) / 2;
            CHECK(status == KMIP_STATUS_OK && info != NULL &&
                  strcmp(info->key, "vector-kms-key") == 0 &&
                  info->segment_size == (uint32_t)atoi(segment) && info->plaintext_size == size);
        }
        kmip_sealed_info_free(info);
        checked++;
    }
    fclose(list);
    CHECK(checked >= 17);
}

/* Threads that share an envelope and a pool. */
struct shared {
    kmip_pool *pool;
    kmip_envelope *envelope;
};

static void *seal_and_open(void *argument)
{
    struct shared *shared = argument;
    for (int i = 0; i < 10; i++) {
        kmip_client *client = NULL;
        OK(kmip_pool_acquire(shared->pool, &client, &error));
        kmip_buffer sealed = KMIP_BUFFER_INIT, opened = KMIP_BUFFER_INIT;
        OK(kmip_envelope_seal(shared->envelope, client, (const uint8_t *)"row", 3, CONTEXT,
                              CONTEXT_LEN, &sealed, &error));
        OK(kmip_envelope_open(shared->envelope, client, sealed.data, sealed.len, CONTEXT,
                              CONTEXT_LEN, &opened, &error));
        CHECK(opened.len == 3 && memcmp(opened.data, "row", 3) == 0);
        kmip_buffer_free(&opened);
        kmip_buffer_free(&sealed);
        kmip_client_free(client);
    }
    return NULL;
}

static void test_pool(const char *key)
{
    kmip_options opts = options();
    struct shared shared = {NULL, NULL};
    OK(kmip_pool_new(&opts, 3, &shared.pool, &error));
    OK(kmip_envelope_new(&(kmip_id){.text = key}, &shared.envelope, &error));
    OK(kmip_envelope_set_reuse_data_key(shared.envelope, 4, 60000, &error));
    OK(kmip_envelope_set_cache_data_keys(shared.envelope, 4, 60000, &error));
    pthread_t threads[6];
    for (int i = 0; i < 6; i++) {
        CHECK(pthread_create(&threads[i], NULL, seal_and_open, &shared) == 0);
    }
    for (int i = 0; i < 6; i++) {
        pthread_join(threads[i], NULL);
    }
    kmip_envelope_free(shared.envelope);
    kmip_pool_free(shared.pool);
}

/* The key part of sealed data: the same bytes when a data key was reused. */
static int same_data_key(const kmip_buffer *a, const kmip_buffer *b)
{
    kmip_sealed_info *info = NULL;
    OK(kmip_envelope_info(a->data, a->len, &info, &error));
    size_t header = info == NULL ? 0 : (size_t)info->header_size;
    kmip_sealed_info_free(info);
    return header > 76 && b->len >= header &&
           memcmp(a->data + 76, b->data + 76, header - 76) == 0;
}

/* A data key kept: up to its bytes, and after the KMS key is gone until it
 * is cleared. Destroys `key`. */
static void test_data_keys_kept(kmip_client *client, const char *key)
{
    kmip_error *error = NULL;
    kmip_envelope *envelope = NULL;
    OK(kmip_envelope_new(&(kmip_id){.text = key}, &envelope, &error));
    CHECK(strcmp(kmip_envelope_key(envelope)->text, key) == 0);
    CHECK(kmip_envelope_key(NULL) == NULL);
    OK(kmip_envelope_set_reuse_data_key(envelope, 100, 3600000, &error));
    OK(kmip_envelope_set_reuse_data_key_bytes(envelope, 20, &error));
    OK(kmip_envelope_set_cache_data_keys(envelope, 100, 3600000, &error));
    kmip_buffer sealed[3] = {KMIP_BUFFER_INIT, KMIP_BUFFER_INIT, KMIP_BUFFER_INIT};
    for (int i = 0; i < 3; i++) {
        OK(kmip_envelope_seal(envelope, client, (const uint8_t *)"ten bytes!", 10, CONTEXT,
                              CONTEXT_LEN, &sealed[i], &error));
    }
    CHECK(same_data_key(&sealed[0], &sealed[1]));
    CHECK(!same_data_key(&sealed[0], &sealed[2]));

    kmip_buffer opened = KMIP_BUFFER_INIT;
    OK(kmip_envelope_open(envelope, client, sealed[0].data, sealed[0].len, CONTEXT, CONTEXT_LEN,
                          &opened, &error));
    kmip_buffer_free(&opened);
    kmip_revoke_request revoke = KMIP_REVOKE_REQUEST_INIT;
    revoke.unique_identifier.text = key;
    kmip_item *reason =
        kmip_item_revocation_reason(KMIP_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION, NULL);
    revoke.revocation_reason = reason;
    kmip_revoke_response revoked = KMIP_REVOKE_RESPONSE_INIT;
    OK(kmip_revoke(client, &revoke, &revoked, &error));
    kmip_response_free(&revoked);
    kmip_item_free(reason);
    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier.text = key;
    kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
    OK(kmip_destroy(client, &destroy, &destroyed, &error));
    kmip_response_free(&destroyed);
    OK(kmip_envelope_open(envelope, client, sealed[1].data, sealed[1].len, CONTEXT, CONTEXT_LEN,
                          &opened, &error));
    CHECK(opened.len == 10);
    kmip_buffer_free(&opened);
    OK(kmip_envelope_clear_data_keys(envelope, &error));
    CHECK(STATUS(kmip_envelope_open(envelope, client, sealed[1].data, sealed[1].len, CONTEXT,
                                    CONTEXT_LEN, &opened, &error)) == KMIP_STATUS_SERVER);
    CHECK(STATUS(kmip_envelope_clear_data_keys(NULL, &error)) == KMIP_STATUS_INVALID_ARGUMENT);
    for (int i = 0; i < 3; i++) {
        kmip_buffer_free(&sealed[i]);
    }
    kmip_envelope_free(envelope);
}

/* A stream that gives nothing until the data keys are cleared, for ten
 * seconds at most. */
struct late {
    pthread_mutex_t lock;
    pthread_cond_t changed;
    bool reading, cleared, in_time;
    kmip_envelope *envelope;
    kmip_client *client;
};

static int32_t read_late(void *user, uint8_t *buffer, size_t capacity, size_t *read)
{
    (void)buffer;
    (void)capacity;
    struct late *late = user;
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += 10;
    pthread_mutex_lock(&late->lock);
    late->reading = true;
    pthread_cond_broadcast(&late->changed);
    while (!late->cleared && pthread_cond_timedwait(&late->changed, &late->lock, &until) == 0) {
    }
    late->in_time = late->cleared;
    pthread_mutex_unlock(&late->lock);
    *read = 0;
    return 0;
}

static int32_t write_nowhere(void *user, const uint8_t *bytes, size_t length)
{
    (void)user;
    (void)bytes;
    (void)length;
    return 0;
}

static void *seal_late(void *user)
{
    struct late *late = user;
    OK(kmip_envelope_seal_stream(late->envelope, late->client, read_late, late, write_nowhere,
                                 NULL, CONTEXT, CONTEXT_LEN, &error));
    return NULL;
}

/* In C nothing but the program keeps a setting from a call (docs/c/safety.md),
 * so none waits here. */
static void common_envelope_cleared_while_calls_run(kmip_client *client, const char *key)
{
    struct late late = {.lock = PTHREAD_MUTEX_INITIALIZER,
                        .changed = PTHREAD_COND_INITIALIZER,
                        .client = client};
    OK(kmip_envelope_new(&(kmip_id){.text = key}, &late.envelope, &error));
    OK(kmip_envelope_set_reuse_data_key(late.envelope, 100, 3600000, &error));
    pthread_t thread;
    CHECK(pthread_create(&thread, NULL, seal_late, &late) == 0);
    pthread_mutex_lock(&late.lock);
    while (!late.reading) {
        pthread_cond_wait(&late.changed, &late.lock);
    }
    pthread_mutex_unlock(&late.lock);
    OK(kmip_envelope_clear_data_keys(late.envelope, &error));
    pthread_mutex_lock(&late.lock);
    late.cleared = true;
    pthread_cond_broadcast(&late.changed);
    pthread_mutex_unlock(&late.lock);
    pthread_join(thread, NULL);
    CHECK(late.in_time);
    kmip_envelope_free(late.envelope);
}

/* `-` or hexadecimal digits, as bytes; gives how many. */
static size_t from_hex(const char *text, uint8_t *bytes)
{
    size_t len = 0;
    for (; text[0] != '-' && text[0] != '\0'; text += 2) {
        const char digits[3] = {text[0], text[1], '\0'};
        bytes[len++] = (uint8_t)strtoul(digits, NULL, 16);
    }
    return len;
}

/* The suite 2: written when it is set, read without any setting, kept by a
 * rewrap of an envelope of suite 1. */
static void test_suite(kmip_client *client, const char *key, const char *other)
{
    kmip_error *error = NULL;
    kmip_envelope *second = NULL, *plain = NULL, *of_other = NULL;
    OK(kmip_envelope_new(&(kmip_id){.text = key}, &second, &error));
    OK(kmip_envelope_set_suite(second, 2, &error));
    OK(kmip_envelope_set_segment_size(second, 16, &error));
    OK(kmip_envelope_new(&(kmip_id){.text = key}, &plain, &error));
    OK(kmip_envelope_new(&(kmip_id){.text = other}, &of_other, &error));
    const uint8_t data[40] = {7};
    kmip_buffer sealed = KMIP_BUFFER_INIT, again = KMIP_BUFFER_INIT, moved = KMIP_BUFFER_INIT,
                opened = KMIP_BUFFER_INIT;
    OK(kmip_envelope_seal(second, client, data, sizeof data, CONTEXT, CONTEXT_LEN, &sealed, &error));
    OK(kmip_envelope_seal(second, client, data, sizeof data, CONTEXT, CONTEXT_LEN, &again, &error));
    CHECK(sealed.len > 40 + 3 * 28 && sealed.data[4] == 1 && sealed.data[5] == 2);
    CHECK(again.len == sealed.len &&
          memcmp(again.data + again.len - 124, sealed.data + sealed.len - 124, 12) != 0);
    kmip_sealed_info *info = NULL;
    OK(kmip_envelope_info(sealed.data, sealed.len, &info, &error));
    CHECK(info != NULL && info->plaintext_size == 40 && info->sealed_size - info->header_size == 124);
    kmip_sealed_info_free(info);
    OK(kmip_envelope_rewrap(plain, client, sealed.data, sealed.len, &(kmip_id){.text = other},
                            &moved, &error));
    CHECK(moved.len > 5 && moved.data[5] == 2);
    OK(kmip_envelope_open(of_other, client, moved.data, moved.len, CONTEXT, CONTEXT_LEN, &opened,
                          &error));
    CHECK(opened.len == 40 && memcmp(opened.data, data, 40) == 0);
    kmip_buffer_free(&opened);
    OK(kmip_envelope_open(plain, client, again.data, again.len, CONTEXT, CONTEXT_LEN, &opened,
                          &error));
    CHECK(opened.len == 40 && memcmp(opened.data, data, 40) == 0);
    kmip_buffer_free(&again);
    OK(kmip_envelope_seal(plain, client, data, sizeof data, NULL, 0, &again, &error));
    CHECK(again.len > 5 && again.data[5] == 1);
    OK(kmip_envelope_set_suite(second, 3, &error));
    CHECK(STATUS(kmip_envelope_seal(second, client, data, 1, NULL, 0, &again, &error)) ==
          KMIP_STATUS_CONFIGURATION);
    CHECK(STATUS(kmip_envelope_set_suite(NULL, 2, &error)) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_buffer_free(&sealed);
    kmip_buffer_free(&again);
    kmip_buffer_free(&moved);
    kmip_buffer_free(&opened);
    kmip_envelope_free(second);
    kmip_envelope_free(plain);
    kmip_envelope_free(of_other);
}

/* The vectors of suite 2, opened through a server that has their KMS key. */
static void test_vectors_of_suite_2(void)
{
    kmip_error *error = NULL;
    kmip_options opts = options();
    opts.port = (uint16_t)atoi(env("KMIP_TEST_ENVELOPE_PORT"));
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    kmip_envelope *envelope = NULL;
    OK(kmip_envelope_new(&(kmip_id){.text = "vector-kms-key"}, &envelope, &error));
    char path[512], line[1024];
    snprintf(path, sizeof path, "%s/suite-2/vectors.txt", env("KMIP_TEST_VECTORS"));
    FILE *list = fopen(path, "r");
    CHECK(list != NULL);
    int opens = 0, refused = 0;
    while (list != NULL && fgets(line, sizeof line, list) != NULL) {
        char kind[16], file[128], words[5][256] = {"", "", "", "", ""};
        if (line[0] == '#' ||
            sscanf(line, "%15s %127s %255s %255s %255s %255s %255s", kind, file, words[0], words[1],
                   words[2], words[3], words[4]) < 3 ||
            strcmp(kind, "kms-key") == 0) {
            continue;
        }
        const int valid = strcmp(kind, "valid") == 0;
        const char *context_text = valid ? words[3] : words[0];
        uint8_t sealed[4096], context[128], plaintext[128];
        size_t context_len = from_hex(context_text, context);
        size_t plaintext_len = from_hex(valid ? words[4] : "-", plaintext);
        snprintf(path, sizeof path, "%s/suite-2/%s", env("KMIP_TEST_VECTORS"), file);
        FILE *input = fopen(path, "rb");
        CHECK(input != NULL);
        size_t len = input == NULL ? 0 : fread(sealed, 1, sizeof sealed, input);
        if (input != NULL) {
            fclose(input);
        }
        kmip_buffer opened = KMIP_BUFFER_INIT;
        kmip_status status = STATUS(kmip_envelope_open(envelope, client, sealed, len, context,
                                                       context_len, &opened, &error));
        if (valid) {
            CHECK(status == KMIP_STATUS_OK && opened.len == plaintext_len &&
                  (plaintext_len == 0 || memcmp(opened.data, plaintext, plaintext_len) == 0));
            opens++;
        } else {
            CHECK(status == KMIP_STATUS_INTEGRITY);
            refused++;
        }
        kmip_buffer_free(&opened);
    }
    if (list != NULL) {
        fclose(list);
    }
    CHECK(opens == 11 && refused == 19);
    kmip_envelope_free(envelope);
    kmip_client_free(client);
}

/* The blind index: the vectors of docs/blind-index/vectors.txt, whose key
 * is sealed here, a new key, and what is not one. */
static void common_blind_index_vectors(kmip_client *client, const char *key)
{
    static const char KEY_CONTEXT[] = "kmipkit blind index key 1";
    char path[4096], line[4096];
    uint8_t context[256], value[2048];
    kmip_envelope *envelope = NULL;
    kmip_blind_index *index = NULL;
    kmip_buffer sealed = KMIP_BUFFER_INIT;
    char *fingerprint = NULL;
    kmip_error *error = NULL;
    int read = 0;
    OK(kmip_envelope_new(&(kmip_id){.text = key}, &envelope, &error));
    snprintf(path, sizeof path, "%s/../../blind-index/vectors.txt", env("KMIP_TEST_VECTORS"));
    FILE *file = fopen(path, "r");
    CHECK(file != NULL);
    while (file != NULL && fgets(line, sizeof line, file) != NULL) {
        if (line[0] == '#') {
            continue;
        }
        char *kind = strtok(line, " \n"), *first = strtok(NULL, " \n");
        if (strcmp(kind, "key") == 0) {
            size_t len = from_hex(first, value);
            OK(kmip_envelope_seal(envelope, client, value, len, (const uint8_t *)KEY_CONTEXT,
                                  sizeof KEY_CONTEXT - 1, &sealed, &error));
            continue;
        }
        size_t context_len = from_hex(first, context);
        size_t value_len = from_hex(strtok(NULL, " \n"), value);
        OK(kmip_blind_index_open(envelope, client, sealed.data, sealed.len, context, context_len,
                                 &index, &error));
        OK(kmip_blind_index_fingerprint(index, value, value_len, &fingerprint, &error));
        CHECK(fingerprint != NULL && strcmp(fingerprint, strtok(NULL, " \n")) == 0);
        kmip_string_free(fingerprint);
        fingerprint = NULL;
        kmip_blind_index_free(index);
        index = NULL;
        read++;
    }
    if (file != NULL) {
        fclose(file);
    }
    CHECK(read == 15);
    kmip_buffer_free(&sealed);

    OK(kmip_blind_index_new_key_for_any_column(envelope, client, &sealed, &error));
    OK(kmip_blind_index_open(envelope, client, sealed.data, sealed.len, NULL, 0, &index, &error));
    OK(kmip_blind_index_fingerprint(index, NULL, 0, &fingerprint, &error));
    CHECK(fingerprint != NULL && strlen(fingerprint) == 64);
    kmip_string_free(fingerprint);
    CHECK(STATUS(kmip_blind_index_fingerprint(NULL, value, 1, &fingerprint, &error)) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(STATUS(kmip_blind_index_fingerprint(index, NULL, 1, &fingerprint, &error)) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(STATUS(kmip_blind_index_fingerprint(index, value, 1, NULL, &error)) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_blind_index_free(index);
    index = NULL;
    kmip_buffer_free(&sealed);

    /* Nowhere to write it: the server, which has no such key, is not asked. */
    kmip_envelope *nobody = NULL;
    OK(kmip_envelope_new(&(kmip_id){.text = "none"}, &nobody, &error));
    CHECK(STATUS(kmip_blind_index_new_key_for_any_column(nobody, client, NULL, &error)) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_envelope_free(nobody);

    /* A value of a column is not a key. */
    OK(kmip_envelope_seal(envelope, client, value, 32, CONTEXT, CONTEXT_LEN, &sealed, &error));
    CHECK(STATUS(kmip_blind_index_open(envelope, client, sealed.data, sealed.len, CONTEXT,
                                       CONTEXT_LEN, &index, &error)) == KMIP_STATUS_INTEGRITY);
    CHECK(index == NULL);
    kmip_buffer_free(&sealed);
    kmip_blind_index_free(NULL);
    kmip_envelope_free(envelope);
}

/* The index of `sealed` for the column `context`; taking any key, and only one of that column. Its
 * fingerprint of `a` in `print`, empty if the key is not of the column. */
static void index_of(kmip_envelope *envelope, kmip_client *client, const kmip_buffer *sealed,
                     const char *context, bool bound, char print[65])
{
    kmip_blind_index *index = NULL;
    kmip_error *error = NULL;
    char *fingerprint = NULL;
    const kmip_status status = (bound ? kmip_blind_index_open_bound : kmip_blind_index_open)(
        envelope, client, sealed->data, sealed->len, (const uint8_t *)context, strlen(context),
        &index, &error);
    print[0] = '\0';
    if (status == KMIP_STATUS_OK) {
        OK(kmip_blind_index_fingerprint(index, (const uint8_t *)"a", 1, &fingerprint, &error));
        snprintf(print, 65, "%s", fingerprint);
        kmip_string_free(fingerprint);
        kmip_blind_index_free(index);
    } else {
        CHECK(status == KMIP_STATUS_INTEGRITY && index == NULL);
        kmip_error_free(error);
    }
}

/* What `sealed_by_hand` seals with. */
static kmip_envelope *of_the_rows;
static kmip_client *asking;

static void sealed_by_hand(const row *row)
{
    uint8_t context[FIELD], key[32];
    char any[65], bound[65];
    kmip_buffer sealed = KMIP_BUFFER_INIT;
    memset(key, 7, sizeof key);
    const size_t len = unhex(row->field[0], context);
    OK(kmip_envelope_seal(of_the_rows, asking, key, sizeof key, context, len, &sealed, &error));
    index_of(of_the_rows, asking, &sealed, "customers.iban", false, any);
    index_of(of_the_rows, asking, &sealed, "customers.iban", true, bound);
    CHECK(strcmp(any, row->field[1][0] == '-' ? "" : row->field[2]) == 0);
    CHECK(strcmp(bound, strcmp(row->field[1], "bound") == 0 ? row->field[2] : "") == 0);
    kmip_buffer_free(&sealed);
}

static void made_by_an_older_version(const row *row)
{
    uint8_t context[FIELD], value[FIELD], made[FIELD];
    const char *kind = row->field[0], *fingerprint = row->field[4];
    const size_t context_len = unhex(row->field[1], context), len = unhex(row->field[2], value);
    kmip_bytes stored = {made, unhex(row->field[3], made)};
    kmip_error *error = NULL;
    if (strcmp(kind, "value") == 0) {
        kmip_buffer opened = KMIP_BUFFER_INIT;
        OK(kmip_envelope_open(of_the_rows, asking, stored.data, stored.len, context, context_len,
                              &opened, &error));
        CHECK(opened.len == len && (len == 0 || memcmp(opened.data, value, len) == 0));
        kmip_buffer_free(&opened);
        return;
    }
    for (int bound = 0; bound < 2; bound++) {
        kmip_blind_index *index = NULL;
        char *found = NULL;
        const kmip_status status = STATUS((bound ? kmip_blind_index_open_bound : kmip_blind_index_open)(
            of_the_rows, asking, stored.data, stored.len, context, context_len, &index, &error));
        if (bound && strcmp(kind, "any") == 0) {
            CHECK(status == KMIP_STATUS_INTEGRITY && index == NULL);
            continue;
        }
        CHECK(status == KMIP_STATUS_OK);
        OK(kmip_blind_index_fingerprint(index, value, len, &found, &error));
        CHECK(found != NULL && strcmp(found, fingerprint) == 0);
        kmip_string_free(found);
        kmip_blind_index_free(index);
    }
}

static void common_made_by_an_older_version(void)
{
    kmip_options opts = options();
    opts.port = (uint16_t)atoi(env("KMIP_TEST_ENVELOPE_PORT"));
    kmip_client *client = NULL;
    kmip_envelope *envelope = NULL;
    OK(kmip_connect(&opts, &client, &error));
    OK(kmip_envelope_new(&(kmip_id){.text = "vector-kms-key"}, &envelope, &error));
    of_the_rows = envelope;
    asking = client;
    rows("made_by_an_older_version", made_by_an_older_version);
    kmip_envelope_free(envelope);
    kmip_client_free(client);
}

static void common_blind_index_key_of_a_column(kmip_client *client, const char *key)
{
    static const char IBAN[] = "customers.iban", EMAIL[] = "customers.email";
    const uint8_t *iban = (const uint8_t *)IBAN, *email = (const uint8_t *)EMAIL;
    const size_t iban_len = sizeof IBAN - 1, email_len = sizeof EMAIL - 1;
    kmip_buffer of_iban = KMIP_BUFFER_INIT, of_any = KMIP_BUFFER_INIT, of_email = KMIP_BUFFER_INIT;
    kmip_envelope *envelope = NULL;
    kmip_error *error = NULL;
    char any[65], bound[65], before[65];
    OK(kmip_envelope_new(&(kmip_id){.text = key}, &envelope, &error));

    OK(kmip_blind_index_new_key(envelope, client, iban, iban_len, &of_iban, &error));
    index_of(envelope, client, &of_iban, IBAN, false, any);
    index_of(envelope, client, &of_iban, IBAN, true, bound);
    CHECK(strlen(any) == 64 && strcmp(any, bound) == 0);
    index_of(envelope, client, &of_iban, EMAIL, false, any);
    index_of(envelope, client, &of_iban, EMAIL, true, bound);
    CHECK(any[0] == '\0' && bound[0] == '\0');

    OK(kmip_blind_index_new_key_for_any_column(envelope, client, &of_any, &error));
    index_of(envelope, client, &of_any, IBAN, false, any);
    index_of(envelope, client, &of_any, IBAN, true, bound);
    CHECK(any[0] != '\0' && bound[0] == '\0');
    index_of(envelope, client, &of_any, EMAIL, false, before);
    CHECK(before[0] != '\0');

    OK(kmip_blind_index_bind_key(envelope, client, of_any.data, of_any.len, email, email_len,
                                 &of_email, &error));
    index_of(envelope, client, &of_email, EMAIL, false, any);
    index_of(envelope, client, &of_email, EMAIL, true, bound);
    CHECK(strcmp(any, before) == 0 && strcmp(bound, before) == 0);
    index_of(envelope, client, &of_email, IBAN, false, any);
    index_of(envelope, client, &of_email, IBAN, true, bound);
    CHECK(any[0] == '\0' && bound[0] == '\0');

    kmip_buffer none = KMIP_BUFFER_INIT;
    kmip_blind_index *index = NULL;
    CHECK(STATUS(kmip_blind_index_new_key(envelope, client, NULL, 0, &none, &error)) ==
          KMIP_STATUS_CONFIGURATION);
    CHECK(STATUS(kmip_blind_index_bind_key(envelope, client, of_any.data, of_any.len, NULL, 0,
                                           &none, &error)) == KMIP_STATUS_CONFIGURATION);
    CHECK(STATUS(kmip_blind_index_open_bound(envelope, client, of_iban.data, of_iban.len, NULL, 0,
                                             &index, &error)) == KMIP_STATUS_CONFIGURATION);
    CHECK(none.data == NULL && index == NULL);
    /* Nowhere to write it. */
    CHECK(STATUS(kmip_blind_index_new_key(envelope, client, iban, iban_len, NULL, &error)) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(STATUS(kmip_blind_index_bind_key(envelope, client, of_any.data, of_any.len, iban,
                                           iban_len, NULL, &error)) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(STATUS(kmip_blind_index_open_bound(envelope, client, of_iban.data, of_iban.len, iban,
                                             iban_len, NULL, &error)) ==
          KMIP_STATUS_INVALID_ARGUMENT);

    of_the_rows = envelope;
    asking = client;
    rows("blind_index_key_of_a_column", sealed_by_hand);
    kmip_buffer_free(&of_iban);
    kmip_buffer_free(&of_any);
    kmip_buffer_free(&of_email);
    kmip_envelope_free(envelope);
}

int main(void)
{
    kmip_options opts = options();
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    if (client == NULL) {
        return 1;
    }
    char *key = kms_key(client);
    char *other = kms_key(client);
    test_bytes(client, key, other);
    test_streams(client, key);
    common_envelope_stream_fails_with_another_call(client, key);
    test_files(client, key, other);
    test_rewrap_files(client, key, other);
    common_envelope_vectors();
    test_suite(client, key, other);
    test_vectors_of_suite_2();
    test_pool(key);
    common_blind_index_vectors(client, other);
    common_blind_index_key_of_a_column(client, other);
    common_made_by_an_older_version();
    common_envelope_cleared_while_calls_run(client, key);
    test_data_keys_kept(client, key);
    free(key);
    free(other);
    kmip_client_free(client);
    if (failures != 0) {
        fprintf(stderr, "%d checks failed\n", (int)failures);
        return 1;
    }
    printf("ok\n");
    return 0;
}
