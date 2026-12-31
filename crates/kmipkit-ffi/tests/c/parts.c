/*
 * Data in parts through the C ABI (kmip_parts_new), against the fake server of
 * tests/c.rs, whose cryptography is real. Under the sanitizers: each order in which the
 * parts and their client may be freed. The environment is that of abi.c.
 */

#define _POSIX_C_SOURCE 200809L

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
        const kmip_status status = (call);                                    \
        if (status != KMIP_STATUS_OK) {                                       \
            fprintf(stderr, "%s:%d: %s -> %s: %s\n", __FILE__, __LINE__,      \
                    #call, kmip_status_name(status),                          \
                    error ? kmip_error_message(error) : "(no details)");      \
            failures++;                                                       \
        }                                                                     \
        kmip_error_free(error);                                               \
    } while (0)

/* That the call, whose last argument is `&error`, ends with `expected` and says `why`. */
#define FAILS(expected, why, call)                                            \
    do {                                                                      \
        kmip_error *error = NULL;                                             \
        CHECK((call) == (expected));                                          \
        CHECK(error != NULL && strstr(kmip_error_message(error), why));       \
        CHECK(kmip_error_nothing_was_sent(error));                            \
        kmip_error_free(error);                                               \
    } while (0)

static const uint8_t DATA[] = "what is long enough to go in several parts, one after another";
#define LEN (sizeof DATA - 1)

static kmip_options options(void)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = (uint16_t)atoi(getenv("KMIP_TEST_PARTS_PORT"));
    options.ca_file = getenv("KMIP_TEST_CA");
    options.certificate_file = getenv("KMIP_TEST_CERT");
    options.key_file = getenv("KMIP_TEST_KEY");
    options.version = KMIP_VERSION_2_1;
    return options;
}

static char key[128];

static void make_the_key(kmip_client *client)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    OK(kmip_create_request_set_aes_key(&request, attributes, 256, KMIP_KEY_PURPOSE_ENCRYPT, &error));
    kmip_create_response made = KMIP_CREATE_RESPONSE_INIT;
    OK(kmip_create(client, &request, &made, &error));
    snprintf(key, sizeof key, "%s", made.unique_identifier.text);
    kmip_activate_request activate = KMIP_ACTIVATE_REQUEST_INIT;
    activate.unique_identifier.text = key;
    kmip_activate_response activated = KMIP_ACTIVATE_RESPONSE_INIT;
    OK(kmip_activate(client, &activate, &activated, &error));
    kmip_response_free(&activated);
    kmip_response_free(&made);
    kmip_attributes_free(attributes);
}

static kmip_item *gcm(void)
{
    kmip_item *gcm = kmip_item_structure(KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS);
    CHECK(kmip_item_add(gcm, kmip_item_enumeration(KMIP_TAG_BLOCK_CIPHER_MODE,
                                                   KMIP_BLOCK_CIPHER_MODE_GCM)));
    CHECK(kmip_item_add(gcm, kmip_item_integer(KMIP_TAG_TAG_LENGTH, 16)));
    return gcm;
}

static const uint8_t IV[12] = {7, 7, 7};

static kmip_parts *hashing(kmip_client *client)
{
    kmip_item *sha256 = kmip_item_structure(KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS);
    CHECK(kmip_item_add(sha256, kmip_item_enumeration(KMIP_TAG_HASHING_ALGORITHM,
                                                      KMIP_HASHING_ALGORITHM_SHA_256)));
    kmip_hash_request request = KMIP_HASH_REQUEST_INIT;
    request.cryptographic_parameters = sha256;
    kmip_parts *parts = NULL;
    OK(kmip_hash_parts(client, &request, NULL, &parts, &error));
    kmip_item_free(sha256);
    return parts;
}

/* Encrypted in parts, and decrypted in parts. */
static void there_and_back(kmip_client *client)
{
    kmip_item *parameters = gcm();
    kmip_encrypt_request request = KMIP_ENCRYPT_REQUEST_INIT;
    request.unique_identifier.text = key;
    request.cryptographic_parameters = parameters;
    request.iv_counter_nonce = (kmip_bytes){IV, sizeof IV};
    kmip_parts *parts = NULL;
    OK(kmip_encrypt_parts(client, &request, NULL, &parts, &error));
    uint8_t text[2 * LEN];
    size_t len = 0;
    for (size_t at = 0; at < LEN; at += 20) {
        kmip_buffer out = KMIP_BUFFER_INIT;
        OK(kmip_parts_add(parts, DATA + at, at + 20 > LEN ? LEN - at : 20, &out, &error));
        memcpy(text + len, out.data == NULL ? DATA : out.data, out.len);
        len += out.len;
        kmip_buffer_free(&out);
        /* Meanwhile the client sends nothing else, and says what sends nothing. */
        kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
        kmip_query_response none = KMIP_QUERY_RESPONSE_INIT;
        FAILS(KMIP_STATUS_INVALID_ARGUMENT, "data in parts", kmip_query(client, &query, &none, &error));
        CHECK(kmip_client_version(client) == KMIP_VERSION_2_1);
        OK(kmip_client_set_trace(client, NULL, NULL, &error));
    }
    kmip_buffer none = KMIP_BUFFER_INIT;
    kmip_encrypt_response end = KMIP_ENCRYPT_RESPONSE_INIT;
    OK(kmip_encrypt_parts_finish(parts, &end, &error));
    memcpy(text + len, end.data.data, end.data.len);
    len += end.data.len;
    CHECK(len == LEN && end.authenticated_encryption_tag.len == 16);
    CHECK(end.iv_counter_nonce.len == sizeof IV);
    /* It ended: nothing more. */
    FAILS(KMIP_STATUS_CONFIGURATION, "ended before", kmip_parts_add(parts, DATA, 1, &none, &error));
    kmip_parts_free(parts);

    kmip_decrypt_request back = KMIP_DECRYPT_REQUEST_INIT;
    back.unique_identifier.text = key;
    back.cryptographic_parameters = parameters;
    back.iv_counter_nonce = (kmip_bytes){IV, sizeof IV};
    back.authenticated_encryption_tag = end.authenticated_encryption_tag;
    OK(kmip_decrypt_parts(client, &back, NULL, &parts, &error));
    kmip_buffer unverified = KMIP_BUFFER_INIT;
    OK(kmip_decrypt_parts_add(parts, text, 30, &unverified, &error));
    kmip_buffer_free(&unverified);
    OK(kmip_decrypt_parts_add(parts, text + 30, len - 30, &unverified, &error));
    const size_t before = unverified.len;
    kmip_decrypt_response opened = KMIP_DECRYPT_RESPONSE_INIT;
    OK(kmip_decrypt_parts_finish(parts, &opened, &error));
    CHECK(before + opened.data.len == LEN);
    CHECK(memcmp(opened.data.data, DATA + before, opened.data.len) == 0);
    kmip_buffer_free(&unverified);
    kmip_response_free(&opened);
    kmip_response_free(&end);
    kmip_parts_free(parts);
    kmip_item_free(parameters);
}

/* What cannot be added closes the parts, whatever the reason. */
static void what_is_not_added_closes_them(kmip_client *client)
{
    kmip_item *parameters = gcm();
    kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
    encrypt.unique_identifier.text = key;
    encrypt.cryptographic_parameters = parameters;
    encrypt.iv_counter_nonce = (kmip_bytes){IV, sizeof IV};
    static const uint8_t tag[16] = {0};
    kmip_decrypt_request decrypt = KMIP_DECRYPT_REQUEST_INIT;
    decrypt.unique_identifier.text = key;
    decrypt.cryptographic_parameters = parameters;
    decrypt.iv_counter_nonce = (kmip_bytes){IV, sizeof IV};
    decrypt.authenticated_encryption_tag = (kmip_bytes){tag, sizeof tag};
    kmip_buffer none = KMIP_BUFFER_INIT;
    for (int what = 0; what < 6; what++) {
        kmip_parts *parts = NULL;
        if (what == 0) {
            OK(kmip_decrypt_parts(client, &decrypt, NULL, &parts, &error));
            FAILS(KMIP_STATUS_INVALID_ARGUMENT, "not verified",
                  kmip_parts_add(parts, DATA, 1, &none, &error));
        } else {
            OK(kmip_encrypt_parts(client, &encrypt, NULL, &parts, &error));
        }
        switch (what) {
        case 1:
            FAILS(KMIP_STATUS_INVALID_ARGUMENT, "Decrypt",
                  kmip_decrypt_parts_add(parts, DATA, 1, &none, &error));
            break;
        case 2:
            FAILS(KMIP_STATUS_INVALID_ARGUMENT, "envelope",
                  kmip_parts_add_file(parts, "none", 0, &error));
            break;
        case 3:
            FAILS(KMIP_STATUS_INVALID_ARGUMENT, "", kmip_parts_add(parts, NULL, 5, &none, &error));
            break;
        case 4: /* Where the output would go. */
            FAILS(KMIP_STATUS_INVALID_ARGUMENT, "", kmip_parts_add(parts, DATA, 5, NULL, &error));
            break;
        case 5: /* The program says it. */
            kmip_parts_close(parts);
            break;
        default:
            break;
        }
        /* The client can send, also before they are freed. */
        kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
        kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
        OK(kmip_query(client, &query, &answer, &error));
        kmip_response_free(&answer);
        kmip_encrypt_response end = KMIP_ENCRYPT_RESPONSE_INIT;
        FAILS(KMIP_STATUS_CONFIGURATION, "ended before",
              kmip_parts_finish(parts, &end, &error));
        kmip_parts_free(parts);
    }
    kmip_parts_close(NULL);
    kmip_item_free(parameters);
}

/* Finished parts are freed by one thread while another sends with their client, as a
 * collector does: the client is free. */
static void *frees_parts(void *parts)
{
    kmip_parts_free(parts);
    return NULL;
}

static void freed_while_the_client_sends(kmip_client *client)
{
    for (int turn = 0; turn < 300; turn++) {
        kmip_parts *parts = hashing(client);
        kmip_hash_response digest = KMIP_HASH_RESPONSE_INIT;
        OK(kmip_hash_parts_finish(parts, &digest, &error));
        kmip_response_free(&digest);
        pthread_t other;
        CHECK(pthread_create(&other, NULL, frees_parts, parts) == 0);
        kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
        kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
        OK(kmip_query(client, &query, &answer, &error));
        kmip_response_free(&answer);
        pthread_join(other, NULL);
    }
}

static void *frees(void *client)
{
    kmip_client_free(client);
    return NULL;
}

/* The parts and the client, freed in each order. */
static void either_goes_first(void)
{
    const kmip_options given = options();
    for (int way = 0; way < 4; way++) {
        kmip_client *client = NULL;
        OK(kmip_connect(&given, &client, &error));
        kmip_parts *parts = hashing(client);
        OK(kmip_parts_add(parts, DATA, 5, NULL, &error));
        OK(kmip_parts_add(parts, DATA, 5, NULL, &error));
        kmip_hash_response digest = KMIP_HASH_RESPONSE_INIT;
        switch (way) {
        case 0: /* The parts: the client can send again. */
            kmip_parts_free(parts);
            there_and_back(client);
            kmip_client_free(client);
            break;
        case 1: /* The client, and then the parts. */
            kmip_client_free(client);
            kmip_parts_free(parts);
            break;
        case 2: /* The client; the parts are closed, and freed. */
            kmip_client_free(client);
            FAILS(KMIP_STATUS_CONFIGURATION, "ended before", kmip_parts_add(parts, DATA, 5, NULL, &error));
            FAILS(KMIP_STATUS_CONFIGURATION, "ended before", kmip_hash_parts_finish(parts, &digest, &error));
            kmip_parts_free(parts);
            break;
        default: { /* The client, from another thread, during a part. */
            pthread_t other;
            CHECK(pthread_create(&other, NULL, frees, client) == 0);
            kmip_status status = KMIP_STATUS_OK;
            while (status == KMIP_STATUS_OK) {
                status = kmip_parts_add(parts, DATA, 5, NULL, NULL);
            }
            CHECK(status == KMIP_STATUS_CONFIGURATION);
            pthread_join(other, NULL);
            kmip_parts_free(parts);
        }
        }
        kmip_response_free(&digest);
    }

    /* Given back to its pool with the parts open, and lent again. */
    kmip_pool *pool = NULL;
    OK(kmip_pool_new(&given, 1, &pool, &error));
    kmip_client *client = NULL;
    OK(kmip_pool_acquire(pool, &client, &error));
    kmip_parts *parts = hashing(client);
    OK(kmip_parts_add(parts, DATA, 5, NULL, &error));
    kmip_client_free(client);
    OK(kmip_pool_acquire(pool, &client, &error));
    there_and_back(client);
    FAILS(KMIP_STATUS_CONFIGURATION, "ended before", kmip_parts_add(parts, DATA, 5, NULL, &error));
    kmip_client_free(client);
    kmip_parts_free(parts);
    kmip_pool_free(pool);
    kmip_parts_free(NULL);
}

/* What a completion was told. */
struct told {
    pthread_mutex_t lock;
    pthread_cond_t came;
    int done;
    kmip_status status;
    kmip_async_client *client;
    char hex[65];
};

static void tell(struct told *told, kmip_status status)
{
    pthread_mutex_lock(&told->lock);
    told->status = status;
    told->done = 1;
    pthread_cond_signal(&told->came);
    pthread_mutex_unlock(&told->lock);
}

static kmip_status wait_for(struct told *told)
{
    pthread_mutex_lock(&told->lock);
    while (!told->done) {
        pthread_cond_wait(&told->came, &told->lock);
    }
    told->done = 0;
    pthread_mutex_unlock(&told->lock);
    return told->status;
}

static void got(void *user, kmip_status status, kmip_async_client *client, const kmip_error *error)
{
    (void)error;
    ((struct told *)user)->client = client;
    tell(user, status);
}

static void added(void *user, kmip_status status, const void *response, const kmip_error *error)
{
    (void)error;
    CHECK(status != KMIP_STATUS_OK || ((const kmip_bytes *)response)->len == 0);
    tell(user, status);
}

static void hashed(void *user, kmip_status status, const void *response, const kmip_error *error)
{
    (void)error;
    struct told *told = user;
    const kmip_hash_response *digest = response;
    for (size_t at = 0; digest != NULL && at < 32 && at < digest->data.len; at++) {
        snprintf(told->hex + 2 * at, 3, "%02x", digest->data.data[at]);
    }
    tell(told, status);
}

/* The same without blocking, and freed in each order. */
static void without_blocking(void)
{
    const kmip_options given = options();
    kmip_async_pool *pool = NULL;
    OK(kmip_async_pool_new(&given, 1, NULL, &pool, &error));
    for (int way = 0; way < 3; way++) {
        struct told told = {PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0, NULL, ""};
        OK(kmip_async_pool_acquire(pool, got, &told, &error));
        CHECK(wait_for(&told) == KMIP_STATUS_OK);
        kmip_item *sha256 = kmip_item_structure(KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS);
        CHECK(kmip_item_add(sha256, kmip_item_enumeration(KMIP_TAG_HASHING_ALGORITHM,
                                                          KMIP_HASHING_ALGORITHM_SHA_256)));
        kmip_hash_request request = KMIP_HASH_REQUEST_INIT;
        request.cryptographic_parameters = sha256;
        kmip_async_parts *parts = NULL;
        OK(kmip_async_hash_parts(told.client, &request, NULL, &parts, &error));
        kmip_item_free(sha256);
        if (way == 1) { /* The client before its parts. */
            kmip_async_client_free(told.client);
        }
        OK(kmip_async_parts_add(parts, DATA, 5, added, &told, &error));
        CHECK(wait_for(&told) == KMIP_STATUS_OK);
        OK(kmip_async_parts_add_file(parts, getenv("KMIP_TEST_PARTS_FILE"), 16, added, &told, &error));
        CHECK(wait_for(&told) == KMIP_STATUS_OK);
        OK(kmip_async_parts_finish(parts, hashed, &told, &error));
        if (way == 2) { /* The parts with their last under way. */
            kmip_async_parts_free(parts);
        }
        CHECK(wait_for(&told) == KMIP_STATUS_OK && strlen(told.hex) == 64);
        if (way != 2) {
            kmip_status status = kmip_async_parts_add(parts, DATA, 5, added, &told, NULL);
            CHECK((status == KMIP_STATUS_OK ? wait_for(&told) : status) == KMIP_STATUS_CONFIGURATION);
            kmip_async_parts_free(parts);
        }
        if (way != 1) {
            kmip_async_client_free(told.client);
        }
    }
    kmip_async_parts_free(NULL);
    kmip_async_parts_close(NULL);

    /* One at a time: the second does not go in, and closes them. */
    struct told told = {PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0, NULL, ""};
    struct told second = told;
    for (int what = 0; what < 3; what++) {
        OK(kmip_async_pool_acquire(pool, got, &told, &error));
        CHECK(wait_for(&told) == KMIP_STATUS_OK);
        kmip_item *sha256 = kmip_item_structure(KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS);
        CHECK(kmip_item_add(sha256, kmip_item_enumeration(KMIP_TAG_HASHING_ALGORITHM,
                                                          KMIP_HASHING_ALGORITHM_SHA_256)));
        kmip_hash_request request = KMIP_HASH_REQUEST_INIT;
        request.cryptographic_parameters = sha256;
        kmip_async_parts *parts = NULL;
        OK(kmip_async_hash_parts(told.client, &request, NULL, &parts, &error));
        kmip_item_free(sha256);
        OK(kmip_async_parts_add(parts, DATA, 5, added, &told, &error));
        if (what == 0) { /* Whichever thread is quicker, one of the two is told. */
            const kmip_status status = kmip_async_parts_add(parts, DATA, 5, added, &second, NULL);
            CHECK(wait_for(&told) == KMIP_STATUS_OK);
            if (status == KMIP_STATUS_OK) {
                CHECK(wait_for(&second) == KMIP_STATUS_OK);
                kmip_async_parts_close(parts);
            }
        } else {
            CHECK(wait_for(&told) == KMIP_STATUS_OK);
            if (what == 1) {
                FAILS(KMIP_STATUS_INVALID_ARGUMENT, "of a Decrypt",
                      kmip_async_decrypt_parts_add(parts, DATA, 1, added, &told, &error));
            } else {
                FAILS(KMIP_STATUS_INVALID_ARGUMENT, "completion",
                      kmip_async_parts_add(parts, DATA, 1, NULL, &told, &error));
            }
        }
        FAILS(KMIP_STATUS_CONFIGURATION, "ended before",
              kmip_async_parts_finish(parts, hashed, &told, &error));
        kmip_async_parts_free(parts);
        kmip_async_client_free(told.client);
    }
    kmip_async_pool_free(pool);
}

int main(void)
{
    const kmip_options given = options();
    kmip_client *client = NULL;
    OK(kmip_connect(&given, &client, &error));
    make_the_key(client);
    there_and_back(client);
    what_is_not_added_closes_them(client);
    freed_while_the_client_sends(client);
    /* A file, whose digest tests/c.rs knows. */
    kmip_parts *parts = hashing(client);
    OK(kmip_parts_add_file(parts, getenv("KMIP_TEST_PARTS_FILE"), 16, &error));
    kmip_hash_response digest = KMIP_HASH_RESPONSE_INIT;
    OK(kmip_hash_parts_finish(parts, &digest, &error));
    for (size_t at = 0; at < digest.data.len; at++) {
        printf("%02x", digest.data.data[at]);
    }
    kmip_response_free(&digest);
    kmip_parts_free(parts);
    kmip_client_free(client);
    either_goes_first();
    without_blocking();
    if (failures != 0) {
        fprintf(stderr, "%d checks failed\n", (int)failures);
        return 1;
    }
    return 0;
}
