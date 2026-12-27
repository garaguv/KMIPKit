/*
 * A key of the KMS that signs for other libraries, through the C ABI
 * (kmip_signing_key_*), against the fake server of tests/c.rs whose
 * signatures are real. The environment is that of abi.c; KMIP_TEST_PORT is
 * that server's.
 *
 * For every scheme it prints, in hexadecimal, the public key and the signature
 * of "message", with the hash and the padding: tests/c.rs has OpenSSL verify
 * them.
 */

/* strdup */
#define _POSIX_C_SOURCE 200809L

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

/* An Active pair: `ids` receives its private and its public key. */
static void pair(kmip_client *client, uint32_t algorithm, int32_t length, char *ids[2])
{
    kmip_attributes *common = kmip_attributes_new();
    kmip_attributes *of_private = kmip_attributes_new();
    kmip_attributes *of_public = kmip_attributes_new();
    CHECK(kmip_attributes_add_enumeration(common, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM, algorithm));
    if (length > 0) {
        CHECK(kmip_attributes_add_integer(common, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, length));
    }
    CHECK(kmip_attributes_add_usage(of_private, KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN |
                                                    KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT));
    CHECK(kmip_attributes_add_usage(of_public, KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY |
                                                   KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT));
    kmip_create_key_pair_request request = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
    request.common_attributes = common;
    request.private_key_attributes = of_private;
    request.public_key_attributes = of_public;
    kmip_create_key_pair_response made = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
    OK(kmip_create_key_pair(client, &request, &made, &error));
    ids[0] = strdup(made.private_key_unique_identifier.text);
    ids[1] = strdup(made.public_key_unique_identifier.text);
    kmip_response_free(&made);
    for (int at = 0; at < 2; at++) {
        kmip_activate_request activate = KMIP_ACTIVATE_REQUEST_INIT;
        activate.unique_identifier.text = ids[at];
        kmip_activate_response active = KMIP_ACTIVATE_RESPONSE_INIT;
        OK(kmip_activate(client, &activate, &active, &error));
        kmip_response_free(&active);
    }
    kmip_attributes_free(common);
    kmip_attributes_free(of_private);
    kmip_attributes_free(of_public);
}

static void free_ids(char *ids[2])
{
    free(ids[0]);
    free(ids[1]);
}

static void print_hex(const uint8_t *bytes, size_t size)
{
    putchar(' ');
    for (size_t index = 0; index < size; index++) {
        printf("%02x", bytes[index]);
    }
}

/* Signs "message", or `digest` of it if there is one, and prints it. */
static void sign(kmip_client *client, const kmip_signing_key *key, uint32_t hash, uint32_t padding,
                 const uint8_t *digest, size_t digest_size)
{
    static const char message[] = "message";
    kmip_buffer signature = KMIP_BUFFER_INIT;
    if (digest != NULL) {
        OK(kmip_signing_key_sign(key, client, hash, padding, true, digest, digest_size, &signature,
                                 &error));
    } else {
        OK(kmip_signing_key_sign(key, client, hash, padding, false, (const uint8_t *)message,
                                 strlen(message), &signature, &error));
    }
    size_t size = 0;
    const uint8_t *public_key = kmip_signing_key_public_key(key, &size);
    printf("%s %s", hash == 0 ? "none" : kmip_value_name(KMIP_TAG_HASHING_ALGORITHM, hash),
           padding == KMIP_PADDING_METHOD_PSS ? "pss" : "other");
    print_hex(public_key, size);
    print_hex(signature.data, signature.len);
    putchar('\n');
    kmip_buffer_free(&signature);
}

/* SHA-256 of "message". */
static const uint8_t DIGEST[32] = {
    0xab, 0x53, 0x0a, 0x13, 0xe4, 0x59, 0x14, 0x98, 0x2b, 0x79, 0xf9, 0xb7, 0xe3, 0xfb, 0xa9, 0x94,
    0xcf, 0xd1, 0xf3, 0xfb, 0x22, 0xf7, 0x1c, 0xea, 0x1a, 0xfb, 0xf0, 0x2b, 0x46, 0x0c, 0x6d, 0x1d,
};

static void every_scheme(kmip_client *client)
{
    static const uint32_t hashes[] = {KMIP_HASHING_ALGORITHM_SHA_256,
                                      KMIP_HASHING_ALGORITHM_SHA_384,
                                      KMIP_HASHING_ALGORITHM_SHA_512};
    static const struct {
        uint32_t algorithm;
        int32_t length;
        uint32_t padding;
    } cases[] = {
        {KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256, 0},
        {KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 384, 0},
        {KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 521, 0},
        {KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, KMIP_PADDING_METHOD_PKCS1_V1_5},
        {KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, KMIP_PADDING_METHOD_PSS},
    };
    char *ids[2];
    kmip_signing_key *key = NULL;
    for (size_t at = 0; at < sizeof cases / sizeof cases[0]; at++) {
        pair(client, cases[at].algorithm, cases[at].length, ids);
        OK(kmip_signing_key_read(client, &(kmip_id){.text = ids[0]}, &(kmip_id){.text = ids[1]},
                                 &key, &error));
        for (size_t hash = 0; hash < 3; hash++) {
            sign(client, key, hashes[hash], cases[at].padding, NULL, 0);
        }
        sign(client, key, KMIP_HASHING_ALGORITHM_SHA_256, cases[at].padding, DIGEST, sizeof DIGEST);
        kmip_signing_key_free(key);
        free_ids(ids);
    }
    pair(client, KMIP_CRYPTOGRAPHIC_ALGORITHM_ED25519, 0, ids);
    OK(kmip_signing_key_read(client, &(kmip_id){.text = ids[0]}, &(kmip_id){.text = ids[1]}, &key,
                             &error));
    CHECK(strcmp(kmip_signing_key_private_key(key)->text, ids[0]) == 0);
    sign(client, key, 0, 0, NULL, 0);
    kmip_signing_key_free(key);
    free_ids(ids);
}

/* What the server encrypts with the public key, decrypted with the private one:
 * with the same hash in the mask, which is 0, and with another. */
static void decrypts(kmip_client *client)
{
    static const uint8_t plain[] = {1, 2, 3, 4, 5};
    const uint32_t hash = KMIP_HASHING_ALGORITHM_SHA_256;
    const uint32_t masks[] = {0, KMIP_HASHING_ALGORITHM_SHA_1};
    char *ids[2];
    kmip_signing_key *key = NULL;
    kmip_buffer out = KMIP_BUFFER_INIT;
    kmip_error *error = NULL;
    pair(client, KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, ids);
    OK(kmip_signing_key_read(client, &(kmip_id){.text = ids[0]}, &(kmip_id){.text = ids[1]}, &key,
                             &error));
    for (size_t at = 0; at < 2; at++) {
        kmip_cryptographic_parameters oaep = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
        oaep.padding_method = KMIP_PADDING_METHOD_OAEP;
        oaep.hashing_algorithm = hash;
        oaep.mask_generator_hashing_algorithm = masks[at] != 0 ? masks[at] : hash;
        kmip_encrypt_request request = KMIP_ENCRYPT_REQUEST_INIT;
        request.unique_identifier.text = ids[1];
        kmip_item *parameters = kmip_item_cryptographic_parameters(&oaep);
        request.cryptographic_parameters = parameters;
        request.data.data = plain;
        request.data.len = sizeof plain;
        kmip_encrypt_response sealed = KMIP_ENCRYPT_RESPONSE_INIT;
        OK(kmip_encrypt(client, &request, &sealed, &error));
        OK(kmip_signing_key_decrypt(key, client, hash, masks[at], sealed.data.data,
                                    sealed.data.len, &out, &error));
        CHECK(out.len == sizeof plain && memcmp(out.data, plain, sizeof plain) == 0);
        kmip_buffer_free(&out);
        /* With the other mask it is not right, which the server says. */
        CHECK(STATUS(kmip_signing_key_decrypt(key, client, hash, masks[1 - at], sealed.data.data,
                                              sealed.data.len, &out, &error)) ==
              KMIP_STATUS_SERVER);
        CHECK(out.data == NULL);
        kmip_response_free(&sealed);
        kmip_item_free(parameters);
    }
    CHECK(STATUS(kmip_signing_key_decrypt(key, client, 0, 0, plain, 5, &out, &error)) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(STATUS(kmip_signing_key_decrypt(key, client, hash, 0x7777, plain, 5, &out, &error)) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(STATUS(kmip_signing_key_decrypt(key, client, KMIP_HASHING_ALGORITHM_MD5, 0, plain, 5,
                                          &out, &error)) == KMIP_STATUS_CONFIGURATION);
    CHECK(STATUS(kmip_signing_key_decrypt(NULL, client, hash, 0, plain, 5, &out, &error)) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_signing_key_free(key);
    free_ids(ids);
    /* An EC key does not decrypt. */
    pair(client, KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256, ids);
    OK(kmip_signing_key_read(client, &(kmip_id){.text = ids[0]}, &(kmip_id){.text = ids[1]}, &key,
                             &error));
    CHECK(STATUS(kmip_signing_key_decrypt(key, client, hash, 0, plain, 5, &out, &error)) ==
          KMIP_STATUS_CONFIGURATION);
    kmip_signing_key_free(key);
    free_ids(ids);
}

static void refusals(kmip_client *client)
{
    kmip_error *error = NULL;
    kmip_signing_key *key = NULL;
    char *ids[2];
    char *others[2];
    pair(client, KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256, ids);
    pair(client, KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256, others);

    CHECK(STATUS(kmip_signing_key_read(client, &(kmip_id){.text = ids[0]},
                                       &(kmip_id){.text = ids[0]}, &key, &error)) ==
          KMIP_STATUS_CONFIGURATION);
    CHECK(STATUS(kmip_signing_key_read(client, NULL, &(kmip_id){.text = ids[1]}, &key, &error)) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(key == NULL);
    /* The private key of another pair: its signature is not given. */
    OK(kmip_signing_key_read(client, &(kmip_id){.text = others[0]}, &(kmip_id){.text = ids[1]},
                             &key, &error));
    kmip_buffer signature = KMIP_BUFFER_INIT;
    const uint8_t *data = (const uint8_t *)"message";
    const uint32_t hash = KMIP_HASHING_ALGORITHM_SHA_256;
    CHECK(STATUS(kmip_signing_key_sign(key, client, hash, 0, false, data, 7, &signature, &error)) ==
          KMIP_STATUS_INVALID_RESPONSE);
    CHECK(signature.data == NULL);
    /* Not a scheme of the key, not a digest, and no such number. */
    CHECK(STATUS(kmip_signing_key_sign(key, client, hash, KMIP_PADDING_METHOD_PSS, false, data, 7,
                                       &signature, &error)) == KMIP_STATUS_CONFIGURATION);
    CHECK(STATUS(kmip_signing_key_sign(key, client, hash, 0, true, data, 7, &signature, &error)) ==
          KMIP_STATUS_CONFIGURATION);
    CHECK(STATUS(kmip_signing_key_sign(key, client, 0, 0, true, data, 7, &signature, &error)) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(STATUS(kmip_signing_key_sign(key, client, 0x7777, 0, false, data, 7, &signature,
                                       &error)) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(STATUS(kmip_signing_key_sign(NULL, client, hash, 0, false, data, 7, &signature,
                                       &error)) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(STATUS(kmip_signing_key_sign(key, client, hash, 0, false, NULL, 7, &signature,
                                       &error)) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_signing_key_free(key);
    /* Nowhere to write it: the server, which has no such key, is not asked. */
    OK(kmip_signing_key_read(client, &(kmip_id){.text = "none"}, &(kmip_id){.text = ids[1]}, &key,
                             &error));
    CHECK(STATUS(kmip_signing_key_sign(key, client, hash, 0, false, data, 7, NULL, &error)) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_signing_key_free(key);

    size_t size = 7;
    CHECK(kmip_signing_key_public_key(NULL, &size) == NULL);
    CHECK(kmip_signing_key_private_key(NULL) == NULL);
    CHECK(size == 0);
    kmip_signing_key_free(NULL);
    free_ids(ids);
    free_ids(others);
}

int main(void)
{
    kmip_options given = options();
    kmip_client *client = NULL;
    OK(kmip_connect(&given, &client, &error));
    if (client != NULL) {
        every_scheme(client);
        decrypts(client);
        refusals(client);
    }
    kmip_client_free(client);
    return failures == 0 ? 0 : 1;
}
