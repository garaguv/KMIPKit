/*
 * Signing tokens through the C ABI (kmip_jws_*), against the fake server of
 * tests/c.rs whose signatures are real. The environment is that of abi.c;
 * KMIP_TEST_PORT is that server's.
 *
 * For every algorithm it prints the JWK Set and the signature of a token
 * whose claims are {"sub":"ana"}: tests/c.rs has josekit verify them.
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

static const char header_of[] = "{\"alg\":\"%s\",\"kid\":\"%s\"}";

static void base64url(char *out, const uint8_t *bytes, size_t size)
{
    static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    unsigned held = 0;
    unsigned bits = 0;
    for (size_t index = 0; index < size; index++) {
        held = (held << 8 | bytes[index]) & 0xFFFF;
        for (bits += 8; bits >= 6; bits -= 6) {
            *out++ = digits[held >> (bits - 6) & 63];
        }
    }
    if (bits > 0) {
        *out++ = digits[held << (6 - bits) & 63];
    }
    *out = '\0';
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
    CHECK(kmip_attributes_add_usage(of_private, KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN));
    CHECK(kmip_attributes_add_usage(of_public, KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY));
    kmip_create_key_pair_request request = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
    request.common_attributes = common;
    request.private_key_attributes = of_private;
    request.public_key_attributes = of_public;
    kmip_create_key_pair_response made = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
    OK(kmip_create_key_pair(client, &request, &made, &error));
    ids[0] = strdup(made.private_key_unique_identifier.text);
    ids[1] = strdup(made.public_key_unique_identifier.text);
    kmip_response_free(&made);
    kmip_activate_request activate = KMIP_ACTIVATE_REQUEST_INIT;
    activate.unique_identifier.text = ids[0];
    kmip_activate_response active = KMIP_ACTIVATE_RESPONSE_INIT;
    OK(kmip_activate(client, &activate, &active, &error));
    kmip_response_free(&active);
    kmip_attributes_free(common);
    kmip_attributes_free(of_private);
    kmip_attributes_free(of_public);
}

/* Prints the set of the key and a token signed with it. */
static void token(kmip_client *client, char *ids[2], const char *asked, const char *expected)
{
    kmip_jws_key *key = NULL;
    OK(kmip_jws_key_read(client, &(kmip_id){.text = ids[1]}, asked, &key, &error));
    CHECK(strcmp(kmip_jws_key_algorithm(key), expected) == 0);
    CHECK(strlen(kmip_jws_key_kid(key)) == 43);
    char header[160];
    snprintf(header, sizeof header, header_of, expected, kmip_jws_key_kid(key));
    char input[512];
    base64url(input, (const uint8_t *)header, strlen(header));
    strcat(input, ".");
    base64url(input + strlen(input), (const uint8_t *)"{\"sub\":\"ana\"}", 13);
    kmip_buffer signature = KMIP_BUFFER_INIT;
    OK(kmip_jws_key_sign(key, client, &(kmip_id){.text = ids[0]}, (const uint8_t *)input,
                         strlen(input), &signature, &error));
    char *jwks = NULL;
    /* The same key twice is there once. */
    OK(kmip_jws_jwk_set((const kmip_jws_key *const[]){key, key}, 2, &jwks, &error));
    CHECK(strlen(jwks) == strlen("{\"keys\":[]}") + strlen(kmip_jws_key_jwk(key)));
    char text[8192];
    base64url(text, signature.data, signature.len);
    printf("%s %s %s.%s\n", expected, jwks, input, text);
    kmip_string_free(jwks);
    kmip_buffer_free(&signature);
    kmip_jws_key_free(key);
}

static void free_ids(char *ids[2])
{
    free(ids[0]);
    free(ids[1]);
}

static void every_algorithm(kmip_client *client)
{
    static const struct {
        uint32_t algorithm;
        int32_t length;
        const char *names[7];
    } cases[] = {
        {KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256, {"ES256"}},
        {KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 384, {"ES384"}},
        {KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 521, {"ES512"}},
        {KMIP_CRYPTOGRAPHIC_ALGORITHM_ED25519, 0, {"EdDSA"}},
        {KMIP_CRYPTOGRAPHIC_ALGORITHM_ED448, 0, {"EdDSA"}},
        {KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA,
         2048,
         {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"}},
    };
    for (size_t at = 0; at < sizeof cases / sizeof cases[0]; at++) {
        char *ids[2];
        pair(client, cases[at].algorithm, cases[at].length, ids);
        token(client, ids, NULL, cases[at].names[0]);
        for (const char *const *name = cases[at].names; *name != NULL; name++) {
            token(client, ids, *name, *name);
        }
        free_ids(ids);
    }
}

static void refusals(kmip_client *client)
{
    kmip_error *error = NULL;
    kmip_jws_key *key = NULL;
    char *ids[2];
    char *others[2];
    char *weak[2];
    pair(client, KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256, ids);
    pair(client, KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256, others);
    pair(client, KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 1024, weak);

    /* A private key never gets into a key to publish, nor a short one. */
    CHECK(kmip_jws_key_read(client, &(kmip_id){.text = ids[0]}, NULL, &key, &error) ==
          KMIP_STATUS_CONFIGURATION);
    CHECK(strstr(kmip_error_message(error), "Private Key") != NULL);
    kmip_error_free(error);
    error = NULL;
    CHECK(key == NULL);
    CHECK(STATUS(kmip_jws_key_read(client, &(kmip_id){.text = weak[1]}, NULL, &key, &error)) ==
          KMIP_STATUS_CONFIGURATION);
    CHECK(STATUS(kmip_jws_key_read(client, &(kmip_id){.text = ids[1]}, "HS256", &key, &error)) ==
          KMIP_STATUS_CONFIGURATION);
    CHECK(STATUS(kmip_jws_key_read(client, NULL, NULL, &key, &error)) ==
          KMIP_STATUS_INVALID_ARGUMENT);

    /* The private key of another pair: its signature is not given. */
    OK(kmip_jws_key_read(client, &(kmip_id){.text = ids[1]}, NULL, &key, &error));
    kmip_buffer signature = KMIP_BUFFER_INIT;
    const uint8_t *input = (const uint8_t *)"a.b";
    CHECK(STATUS(kmip_jws_key_sign(key, client, &(kmip_id){.text = others[0]}, input, 3, &signature,
                                   &error)) == KMIP_STATUS_INVALID_RESPONSE);
    CHECK(signature.data == NULL);
    CHECK(STATUS(kmip_jws_key_sign(NULL, client, &(kmip_id){.text = ids[0]}, input, 3, &signature,
                                   &error)) == KMIP_STATUS_INVALID_ARGUMENT);
    /* Nowhere to write it: the server, which has no such key, is not asked. */
    CHECK(STATUS(kmip_jws_key_sign(key, client, &(kmip_id){.text = "none"}, input, 3, NULL,
                                   &error)) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(STATUS(kmip_jws_key_sign(key, client, &(kmip_id){.text = ids[0]}, NULL, 3, &signature,
                                   &error)) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_jws_key_free(key);

    char *jwks = NULL;
    OK(kmip_jws_jwk_set(NULL, 0, &jwks, &error));
    CHECK(strcmp(jwks, "{\"keys\":[]}") == 0);
    kmip_string_free(jwks);
    CHECK(STATUS(kmip_jws_jwk_set(NULL, 1, &jwks, &error)) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(STATUS(kmip_jws_jwk_set((const kmip_jws_key *const[]){NULL}, 1, &jwks, &error)) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_jws_key_kid(NULL) == NULL);
    kmip_jws_key_free(NULL);
    free_ids(ids);
    free_ids(others);
    free_ids(weak);
}

int main(void)
{
    kmip_options given = options();
    kmip_client *client = NULL;
    OK(kmip_connect(&given, &client, &error));
    if (client != NULL) {
        every_algorithm(client);
        refusals(client);
    }
    kmip_client_free(client);
    return failures == 0 ? 0 : 1;
}
