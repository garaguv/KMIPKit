/*
 * A key of the KMS wrapped for a cloud, through the C ABI (kmip_byok_wrap),
 * against the fake server of tests/c.rs, which wraps for real. The environment
 * is that of abi.c; KMIP_TEST_WRAPPING_KEY is the file with the public key of
 * the cloud, and KMIP_TEST_REFUSING_PORT a server that does not wrap with RSA.
 *
 * For every cloud it prints its name, the key, and in hexadecimal what the
 * cloud imports: tests/c.rs opens it with OpenSSL, as the cloud does.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kmipkit.h"

#define KEK_ID "https://v.vault.azure.net/keys/kek/1"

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

static const char *env(const char *name)
{
    const char *value = getenv(name);
    if (value == NULL) {
        fprintf(stderr, "%s is not set: run this through `cargo test -p kmipkit-ffi`\n", name);
        exit(2);
    }
    return value;
}

static kmip_client *connected(const char *port)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = (uint16_t)atoi(env(port));
    options.ca_file = env("KMIP_TEST_CA");
    options.certificate_file = env("KMIP_TEST_CERT");
    options.key_file = env("KMIP_TEST_KEY");
    options.timeout_ms = 10000;
    kmip_client *client = NULL;
    OK(kmip_connect(&options, &client, &error));
    if (client == NULL) {
        exit(1);
    }
    return client;
}

/* Makes an AES key: `id` receives its identifier. */
static void create(kmip_client *client, char *id, size_t size)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    OK(kmip_create_request_set_aes_key(&request, attributes, 256, KMIP_KEY_PURPOSE_ENCRYPT, &error));
    kmip_create_response made = KMIP_CREATE_RESPONSE_INIT;
    OK(kmip_create(client, &request, &made, &error));
    snprintf(id, size, "%s", made.unique_identifier.text);
    kmip_response_free(&made);
    kmip_attributes_free(attributes);
}

int main(void)
{
    uint8_t public_key[4096];
    FILE *file = fopen(env("KMIP_TEST_WRAPPING_KEY"), "rb");
    if (file == NULL) {
        return 2;
    }
    const size_t length = fread(public_key, 1, sizeof public_key, file);
    fclose(file);

    kmip_client *client = connected("KMIP_TEST_PORT");
    char id[128];
    create(client, id, sizeof id);
    const struct {
        const char *name;
        uint32_t cloud;
        const char *kek_id;
    } clouds[] = {
        {"aws", KMIP_CLOUD_AWS, NULL},
        {"azure", KMIP_CLOUD_AZURE, KEK_ID},
        {"google", KMIP_CLOUD_GOOGLE, NULL},
    };
    for (size_t index = 0; index < 3; index++) {
        kmip_buffer wrapped = KMIP_BUFFER_INIT;
        OK(kmip_byok_wrap(client, &(kmip_id){.text = id}, clouds[index].cloud, public_key, length,
                          clouds[index].kek_id, &wrapped, &error));
        printf("%s %s ", clouds[index].name, id);
        for (size_t at = 0; at < wrapped.len; at++) {
            printf("%02x", wrapped.data[at]);
        }
        printf("\n");
        kmip_buffer_free(&wrapped);
    }

    /* What is wrong in the call. */
    kmip_buffer wrapped = KMIP_BUFFER_INIT;
    kmip_buffer unset = {0};
    const struct {
        const char *key;
        uint32_t cloud;
        const uint8_t *wrapping_key;
        const char *kek_id;
        kmip_buffer *out;
        kmip_status status;
        const char *says;
    } wrong[] = {
        {id, 0, public_key, NULL, &wrapped, KMIP_STATUS_INVALID_ARGUMENT, "KMIP_CLOUD_"},
        {id, 4, public_key, NULL, &wrapped, KMIP_STATUS_INVALID_ARGUMENT, "KMIP_CLOUD_"},
        {id, KMIP_CLOUD_AZURE, public_key, NULL, &wrapped, KMIP_STATUS_INVALID_ARGUMENT, "kek_id"},
        {id, KMIP_CLOUD_AWS, public_key, KEK_ID, &wrapped, KMIP_STATUS_INVALID_ARGUMENT, "kek_id"},
        {id, KMIP_CLOUD_AWS, NULL, NULL, &wrapped, KMIP_STATUS_INVALID_ARGUMENT, "wrapping_key"},
        {NULL, KMIP_CLOUD_AWS, public_key, NULL, &wrapped, KMIP_STATUS_INVALID_ARGUMENT, "key"},
        {id, KMIP_CLOUD_AWS, public_key, NULL, NULL, KMIP_STATUS_INVALID_ARGUMENT, ""},
        {id, KMIP_CLOUD_AWS, public_key, NULL, &unset, KMIP_STATUS_INVALID_ARGUMENT, ""},
        {id, KMIP_CLOUD_AZURE, public_key, "kek", &wrapped, KMIP_STATUS_CONFIGURATION, "kid"},
        {id, KMIP_CLOUD_AWS, (const uint8_t *)id, NULL, &wrapped, KMIP_STATUS_CONFIGURATION, "PEM"},
        {"none", KMIP_CLOUD_AWS, public_key, NULL, &wrapped, KMIP_STATUS_SERVER, "none"},
    };
    for (size_t index = 0; index < sizeof wrong / sizeof wrong[0]; index++) {
        kmip_error *error = NULL;
        const size_t given = wrong[index].wrapping_key == public_key ? length : strlen(id);
        const kmip_status status =
            kmip_byok_wrap(client, &(kmip_id){.text = wrong[index].key}, wrong[index].cloud,
                           wrong[index].wrapping_key, given, wrong[index].kek_id, wrong[index].out,
                           &error);
        if (status != wrong[index].status ||
            strstr(kmip_error_message(error), wrong[index].says) == NULL) {
            fprintf(stderr, "case %zu: %s: %s\n", index, kmip_status_name(status),
                    kmip_error_message(error));
            failures++;
        }
        CHECK(wrapped.data == NULL && wrapped.len == 0);
        kmip_error_free(error);
    }
    kmip_client_free(client);

    /* A KMS that cannot do it: its reason, and what it lacks. */
    client = connected("KMIP_TEST_REFUSING_PORT");
    create(client, id, sizeof id);
    kmip_error *error = NULL;
    CHECK(kmip_byok_wrap(client, &(kmip_id){.text = id}, KMIP_CLOUD_AWS, public_key, length, NULL,
                         &wrapped, &error) == KMIP_STATUS_SERVER);
    CHECK(kmip_error_result_reason(error) == KMIP_RESULT_REASON_CRYPTOGRAPHIC_FAILURE);
    CHECK(strcmp(kmip_error_result_message(error), "CRYPTO") == 0);
    CHECK(strstr(kmip_error_hint(error), "RSA public key") != NULL);
    kmip_error_free(error);
    kmip_client_free(client);
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
