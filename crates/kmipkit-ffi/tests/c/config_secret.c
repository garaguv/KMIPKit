/*
 * The function that a program copies to read a secret of its configuration
 * (examples/config_secret.h), against the fake server of tests/c.rs. The
 * environment is that of abi.c. It prints what the function gives for each
 * secret, which tests/c.rs compares.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../examples/config_secret.h"

static void must(kmip_status status, kmip_error *error)
{
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "%s: %s\n", kmip_status_name(status),
                error != NULL ? kmip_error_message(error) : "(no details)");
        exit(1);
    }
}

static kmip_client *connected(void)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = (uint16_t)atoi(getenv("KMIP_TEST_PORT"));
    options.ca_file = getenv("KMIP_TEST_CA");
    options.certificate_file = getenv("KMIP_TEST_CERT");
    options.key_file = getenv("KMIP_TEST_KEY");
    options.timeout_ms = 10000;
    /* The server adds an attribute that is not as KMIP defines it, as Cosmian KMS does. */
    options.unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP;
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    must(kmip_connect(&options, &client, &error), error);
    return client;
}

/* Registers `object`, which it frees, with a name; revoked, if it is told. */
static void put(kmip_client *client, const char *name, kmip_item *object, bool revoked)
{
    kmip_error *error = NULL;
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_name(attributes, name, 0);
    kmip_register_request request = KMIP_REGISTER_REQUEST_INIT;
    must(kmip_register_request_set_object(&request, attributes, object, &error), error);
    kmip_register_response made = KMIP_REGISTER_RESPONSE_INIT;
    must(kmip_register(client, &request, &made, &error), error);
    if (revoked) {
        kmip_activate_request activate = KMIP_ACTIVATE_REQUEST_INIT;
        activate.unique_identifier = made.unique_identifier;
        kmip_activate_response activated = KMIP_ACTIVATE_RESPONSE_INIT;
        must(kmip_activate(client, &activate, &activated, &error), error);
        kmip_response_free(&activated);
        kmip_revoke_request revoke = KMIP_REVOKE_REQUEST_INIT;
        revoke.unique_identifier = made.unique_identifier;
        kmip_item *reason = kmip_item_revocation_reason(
            KMIP_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION, NULL);
        revoke.revocation_reason = reason;
        kmip_revoke_response done = KMIP_REVOKE_RESPONSE_INIT;
        must(kmip_revoke(client, &revoke, &done, &error), error);
        kmip_response_free(&done);
        kmip_item_free(reason);
    }
    kmip_response_free(&made);
    kmip_attributes_free(attributes);
    kmip_item_free(object);
}

static kmip_item *password(const char *value)
{
    return kmip_item_secret_data(KMIP_SECRET_DATA_TYPE_PASSWORD,
                                 kmip_item_key_block(KMIP_KEY_FORMAT_TYPE_OPAQUE,
                                                     (const uint8_t *)value, strlen(value), 0, 0));
}

static void show(kmip_client *client, const char *reference)
{
    char why[256];
    char *secret = config_secret(client, reference, why, sizeof why);
    printf("%s\n", secret != NULL ? secret : why);
    config_secret_free(secret);
}

int main(void)
{
    /* The second time, the State that the server gives is not one. */
    if (getenv("KMIP_TEST_GARBLED") != NULL) {
        kmip_client *client = connected();
        show(client, "name=good");
        kmip_client_free(client);
        return 0;
    }
    /* And another, it gives the first of several and says how many there are. */
    if (getenv("KMIP_TEST_FIRST_ALONE") != NULL) {
        kmip_client *client = connected();
        show(client, "name=two");
        kmip_client_free(client);
        return 0;
    }
    kmip_client *client = connected();
    static const uint8_t key[16] = {1};
    put(client, "good", password("contrase\xC3\xB1" "a"), false);
    put(client, "empty", password(""), false);
    put(client, "binary", password("hidden\xFF"), false);
    put(client, "two", password("hidden"), false);
    put(client, "two", password("hidden"), false);
    put(client, "revoked", password("hidden"), true);
    put(client, "key", kmip_item_symmetric_key(kmip_item_key_block(
                           KMIP_KEY_FORMAT_TYPE_RAW, key, sizeof key,
                           KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 128)), false);
    static const char *const names[] = {"good", "empty", "binary", "two", "none", "revoked", "key"};
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
        char reference[32];
        snprintf(reference, sizeof reference, "name=%s", names[i]);
        show(client, reference);
    }
    kmip_client_free(client);
    return 0;
}
