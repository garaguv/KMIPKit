/*
 * What a server of KMIP 3.0 that names every object by a Reference gives comes
 * back as one: run by tests/c.rs.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kmipkit_agility.h"

static int failures = 0;

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__,  \
                    #condition);                                              \
            failures++;                                                       \
        }                                                                     \
    } while (0)

static const char *POLICY =
    "format: 1\n"
    "name: payments\n"
    "recipes:\n"
    "  dek:\n"
    "    object_type: Symmetric Key\n"
    "    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}\n"
    "  signing:\n"
    "    object_type: Key Pair\n"
    "    attributes: {Cryptographic Algorithm: ECDSA, Cryptographic Length: 256}\n";

static void activate(kmip_client *client, const char *id, uint32_t kind)
{
    kmip_activate_request request = KMIP_ACTIVATE_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.unique_identifier.kind = kind;
    kmip_activate_response response = KMIP_ACTIVATE_RESPONSE_INIT;
    CHECK(kmip_activate(client, &request, &response, NULL) == KMIP_STATUS_OK);
    kmip_response_free(&response);
}

int main(void)
{
    kmip_agility_policy *policy = NULL;
    kmip_agility_guard *guard = NULL;
    CHECK(kmip_agility_policy_from_yaml(POLICY, &policy, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_guard_new(policy, KMIP_AGILITY_MODE_ENFORCE, &guard, NULL)
          == KMIP_STATUS_OK);
    kmip_agility_policy_free(policy);
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = (uint16_t)atoi(getenv("KMIP_TEST_PORT"));
    options.ca_file = getenv("KMIP_TEST_CA");
    options.certificate_file = getenv("KMIP_TEST_CERT");
    options.key_file = getenv("KMIP_TEST_KEY");
    kmip_client *client = NULL;
    if (kmip_connect(&options, &client, NULL) != KMIP_STATUS_OK) {
        fprintf(stderr, "cannot connect\n");
        return 1;
    }
    CHECK(kmip_client_version(client) == KMIP_VERSION_3_0);

    kmip_agility_created made = {0};
    CHECK(kmip_agility_create_key(client, guard, "signing", "k", &made, NULL, NULL)
          == KMIP_STATUS_OK);
    CHECK(made.identifier_kind == KMIP_ID_REFERENCE);
    CHECK(made.public_key_kind == KMIP_ID_REFERENCE);
    activate(client, made.unique_identifier, made.identifier_kind);
    activate(client, made.public_key, made.public_key_kind);

    char *key = NULL;
    uint32_t kind = KMIP_ID_TEXT;
    CHECK(kmip_agility_key(client, guard, "k", &key, &kind, NULL, NULL) == KMIP_STATUS_OK);
    CHECK(kind == KMIP_ID_REFERENCE);
    CHECK(key != NULL && strcmp(key, made.unique_identifier) == 0);
    kmip_agility_string_free(key);
    kmip_agility_created_free(&made);
    CHECK(made.unique_identifier == NULL && made.identifier_kind == KMIP_ID_TEXT);

    /* The pair: its public key is found by a link. */
    kmip_agility_step pair = KMIP_AGILITY_STEP_INIT;
    CHECK(kmip_agility_rotate(client, guard, "signing", "k", NULL, &pair, NULL, NULL)
          == KMIP_STATUS_OK);
    CHECK(kmip_agility_step_identifier_kind(&pair) == KMIP_ID_REFERENCE);
    CHECK(kmip_agility_step_public_key_kind(&pair) == KMIP_ID_REFERENCE);
    CHECK(pair.json != NULL && strstr(pair.json, "\"problems\":[]") != NULL);
    kmip_agility_step_free(&pair);

    CHECK(kmip_agility_create_key(client, guard, "dek", "d", &made, NULL, NULL)
          == KMIP_STATUS_OK);
    CHECK(made.identifier_kind == KMIP_ID_REFERENCE && made.public_key == NULL);
    activate(client, made.unique_identifier, made.identifier_kind);
    kmip_agility_created_free(&made);

    kmip_agility_step rotated = KMIP_AGILITY_STEP_INIT;
    CHECK(kmip_agility_rotate(client, guard, "dek", "d", NULL, &rotated, NULL, NULL)
          == KMIP_STATUS_OK);
    CHECK(kmip_agility_step_identifier_kind(&rotated) == KMIP_ID_REFERENCE);
    CHECK(rotated.json != NULL && strstr(rotated.json, "\"unique_identifier_kind\":1") != NULL);
    kmip_agility_step_free(&rotated);
    CHECK(kmip_agility_step_public_key_kind(&rotated) == KMIP_ID_TEXT);
    CHECK(kmip_agility_step_public_key_kind(NULL) == KMIP_ID_TEXT);
    CHECK(kmip_agility_error_named_kind(NULL) == KMIP_ID_TEXT);
    CHECK(kmip_agility_error_replaced_kind(NULL, 0) == KMIP_ID_TEXT);
    CHECK(kmip_agility_error_waiting_kind(NULL, 0) == KMIP_ID_TEXT);

    kmip_client_free(client);
    kmip_agility_guard_free(guard);
    if (failures == 0) {
        printf("references: ok\n");
    }
    return failures != 0;
}
