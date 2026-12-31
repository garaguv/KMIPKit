/*
 * The certificates of a server and their renewal from C, with the client of
 * the core's library and no guard: run by tests/c.rs against a server that is
 * a certificate authority, which counts what it received.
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

static int requests = 0;
static int refuse_from = -1;

static void hook(void *user, const uint8_t *message, size_t len, kmip_verdict *verdict)
{
    (void)user;
    (void)message;
    (void)len;
    if (refuse_from >= 0 && requests >= refuse_from) {
        kmip_verdict_refuse(verdict, "stopped by the program", NULL);
        return;
    }
    requests++;
}

/* The identifier of the certificate named `name`, for the caller to free. */
static char *found(kmip_client *client, const char *name)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_name(attributes, name, KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING);
    kmip_locate_request request = KMIP_LOCATE_REQUEST_INIT;
    request.attributes = attributes;
    kmip_locate_response response = KMIP_LOCATE_RESPONSE_INIT;
    CHECK(kmip_locate(client, &request, &response, NULL) == KMIP_STATUS_OK);
    char *id = NULL;
    CHECK(response.unique_identifiers.count == 1);
    if (response.unique_identifiers.count == 1) {
        const char *text = response.unique_identifiers.items[0].text;
        id = malloc(strlen(text) + 1);
        strcpy(id, text);
    }
    kmip_response_free(&response);
    kmip_attributes_free(attributes);
    return id;
}

static void listed(kmip_client *client)
{
    char *json = NULL;
    kmip_agility_error *why = NULL;
    kmip_error *error = NULL;
    CHECK(kmip_agility_certificates(client, 30 * 86400, NULL, &json, &why, &error)
          == KMIP_STATUS_OK);
    CHECK(strstr(json, "\"complete\":true") != NULL);
    CHECK(strstr(json, "\"subject\":\"CN=web.example.com, O=Example\"") != NULL);
    CHECK(strstr(json, "\"expiring\":true") != NULL);
    CHECK(strstr(json, "\"expiring\":false") != NULL);
    CHECK(strstr(json, "\"expiring\":null") != NULL);
    CHECK(strstr(json, "DNS:shop.example.com") != NULL);
    kmip_agility_string_free(json);

    kmip_agility_inventory_options one = KMIP_AGILITY_INVENTORY_OPTIONS_INIT;
    one.page_size = 1;
    CHECK(kmip_agility_certificates(client, UINT64_MAX, &one, &json, &why, &error)
          == KMIP_STATUS_OK);
    CHECK(strstr(json, "\"expiring\":false") == NULL);
    kmip_agility_string_free(json);

    refuse_from = requests;
    CHECK(kmip_agility_certificates(client, 0, NULL, &json, &why, &error) == KMIP_STATUS_REFUSED);
    refuse_from = -1;
    CHECK(json == NULL && why == NULL && error != NULL);
    kmip_error_free(error);
    CHECK(kmip_agility_certificates(client, 0, NULL, NULL, NULL, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
}

/* The keys without policies, and both in one CBOM. */
static void in_a_cbom(kmip_client *client)
{
    char *keys = NULL;
    char *certificates = NULL;
    char *cbom = NULL;
    kmip_agility_error *why = NULL;
    kmip_error *error = NULL;
    CHECK(kmip_agility_inventory_without_policies(client, 0, &keys, &why, &error)
          == KMIP_STATUS_OK);
    CHECK(strstr(keys, "\"web-key\"") != NULL);
    CHECK(strstr(keys, "made_under") == NULL && strstr(keys, "\"today\"") == NULL);
    CHECK(kmip_agility_certificates(client, 0, NULL, &certificates, &why, &error)
          == KMIP_STATUS_OK);
    CHECK(strstr(certificates, "\"key_algorithm\":\"EC\"") != NULL);
    CHECK(kmip_agility_inventory_cbom(keys, certificates, &cbom, &why) == KMIP_STATUS_OK);
    CHECK(strstr(cbom, "\"assetType\": \"certificate\"") != NULL);
    CHECK(strstr(cbom, "CN=web.example.com, O=Example") != NULL);
    CHECK(strstr(cbom, "kmipkit:made-under") == NULL);
    kmip_agility_string_free(cbom);

    /* Without them, as before. */
    CHECK(kmip_agility_inventory_export(keys, KMIP_AGILITY_EXPORT_CBOM, &cbom, &why)
          == KMIP_STATUS_OK);
    CHECK(strstr(cbom, "\"certificate\"") == NULL);
    kmip_agility_string_free(cbom);

    /* One in the place of the other. */
    cbom = NULL;
    CHECK(kmip_agility_inventory_cbom(certificates, keys, &cbom, &why)
          == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(cbom == NULL && why != NULL);
    kmip_agility_error_free(why);
    CHECK(kmip_agility_inventory_cbom(keys, NULL, &cbom, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_agility_string_free(certificates);
    kmip_agility_string_free(keys);

    CHECK(kmip_agility_inventory_without_policies(client, 0, NULL, NULL, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
}

static void renewed(kmip_client *client)
{
    kmip_agility_error *why = NULL;
    kmip_error *error = NULL;
    char *web = found(client, "web");
    kmip_agility_renewal renewal = KMIP_AGILITY_RENEWAL_INIT;
    renewal.certificate.text = web;
    kmip_agility_step step = KMIP_AGILITY_STEP_INIT;

    /* Stopped before anything was made: the error of the program. */
    refuse_from = requests + 2;
    CHECK(kmip_agility_renew_certificate(client, &renewal, &step, &why, &error)
          == KMIP_STATUS_REFUSED);
    CHECK(why == NULL && error != NULL);
    kmip_error_free(error);
    error = NULL;
    /* And after it: the new certificate, and a problem. Before it, the old one
     * and its key pair are read. */
    refuse_from = requests + 5;
    CHECK(kmip_agility_renew_certificate(client, &renewal, &step, &why, &error)
          == KMIP_STATUS_OK);
    refuse_from = -1;
    CHECK(step.unique_identifier.text != NULL && (step.problems & KMIP_AGILITY_PROBLEM_UNREAD) != 0);
    kmip_agility_step_free(&step);

    /* The same key, with an offset that has passed. */
    const uint32_t now = 0;
    renewal.offset = &now;
    CHECK(kmip_agility_renew_certificate(client, &renewal, &step, &why, &error)
          == KMIP_STATUS_OK);
    CHECK(step.problems == 0 && step.public_key.text != NULL);
    char *new_web = found(client, "web");
    CHECK(step.unique_identifier.text != NULL && strcmp(step.unique_identifier.text, new_web) == 0);
    CHECK(strstr(step.json, "\"problems\":[]") != NULL);
    kmip_agility_step_free(&step);

    /* A new key, and attributes of the program: another subject, which is
     * told and does not take the name. */
    kmip_attributes *common = kmip_attributes_new();
    kmip_attributes_add_enumeration(common, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_EC);
    kmip_attributes_add_integer(common, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_create_key_pair_request pair = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
    pair.common_attributes = common;
    kmip_create_key_pair_response keys = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
    CHECK(kmip_create_key_pair(client, &pair, &keys, NULL) == KMIP_STATUS_OK);
    kmip_item *structure = kmip_item_structure(KMIP_TAG_ATTRIBUTES);
    kmip_item_add(structure, kmip_item_text(KMIP_TAG_CERTIFICATE_SUBJECT_CN, "other.example.com"));
    kmip_buffer encoded = KMIP_BUFFER_INIT;
    CHECK(kmip_item_encode(structure, KMIP_ENCODING_TTLV, NULL, &encoded, NULL) == KMIP_STATUS_OK);
    renewal = (kmip_agility_renewal)KMIP_AGILITY_RENEWAL_INIT;
    renewal.certificate.text = new_web;
    renewal.public_key = keys.public_key_unique_identifier;
    renewal.attributes = (kmip_bytes){encoded.data, encoded.len};
    CHECK(kmip_agility_renew_certificate(client, &renewal, &step, &why, &error)
          == KMIP_STATUS_OK);
    CHECK((step.problems & KMIP_AGILITY_PROBLEM_NOT_AS_REPLACED) != 0);
    CHECK(strstr(step.json, "\"kind\":\"not as replaced\"") != NULL);
    char *waiting = found(client, "web" KMIP_AGILITY_RENEWING_SUFFIX);
    CHECK(strcmp(step.unique_identifier.text, waiting) == 0);
    free(waiting);
    kmip_agility_step_free(&step);
    kmip_buffer_free(&encoded);
    kmip_item_free(structure);
    kmip_response_free(&keys);
    kmip_attributes_free(common);

    /* What the caller got wrong. */
    CHECK(kmip_agility_renew_certificate(client, NULL, &step, NULL, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    renewal = (kmip_agility_renewal)KMIP_AGILITY_RENEWAL_INIT;
    CHECK(kmip_agility_renew_certificate(client, &renewal, &step, NULL, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    static const uint8_t junk[] = {1, 2, 3};
    renewal.certificate.text = new_web;
    renewal.attributes = (kmip_bytes){junk, sizeof junk};
    CHECK(kmip_agility_renew_certificate(client, &renewal, &step, NULL, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    renewal.attributes = (kmip_bytes){NULL, 0};
    renewal.certificate_request = (kmip_bytes){junk, sizeof junk};
    CHECK(kmip_agility_renew_certificate(client, &renewal, &step, &why, &error)
          == KMIP_STATUS_REFUSED);
    CHECK(error == NULL && strstr(kmip_agility_error_message(why), "PKCS#10") != NULL);
    kmip_agility_error_free(why);
    why = NULL;

    /* A replacement that is out of use: it does not go on with it. */
    kmip_item *reason =
        kmip_item_revocation_reason(KMIP_REVOCATION_REASON_CODE_SUPERSEDED, NULL);
    kmip_revoke_request revoke = KMIP_REVOKE_REQUEST_INIT;
    revoke.unique_identifier.text = new_web;
    revoke.revocation_reason = reason;
    kmip_revoke_response revoked = KMIP_REVOKE_RESPONSE_INIT;
    CHECK(kmip_revoke(client, &revoke, &revoked, NULL) == KMIP_STATUS_OK);
    kmip_response_free(&revoked);
    kmip_item_free(reason);
    renewal = (kmip_agility_renewal)KMIP_AGILITY_RENEWAL_INIT;
    renewal.certificate.text = web;
    CHECK(kmip_agility_renew_certificate(client, &renewal, &step, &why, &error)
          == KMIP_STATUS_REFUSED);
    CHECK(error == NULL
          && strstr(kmip_agility_error_message(why), "Replacement Object Link") != NULL);
    kmip_agility_error_free(why);
    free(web);
    free(new_web);
}

int main(void)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = (uint16_t)atoi(getenv("KMIP_TEST_PORT"));
    options.ca_file = getenv("KMIP_TEST_CA");
    options.certificate_file = getenv("KMIP_TEST_CERT");
    options.key_file = getenv("KMIP_TEST_KEY");
    options.request_hook = hook;
    kmip_client *client = NULL;
    if (kmip_connect(&options, &client, NULL) != KMIP_STATUS_OK) {
        fprintf(stderr, "cannot connect\n");
        return 1;
    }
    requests = 0; /* those of the connection itself */
    listed(client);
    in_a_cbom(client);
    renewed(client);
    kmip_client_free(client);
    if (failures != 0) {
        fprintf(stderr, "%d checks failed\n", failures);
        return 1;
    }
    printf("%d requests\n", requests);
    return 0;
}
