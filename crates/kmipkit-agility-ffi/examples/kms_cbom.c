/*
 * What is in the KMS, without any policy: a CycloneDX 1.6 CBOM of its keys and
 * its certificates on standard output. It changes nothing. The server is named
 * as for every example (common.h).
 *
 *     make -C crates/kmipkit-agility-ffi/examples
 *     crates/kmipkit-agility-ffi/examples/kms_cbom > cbom.json
 */

#include "common.h"

#include "kmipkit_agility.h"

/* [cbom] */
static kmip_status cbom(kmip_client *client, kmip_agility_error **refused, kmip_error **error)
{
    char *keys = NULL;
    char *certificates = NULL;
    char *written = NULL;
    kmip_status status =
        kmip_agility_inventory_without_policies(client, 0, &keys, refused, error);
    if (status == KMIP_STATUS_OK) {
        /* The time is for "expiring", which a CBOM does not say. */
        status = kmip_agility_certificates(client, 0, NULL, &certificates, refused, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_inventory_cbom(keys, certificates, &written, refused);
    }
    if (status == KMIP_STATUS_OK) {
        /* What could not be read is there, in a property "kmipkit:error". */
        puts(written);
    }
    kmip_agility_string_free(written);
    kmip_agility_string_free(certificates);
    kmip_agility_string_free(keys);
    return status;
}
/* [/cbom] */

int main(void)
{
    kmip_options options = common_options();
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    kmip_agility_error *refused = NULL;
    kmip_status status = kmip_connect(&options, &client, &error);
    if (status == KMIP_STATUS_OK) {
        status = cbom(client, &refused, &error);
    }
    kmip_client_free(client);
    if (refused != NULL) {
        fprintf(stderr, "error: %s\n", kmip_agility_error_message(refused));
        kmip_agility_error_free(refused);
        return EXIT_FAILURE;
    }
    return status == KMIP_STATUS_OK ? EXIT_SUCCESS : common_report(status, error);
}
