/*
 * The certificates of the server that end within 30 days and, if one is
 * named, its renewal for the same key pair. Without an argument it changes
 * nothing. No policy is needed. The server is named as for every example
 * (common.h).
 *
 *     make -C crates/kmipkit-agility-ffi/examples
 *     crates/kmipkit-agility-ffi/examples/certificate_expiry [IDENTIFIER]
 */

#include "common.h"

#include "kmipkit_agility.h"

/* [expiring] */
/* Prints the certificates, those that expire marked in the JSON. */
static kmip_status expiring(kmip_client *client, kmip_agility_error **refused, kmip_error **error)
{
    const uint64_t within = 30 * 86400;
    char *json = NULL;
    kmip_status status = kmip_agility_certificates(client, within, NULL, &json, refused, error);
    if (status == KMIP_STATUS_OK) {
        /* "expiring":true, or null: not known, which is not a no. */
        puts(json);
    }
    kmip_agility_string_free(json);
    return status;
}
/* [/expiring] */

/* [renew] */
static kmip_status renew(kmip_client *client, const char *id, kmip_agility_error **refused,
                         kmip_error **error)
{
    kmip_agility_renewal renewal = KMIP_AGILITY_RENEWAL_INIT;
    renewal.certificate.text = id;
    /* Of a new key: renewal.public_key, or renewal.certificate_request. */
    kmip_agility_step renewed = KMIP_AGILITY_STEP_INIT;
    kmip_status status =
        kmip_agility_renew_certificate(client, &renewal, &renewed, refused, error);
    if (status == KMIP_STATUS_OK) {
        printf("renewed, with problems: %s\n", renewed.problems != 0 ? "yes" : "no");
        /* The new one, the old one and the problems: look at them before
         * you install it. The old one is still Active in the server. */
        puts(renewed.json);
    }
    kmip_agility_step_free(&renewed);
    return status;
}
/* [/renew] */

int main(int argc, char **argv)
{
    kmip_options options = common_options();
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    kmip_agility_error *refused = NULL;
    kmip_status status = kmip_connect(&options, &client, &error);
    if (status == KMIP_STATUS_OK) {
        status = argc > 1 ? renew(client, argv[1], &refused, &error)
                          : expiring(client, &refused, &error);
    }
    kmip_client_free(client);
    if (refused != NULL) {
        fprintf(stderr, "error: %s\n", kmip_agility_error_message(refused));
        kmip_agility_error_free(refused);
        return EXIT_FAILURE;
    }
    return status == KMIP_STATUS_OK ? EXIT_SUCCESS : common_report(status, error);
}
