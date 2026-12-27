/*
 * Connect to a KMIP server with mutual TLS and ask it what it can do.
 *
 * This is the first thing to run against a new server: if it works, the
 * certificates are right, and it prints which KMIP versions and operations
 * the server offers.
 *
 *   KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \
 *       ./connect
 */

#include "common.h"

/* Writes the names of the values of a list, separated by commas. */
static void print_values(const char *what, uint32_t tag, kmip_u32_list values)
{
    printf("%s: ", what);
    for (size_t i = 0; i < values.count; i++) {
        printf("%s%s", i > 0 ? ", " : "", common_value_name(tag, values.items[i]));
    }
    printf("\n");
}

static kmip_status example(kmip_error **error)
{
    const char *host = getenv("KMIP_HOST");
    if (host == NULL) {
        host = "localhost";
    }

    /*
     * Every structure the program fills starts from its _INIT macro; what
     * is left at zero or null is the default of the library.
     */
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = host;

    /*
     * Mutual TLS: the client checks the server's certificate against an
     * authority, and proves who it is with a certificate of its own. Most
     * KMIP servers identify the user by that certificate.
     */
    options.ca_file = getenv("KMIP_CA"); /* if null, the authorities of the system */
    if (getenv("KMIP_CERT") != NULL && getenv("KMIP_KEY") != NULL) {
        options.certificate_file = getenv("KMIP_CERT");
        options.key_file = getenv("KMIP_KEY");
    }

    /*
     * TTLV over TLS on port 5696 is what every KMIP server offers. Others:
     *   options.port = 9998; options.https = true;     messages in HTTPS requests
     *   options.encoding = KMIP_ENCODING_JSON;         JSON instead of TTLV
     *   options.version = KMIP_VERSION_2_1;            do not ask, speak this version
     *   options.username, options.password             a user name and password too
     *   options.groups = "X25519MLKEM768:x25519";      a post-quantum key exchange first
     */
    if (getenv("KMIP_PORT") != NULL) {
        options.port = (uint16_t)strtoul(getenv("KMIP_PORT"), NULL, 10);
    }

    /* Connecting agrees on a KMIP version both ends speak. */
    kmip_client *client = NULL;
    kmip_status status = kmip_connect(&options, &client, error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    /* A version is one number: the major in the high byte, the minor in the low. */
    uint32_t version = kmip_client_version(client);
    printf("connected to %s, speaking KMIP %u.%u\n", host, (unsigned)(version >> 8),
           (unsigned)(version & 0xFF));
    /*
     * What TLS agreed on: the group is a post-quantum one (X25519MLKEM768)
     * when both ends have OpenSSL 3.5 or something like it. Each is text to
     * free; null if there is none.
     */
    char *tls = kmip_client_copy_tls_detail(client, KMIP_TLS_DETAIL_VERSION);
    char *suite = kmip_client_copy_tls_detail(client, KMIP_TLS_DETAIL_CIPHER_SUITE);
    char *group = kmip_client_copy_tls_detail(client, KMIP_TLS_DETAIL_GROUP);
    printf("TLS: %s, %s, group %s\n", tls ? tls : "?", suite ? suite : "?",
           group ? group : "none");
    kmip_string_free(tls);
    kmip_string_free(suite);
    kmip_string_free(group);

    /*
     * A response is a structure the library fills. What its fields point to
     * lives until kmip_response_free; starting from its _INIT macro, freeing
     * it is right whether the call worked or not.
     */
    kmip_discover_versions_request discover = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
    kmip_discover_versions_response versions = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    status = kmip_discover_versions(client, &discover, &versions, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    printf("the server speaks KMIP ");
    for (size_t i = 0; i < versions.protocol_versions.count; i++) {
        /* A Protocol Version is an item, read as one number: 2.1 is 0x0201. */
        uint32_t version = 0;
        if (kmip_item_get_protocol_version(versions.protocol_versions.items[i], &version)) {
            printf("%s%s", i > 0 ? ", " : "", kmip_version_name(version));
        }
    }
    printf("\n");

    const uint32_t functions[] = {
        KMIP_QUERY_FUNCTION_QUERY_SERVER_INFORMATION,
        KMIP_QUERY_FUNCTION_QUERY_OPERATIONS,
        KMIP_QUERY_FUNCTION_QUERY_OBJECTS,
    };
    kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
    query.query_functions.items = functions;
    query.query_functions.count = sizeof functions / sizeof functions[0];
    status = kmip_query(client, &query, &answer, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    if (answer.vendor_identification != NULL) {
        printf("vendor: %s\n", answer.vendor_identification);
    }
    print_values("operations", KMIP_TAG_OPERATION, answer.operations);
    print_values("object types", KMIP_TAG_OBJECT_TYPE, answer.object_types);

done:
    kmip_response_free(&answer);
    kmip_response_free(&versions);
    kmip_client_free(client);
    return status;
}

int main(void)
{
    kmip_error *error = NULL;
    kmip_status status = example(&error);
    return status == KMIP_STATUS_OK ? EXIT_SUCCESS : common_report(status, error);
}
