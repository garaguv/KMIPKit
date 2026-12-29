/*
 * Talk to two servers that need different things, with the same code.
 *
 * Each server gets its own kmip_options; one of them a server profile, the
 * settings the library keeps for a product at a version (masks written as
 * numbers, enumeration values in hexadecimal... for Cosmian KMS 5.30.0).
 * The code that uses them never asks which server it talks to. One request
 * then says something of its own, before what its connection says. Each
 * server is also asked which product it is, and which profile there is for
 * it: only a suggestion, which the program prints.
 *
 *   KMIP_PROFILE_PORT=9998 KMIP_PROFILE_HTTPS=1 KMIP_PROFILE="Cosmian KMS 5.30.0" \
 *       ./profiles
 *
 * The first server is the one KMIP_HOST, KMIP_PORT... name, taken as one
 * that follows KMIP. The second is on the same host, at KMIP_PROFILE_PORT
 * (the same port if not set; with KMIP_PROFILE_HTTPS set, in HTTPS and
 * JSON), with the profile KMIP_PROFILE names: the product and its version
 * (Cosmian KMS 5.30.0 if not set). KMIP_PROFILE_FILE is a profile to load
 * first (docs/profiles/format.md), which KMIP_PROFILE can then name.
 */

#include "common.h"

/*
 * The profile KMIP_PROFILE names. A profile the library does not have, or
 * a version it was not prepared for, is an error here, before anything is
 * sent: its message names the versions the library knows. The profile
 * lives as long as the program.
 */
static kmip_status find_profile(const kmip_profile **profile, kmip_error **error)
{
    /* A profile the library does not have, from a file. */
    const char *file = common_variable("KMIP_PROFILE_FILE");
    if (file != NULL) {
        kmip_status status = kmip_profile_load_file(file, NULL, NULL, error);
        if (status != KMIP_STATUS_OK) {
            return status;
        }
    }
    const char *named = common_variable("KMIP_PROFILE");
    char product[128];
    snprintf(product, sizeof product, "%s", named != NULL ? named : "Cosmian KMS 5.30.0");
    /* The version is the last word. */
    char *space = strrchr(product, ' ');
    const char *version = "";
    if (space != NULL) {
        *space = '\0';
        version = space + 1;
    }
    return kmip_profile_find(product, version, profile, error);
}

/* The same work, whatever the server: create a key, read it back, destroy it. */
static kmip_status use(kmip_client *client, kmip_error **error)
{
    char name[64];
    common_unique_name(name, sizeof name, "profiles");
    kmip_id key = {0};
    kmip_status status = common_create_aes_key(
        client, name, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT | KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT,
        &key, error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }

    /*
     * One request may say more than its connection: this one keeps apart
     * the attributes of the answer it cannot read, instead of failing
     * (KMIP_UNREADABLE_ATTRIBUTES_KEEP), whatever the server's profile says.
     */
    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier = key;
    get.key_format_type = KMIP_KEY_FORMAT_TYPE_RAW;
    kmip_call call = KMIP_CALL_INIT;
    call.unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    status = kmip_send_with(client, KMIP_OPERATION_GET, &get, &call, &got, error);
    if (status == KMIP_STATUS_OK) {
        kmip_buffer bytes = KMIP_BUFFER_INIT;
        status = kmip_object_key_bytes(got.object, kmip_client_version(client), &bytes, error);
        if (status == KMIP_STATUS_OK) {
            printf("  created a key of %zu bits and read it back\n", 8 * bytes.len);
        }
        kmip_buffer_free(&bytes);
        kmip_response_free(&got);
    }
    common_retire(client, key);
    common_free_id(key);
    return status;
}

int main(void)
{
    kmip_error *error = NULL;
    const kmip_profile *profile = NULL;
    kmip_status status = find_profile(&profile, &error);
    if (status != KMIP_STATUS_OK) {
        return common_report(status, error);
    }

    /* Each server, by what the program calls it, with its options. */
    kmip_options standard = common_standard_options();
    kmip_options profiled = common_standard_options();
    profiled.profile_product = kmip_profile_product(profile);
    profiled.profile_version = kmip_profile_version(profile);
    const char *port = common_variable("KMIP_PROFILE_PORT");
    if (port != NULL) {
        char *end = NULL;
        unsigned long number = strtoul(port, &end, 10);
        if (*end != '\0' || number == 0 || number > 65535) {
            fprintf(stderr, "KMIP_PROFILE_PORT is not a port number: %s\n", port);
            return EXIT_FAILURE;
        }
        profiled.port = (uint16_t)number;
    }
    if (common_variable("KMIP_PROFILE_HTTPS") != NULL) {
        profiled.https = true;
        profiled.encoding = KMIP_ENCODING_JSON;
    }
    char profiled_name[160];
    snprintf(profiled_name, sizeof profiled_name, "%s %s", kmip_profile_product(profile),
             kmip_profile_version(profile));
    struct {
        const char *name;
        const kmip_options *options;
    } servers[] = {{"the standard", &standard}, {profiled_name, &profiled}};

    for (size_t i = 0; i < sizeof servers / sizeof servers[0]; i++) {
        printf("%s:\n", servers[i].name);
        kmip_client *client = NULL;
        status = kmip_connect(servers[i].options, &client, &error);
        /* What the server says it is, and its profile: the program decides
         * whether to use it. */
        kmip_detected *detected = NULL;
        if (status == KMIP_STATUS_OK) {
            status = kmip_profile_detect(client, &detected, &error);
        }
        if (status == KMIP_STATUS_OK) {
            printf("  %s\n", kmip_detected_text(detected));
            kmip_detected_free(detected);
            status = use(client, &error);
        }
        kmip_client_free(client);
        if (status != KMIP_STATUS_OK) {
            return common_report(status, error);
        }
    }
    return EXIT_SUCCESS;
}
