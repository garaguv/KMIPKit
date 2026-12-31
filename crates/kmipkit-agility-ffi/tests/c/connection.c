/*
 * Every setting of the connection of a store, which this library reads with code
 * of its own from the options of the other: the lines of the case
 * agility_settings_of_a_connection of tests/common/cases.txt. tests/c.rs starts
 * two servers for each line, whose ports KMIP_TEST_WATCH has in their order: one
 * for the store, and one for kmip_connect, which has to do the same with the
 * same options. This prints what came of each, a line for each line, and
 * tests/c.rs asks the servers what they saw.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../../kmipkit-ffi/tests/c/cases.h"
#include "kmipkit_agility.h"

/* The settings of a line, and what they point to. */
struct given {
    kmip_options options;
    const char *ca_files[1];
    const char *crl_files[1];
    uint32_t versions[1];
    kmip_vendor vendors[1];
    kmip_retry retry;
    kmip_header_fields fields;
    bool capable;
    uint32_t types[1];
    kmip_buffer credentials;
    kmip_item *credential;
    const kmip_item *items[1];
};

static void stop(const char *what)
{
    fprintf(stderr, "%s\n", what);
    exit(1);
}

/* The file `name` of the test server; none if it is `-`. A line has no more than
 * eight. */
static char *path(const char *name)
{
    if (strcmp(name, "-") == 0) {
        return NULL;
    }
    static char kept[8][FIELD];
    static int next = 0;
    char *whole = kept[next++ % 8];
    snprintf(whole, FIELD, "%s/%s", getenv("KMIP_TEST_FILES"), name);
    return whole;
}

static kmip_bytes contents(const char *name)
{
    static uint8_t kept[4][8192];
    static int next = 0;
    uint8_t *place = kept[next++ % 4];
    FILE *opened = fopen(path(name), "rb");
    if (opened == NULL) {
        stop(name);
    }
    kmip_bytes read = {place, fread(place, 1, sizeof kept[0], opened)};
    fclose(opened);
    return read;
}

static const char passphrase[] = "kmipkit test passphrase";

static void device(struct given *given, const char *serial)
{
    kmip_credential_device device = KMIP_CREDENTIAL_DEVICE_INIT;
    device.device_serial_number = serial;
    if (kmip_credential_device_to_item(&device, &given->credential, NULL) != KMIP_STATUS_OK) {
        stop("no credential");
    }
    given->items[0] = given->credential;
    kmip_item *all = kmip_item_structure(KMIP_TAG_AUTHENTICATION);
    if (!kmip_item_add(all, kmip_item_clone(given->credential))
        || kmip_item_encode(all, KMIP_ENCODING_TTLV, NULL, &given->credentials, NULL)
               != KMIP_STATUS_OK) {
        stop("no authentication");
    }
    kmip_item_free(all);
}

static void set(struct given *given, const char *name, char *value)
{
    kmip_options *options = &given->options;
    kmip_header_fields *fields = &given->fields;
#define IS(text) (strcmp(name, text) == 0)
    if (IS("host")) {
        options->host = value;
    } else if (IS("ca_file")) {
        options->ca_file = path(value);
    } else if (IS("ca_files")) {
        given->ca_files[0] = path(value);
        options->ca_files.items = given->ca_files;
        options->ca_files.count = 1;
    } else if (IS("ca_pem")) {
        options->ca_pem = contents(value);
    } else if (IS("certificate_file")) {
        options->certificate_file = path(value);
    } else if (IS("key_file")) {
        options->key_file = path(value);
    } else if (IS("certificate_pem")) {
        options->certificate_pem = contents(value);
    } else if (IS("key_pem")) {
        options->key_pem = contents(value);
    } else if (IS("pkcs12")) {
        options->pkcs12 = contents(value);
    } else if (IS("pkcs12_password")) {
        options->pkcs12_password = passphrase;
    } else if (IS("key_passphrase")) {
        options->key_passphrase = passphrase;
    } else if (IS("server_name")) {
        options->server_name = value;
    } else if (IS("insecure_skip_verification")) {
        options->insecure_skip_verification = true;
    } else if (IS("require_subject_alt_name")) {
        options->require_subject_alt_name = true;
    } else if (IS("cipher_list")) {
        options->cipher_list = value;
    } else if (IS("cipher_suites")) {
        options->cipher_suites = value;
    } else if (IS("groups")) {
        options->groups = value;
    } else if (IS("signature_algorithms")) {
        options->signature_algorithms = value;
    } else if (IS("minimum_tls_version")) {
        options->minimum_tls_version = KMIP_TLS_1_3;
    } else if (IS("maximum_tls_version")) {
        options->maximum_tls_version = KMIP_TLS_1_2;
    } else if (IS("crl_file")) {
        options->crl_file = path(value);
    } else if (IS("crl_files")) {
        given->crl_files[0] = path(value);
        options->crl_files.items = given->crl_files;
        options->crl_files.count = 1;
    } else if (IS("crl_pem")) {
        options->crl_pem = contents(value);
    } else if (IS("disable_tls_session_reuse")) {
        options->disable_tls_session_reuse = true;
    } else if (IS("connection")) {
        options->connection = KMIP_CONNECTION_PER_REQUEST;
    } else if (IS("https")) {
        options->https = true;
    } else if (IS("https_path")) {
        options->https_path = value;
    } else if (IS("encoding")) {
        options->encoding = strcmp(value, "json") == 0 ? KMIP_ENCODING_JSON : KMIP_ENCODING_XML;
    } else if (IS("version")) {
        options->version = KMIP_VERSION_2_0;
    } else if (IS("versions")) {
        given->versions[0] = KMIP_VERSION_2_0;
        options->versions.items = given->versions;
        options->versions.count = 1;
    } else if (IS("timeout_ms")) {
        options->timeout_ms = atoi(value);
    } else if (IS("connect_timeout_ms")) {
        options->connect_timeout_ms = atoi(value);
    } else if (IS("exchange_timeout_ms")) {
        options->exchange_timeout_ms = atoi(value);
    } else if (IS("max_message_size")) {
        options->max_message_size = (size_t)atoi(value);
    } else if (IS("max_depth")) {
        options->max_depth = (size_t)atoi(value);
    } else if (IS("max_message_items")) {
        options->max_message_items = (size_t)atoi(value);
    } else if (IS("username")) {
        options->username = value;
    } else if (IS("password")) {
        options->password = value;
    } else if (IS("credentials")) {
        device(given, value);
    } else if (IS("retry") || IS("connect_retry")) {
        given->retry.attempts = (uint32_t)strtoul(value, &value, 10);
        given->retry.delay_ms = strtoul(value + 1, &value, 10);
        given->retry.backoff = (uint32_t)strtoul(value + 1, &value, 10);
        given->retry.max_delay_ms = strtoul(value + 1, &value, 10);
        *(IS("retry") ? &options->retry : &options->connect_retry) = &given->retry;
    } else if (IS("negotiation")) {
        options->negotiation = KMIP_NEGOTIATION_ONLY_REFUSALS;
    } else if (IS("text_reading")) {
        options->text_reading = KMIP_TEXT_READING_STRICT;
    } else if (IS("vendors")) {
        given->vendors[0].product = "Cosmian KMS";
        options->vendors.items = given->vendors;
        options->vendors.count = 1;
    } else if (IS("unreadable_attributes")) {
        options->unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP;
    } else if (IS("identifier_check")) {
        options->identifier_check = KMIP_IDENTIFIER_CHECK_OFF;
    } else if (IS("profile")) {
        options->profile_product = "Cosmian KMS";
        options->profile_version = value;
    } else if (IS("tag_names")) {
        options->tag_names = KMIP_TAG_NAMES_HEXADECIMAL;
    } else if (IS("enumeration_names")) {
        options->enumeration_names = KMIP_ENUMERATION_NAMES_HEXADECIMAL;
    } else if (IS("json_numbers")) {
        options->json_numbers = KMIP_JSON_NUMBERS_HEXADECIMAL;
    } else if (IS("json_date_times")) {
        options->json_date_times = KMIP_JSON_DATE_TIMES_HEXADECIMAL;
    } else if (IS("structure_types")) {
        options->structure_types = KMIP_STRUCTURE_TYPES_WRITTEN;
    } else if (IS("xml_namespace")) {
        options->xml_namespace = KMIP_XML_NAMESPACE_WRITTEN;
    } else {
        options->header_fields = fields;
        if (IS("maximum_response_size")) {
            fields->maximum_response_size = atoi(value);
        } else if (IS("attestation_capable")) {
            given->capable = true;
            fields->attestation_capable = &given->capable;
        } else if (IS("attestation_type")) {
            given->types[0] = (uint32_t)atoi(value);
            fields->attestation_types.items = given->types;
            fields->attestation_types.count = 1;
        } else if (IS("server_correlation_value")) {
            fields->server_correlation_value = value;
        } else if (IS("time_stamp")) {
            fields->time_stamp
                = strcmp(value, "now") == 0 ? KMIP_TIME_STAMP_NOW : KMIP_TIME_STAMP_AT;
            fields->time_stamp_at = atoi(value);
        } else {
            stop(name);
        }
    }
#undef IS
}

/* Whether a store with those settings has its policy. */
static bool from_a_store(const struct given *given, bool central)
{
    kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
    connection.options = &given->options;
    connection.credentials.data = given->credentials.data;
    connection.credentials.len = given->credentials.len;
    const char *names[] = {"orders"};
    kmip_agility_source *source = NULL;
    kmip_status status = central ? kmip_agility_source_central(&connection, &source, NULL)
                                 : kmip_agility_source_kmip(&connection, names, 1, &source, NULL);
    if (status != KMIP_STATUS_OK) {
        stop("the source is refused");
    }
    kmip_agility_store_options options = KMIP_AGILITY_STORE_OPTIONS_INIT;
    options.when_unavailable = KMIP_AGILITY_UNAVAILABLE_REFUSE;
    kmip_agility_store *store = NULL;
    if (kmip_agility_store_new(source, &options, &store, NULL) != KMIP_STATUS_OK) {
        stop("no store");
    }
    kmip_agility_guard *guard = NULL;
    status = kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, NULL);
    kmip_agility_guard_free(guard);
    kmip_agility_store_free(store);
    return status == KMIP_STATUS_OK;
}

/* Whether a client with those settings has it. */
static bool from_a_client(struct given *given)
{
    if (given->credential != NULL) {
        given->options.credentials.items = given->items;
        given->options.credentials.count = 1;
    }
    kmip_client *client = NULL;
    if (kmip_connect(&given->options, &client, NULL) != KMIP_STATUS_OK) {
        return false;
    }
    kmip_locate_request locate = KMIP_LOCATE_REQUEST_INIT;
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    bool had = kmip_locate(client, &locate, &found, NULL) == KMIP_STATUS_OK;
    if (had) {
        kmip_get_request get = KMIP_GET_REQUEST_INIT;
        get.unique_identifier = found.unique_identifiers.items[0];
        kmip_get_response object = KMIP_GET_RESPONSE_INIT;
        had = kmip_get(client, &get, &object, NULL) == KMIP_STATUS_OK;
        kmip_response_free(&object);
    }
    kmip_response_free(&found);
    kmip_client_free(client);
    return had;
}

static void line(const row *row)
{
    static char *ports = NULL;
    if (ports == NULL) {
        ports = getenv("KMIP_TEST_WATCH");
    }
    struct given given;
    memset(&given, 0, sizeof given);
    given.options = (kmip_options)KMIP_OPTIONS_INIT;
    given.retry = (kmip_retry)KMIP_RETRY_INIT;
    given.vendors[0] = (kmip_vendor)KMIP_VENDOR_INIT;
    given.credentials = (kmip_buffer)KMIP_BUFFER_INIT;
    given.fields = (kmip_header_fields)KMIP_HEADER_FIELDS_INIT;
    given.options.host = "localhost";
    given.options.ca_file = path("ca.pem");
    given.options.certificate_file = path("client.pem");
    given.options.key_file = path("client.key");
    char settings[FIELD];
    snprintf(settings, sizeof settings, "%s", row->field[0]);
    for (char *next = settings; next != NULL;) {
        char *name = next, *value = strchr(name, '=');
        next = strchr(name, ',');
        if (next != NULL) {
            *next++ = '\0';
        }
        *value++ = '\0';
        set(&given, name, value);
    }
    bool central = strcmp(row->field[1], "given") == 0;
    given.options.port = (uint16_t)strtoul(ports, &ports, 10);
    const char *store = from_a_store(&given, central) ? "taken" : "refused";
    given.options.port = (uint16_t)strtoul(ports, &ports, 10);
    /* The line of `given` is of a request that only a store makes. */
    const char *client = central ? store : from_a_client(&given) ? "taken" : "refused";
    printf("%s %s\n", store, client);
    kmip_item_free(given.credential);
    kmip_buffer_free(&given.credentials);
}

static void common_agility_settings_of_a_connection(void)
{
    rows("agility_settings_of_a_connection", line);
}

int main(void)
{
    (void)unhex; /* The lines of this case have nothing in hexadecimal for it. */
    common_agility_settings_of_a_connection();
    return 0;
}
