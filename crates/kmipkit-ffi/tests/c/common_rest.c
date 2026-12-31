/*
 * More of the common tests (common_cases.c): the settings in each place that takes
 * them, and what a server that says what it saw is needed for. And the functions
 * that no other program calls. tests/c.rs says the environment: beside that of
 * abi.c, KMIP_TEST_CASES is the list, KMIP_TEST_FOLDER a folder of its own,
 * KMIP_TEST_ENVELOPE_PORT a server that encrypts, KMIP_TEST_TRANSFER_PORTS a source
 * and a target, and KMIP_TEST_WATCH the servers of `watch`, `how=port` each, as many
 * as are asked for.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "cases.h"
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

static const char *env(const char *name)
{
    const char *value = getenv(name);
    if (value == NULL) {
        fprintf(stderr, "%s is not set: run this through `cargo test -p kmipkit-ffi`\n", name);
        exit(2);
    }
    return value;
}

/* The port of the next server of `watch` that does `how`. */
static uint16_t watch(const char *how)
{
    static char *all = NULL;
    if (all == NULL) {
        static char kept[4096];
        snprintf(kept, sizeof kept, " %s", env("KMIP_TEST_WATCH"));
        all = kept;
    }
    char wanted[64];
    snprintf(wanted, sizeof wanted, " %s=", how);
    char *found = strstr(all, wanted);
    if (found == NULL) {
        fprintf(stderr, "no more servers of %s\n", how);
        exit(2);
    }
    found[1] = '.'; /* taken */
    return (uint16_t)atoi(found + strlen(wanted));
}

static kmip_options to(uint16_t port)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = port;
    options.ca_file = env("KMIP_TEST_CA");
    options.certificate_file = env("KMIP_TEST_CERT");
    options.key_file = env("KMIP_TEST_KEY");
    options.version = KMIP_VERSION_2_1;
    return options;
}

static kmip_client *connected(const kmip_options *options)
{
    kmip_client *client = NULL;
    OK(kmip_connect(options, &client, &error));
    if (client == NULL) {
        exit(1);
    }
    return client;
}

/* Says what is done with attributes that cannot be read, and nothing else. */
static kmip_status unreadable(kmip_client *client, uint32_t what, kmip_error **error)
{
    kmip_settings settings = KMIP_SETTINGS_INIT;
    settings.unreadable_attributes = what;
    return kmip_client_set_settings(client, &settings, error);
}

/* A Create of an AES key that encrypts and decrypts, active from `active` if it is
 * not 0. Its attributes are to free. */
static kmip_create_request create(int64_t active)
{
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    kmip_attributes *attributes = kmip_attributes_new();
    bool added = kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                                 KMIP_CRYPTOGRAPHIC_ALGORITHM_AES)
        && kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256)
        && kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                                       KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT
                                           | KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);
    if (active != 0) {
        added = added && kmip_attributes_add_date_time(attributes, KMIP_TAG_ACTIVATION_DATE, active);
    }
    CHECK(added);
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    return request;
}

static void done(kmip_create_request *request)
{
    kmip_attributes_free((kmip_attributes *)request->attributes);
}

static const char cosmian[] = "Cosmian KMS";

/* What came of a request, in the words of the lines, or what the server says. */
static const char *came(kmip_status status, kmip_error *error)
{
    static char text[FIELD * 2];
    if (status == KMIP_STATUS_OK) {
        return "taken";
    }
    if (status == KMIP_STATUS_SERVER) {
        snprintf(text, sizeof text, "%s", kmip_error_result_message(error));
    } else {
        CHECK(!kmip_error_nothing_was_sent(error));
        kmip_bytes kept = kmip_error_unread_answer(error);
        snprintf(text, sizeof text, "%.*s", (int)kept.len, kept.len ? (const char *)kept.data : "");
        snprintf(text, sizeof text, "%s", strstr(text, "hunter2") ? "kept" : "refused");
    }
    kmip_error_free(error);
    return text;
}

/* A request, sent alone or in a batch. */
struct asked {
    uint32_t operation;
    kmip_create_request create;
    kmip_get_attributes_request attributes;
    const kmip_item *field[1];
    size_t fields;
};

static const void *request_of(const struct asked *asked)
{
    return asked->operation == KMIP_OPERATION_CREATE ? (const void *)&asked->create
                                                     : (const void *)&asked->attributes;
}

static const char *alone(kmip_client *client, const struct asked *asked, kmip_call call)
{
    kmip_error *error = NULL;
    call.extensions.items = asked->field;
    call.extensions.count = asked->fields;
    if (asked->operation == KMIP_OPERATION_CREATE) {
        kmip_create_response response = KMIP_CREATE_RESPONSE_INIT;
        kmip_status status = kmip_send_with(client, asked->operation, request_of(asked), &call,
                                            &response, &error);
        kmip_response_free(&response);
        return came(status, error);
    }
    kmip_get_attributes_response response = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    kmip_status status = kmip_send_with(client, asked->operation, request_of(asked), &call, &response,
                                        &error);
    kmip_response_free(&response);
    return came(status, error);
}

static const char *in_a_batch(kmip_client *client, const struct asked *asked, const kmip_call *call)
{
    kmip_batch *batch = kmip_batch_new(client);
    size_t receipt = 0;
    OK(kmip_batch_set_call(batch, call, &error));
    OK(kmip_batch_add(batch, asked->operation, request_of(asked), &receipt, &error));
    OK(kmip_batch_set_extensions(batch, receipt, asked->field, asked->fields, &error));
    kmip_batch_results *results = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_batch_send(batch, &results, &error);
    if (status == KMIP_STATUS_OK) {
        kmip_item *payload = NULL;
        kmip_get_attributes_response response = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
        status = asked->operation == KMIP_OPERATION_CREATE
            ? kmip_batch_get_payload(results, receipt, &payload, &error)
            : kmip_batch_get(results, receipt, asked->operation, &response, &error);
        kmip_response_free(&response);
        kmip_item_free(payload);
    }
    kmip_batch_results_free(results);
    kmip_batch_free(batch);
    return came(status, error);
}

/* Says a setting to a structure with a field for each; none if `name` is empty. */
#define SAY(to, name)                                                                   \
    do {                                                                                \
        if (strcmp(name, "tag_names") == 0) (to)->tag_names = KMIP_TAG_NAMES_HEXADECIMAL; \
        if (strcmp(name, "enumeration_names") == 0)                                     \
            (to)->enumeration_names = KMIP_ENUMERATION_NAMES_HEXADECIMAL;               \
        if (strcmp(name, "mask_names") == 0) (to)->mask_names = KMIP_MASK_NAMES_NUMBER; \
        if (strcmp(name, "extension_names") == 0)                                       \
            (to)->extension_names = KMIP_EXTENSION_NAMES_BY_NAME;                       \
        if (strcmp(name, "json_numbers") == 0)                                          \
            (to)->json_numbers = KMIP_JSON_NUMBERS_HEXADECIMAL;                         \
        if (strcmp(name, "json_date_times") == 0)                                       \
            (to)->json_date_times = KMIP_JSON_DATE_TIMES_HEXADECIMAL;                   \
        if (strcmp(name, "structure_types") == 0)                                       \
            (to)->structure_types = KMIP_STRUCTURE_TYPES_WRITTEN;                       \
        if (strcmp(name, "xml_namespace") == 0)                                         \
            (to)->xml_namespace = KMIP_XML_NAMESPACE_WRITTEN;                           \
        if (strcmp(name, "text_reading") == 0)                                          \
            (to)->text_reading = KMIP_TEXT_READING_STRICT;                              \
        if (strcmp(name, "unreadable_attributes") == 0)                                 \
            (to)->unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP;              \
        if (strcmp(name, "identifier_check") == 0)                                      \
            (to)->identifier_check = KMIP_IDENTIFIER_CHECK_OFF;                         \
        if (strcmp(name, "keep_unread_answer") == 0) (to)->keep_unread_answer = 4096;   \
    } while (0)

static void settings_line(const row *row)
{
    const char *how = row->field[2];
    const bool echo = strcmp(how, "json") == 0 || strcmp(how, "xml") == 0;
    kmip_options options = to(echo ? (uint16_t)atoi(env("KMIP_TEST_ECHO_PORT")) : watch(how));
    options.encoding = strcmp(how, "xml") == 0 ? KMIP_ENCODING_XML : KMIP_ENCODING_JSON;
    kmip_vendor vendor = KMIP_VENDOR_INIT;
    vendor.product = cosmian;
    options.vendors.items = &vendor;
    options.vendors.count = 1;
    char wanted[FIELD];
    if (echo) {
        unhex(row->field[3], (uint8_t *)wanted);
    } else {
        snprintf(wanted, sizeof wanted, "%s", row->field[3]);
    }
    kmip_item *field = kmip_item_structure(kmip_vendor_tag(cosmian, "CertificateAttributes"));
    struct asked asked = {KMIP_OPERATION_CREATE, create(7), KMIP_GET_ATTRIBUTES_REQUEST_INIT, {field}, 1};
    asked.attributes.unique_identifier.text = "fake-1";
    if (!echo) {
        asked.operation = KMIP_OPERATION_GET_ATTRIBUTES;
        asked.fields = 0;
    }
    for (int with = 0; with < 2; with++) {
        const char *name = with ? row->field[0] : "";
        kmip_call call = KMIP_CALL_INIT;
        const kmip_call none = KMIP_CALL_INIT;
        SAY(&call, name);
        kmip_settings settings = KMIP_SETTINGS_INIT;
        SAY(&settings, name);
        kmip_options said = options;
        SAY(&said, name);
        kmip_client *told = connected(&said);
        kmip_client *client = connected(&options);
        for (int place = 0; place < 4; place++) {
            const char *answer = place == 0 ? alone(told, &asked, none)
                : place == 1               ? alone(client, &asked, call)
                : place == 2               ? in_a_batch(client, &asked, &call)
                                           : NULL;
            if (place == 3) {
                OK(kmip_client_set_settings(client, &settings, &error));
                answer = alone(client, &asked, none);
            }
            const bool there = echo ? strstr(answer, wanted) != NULL : strcmp(answer, wanted) == 0;
            if (there != (with == 1)) {
                fprintf(stderr, "%s %s, place %d: %s\n", row->field[0], how, place, answer);
                failures++;
            }
        }
        kmip_client_free(client);
        kmip_client_free(told);
    }
    done(&asked.create);
    kmip_item_free(field);
}

static void common_settings_in_each_place(void)
{
    rows("settings_in_each_place", settings_line);
}

static bool has(const kmip_buffer *whole, const uint8_t *part, size_t len)
{
    for (size_t at = 0; at + len <= whole->len; at++) {
        if (memcmp(whole->data + at, part, len) == 0) {
            return true;
        }
    }
    return false;
}

static void naming_line(const row *row)
{
    static uint8_t bytes[FIELD], text[FIELD];
    const uint32_t encoding = strcmp(row->field[1], "xml") == 0 ? KMIP_ENCODING_XML : KMIP_ENCODING_JSON;
    const size_t len = unhex(row->field[2], bytes), text_len = unhex(row->field[3], text);
    const char *name = row->field[0];
    kmip_naming names = KMIP_NAMING_INIT;
    static const char *const vendors[] = {cosmian};
    names.vendors.items = vendors;
    names.vendors.count = 1;
    names.mask_numbers = strcmp(name, "mask_numbers") == 0;
    names.hexadecimal_date_times = strcmp(name, "hexadecimal_date_times") == 0;
    names.hexadecimal_tags = strcmp(name, "hexadecimal_tags") == 0;
    names.hexadecimal_enumerations = strcmp(name, "hexadecimal_enumerations") == 0;
    names.hexadecimal_numbers = strcmp(name, "hexadecimal_numbers") == 0;
    names.structure_types = strcmp(name, "structure_types") == 0;
    names.xml_namespace = strcmp(name, "xml_namespace") == 0;
    names.vendor_names = strcmp(name, "vendor_names") == 0;
    names.strict_reading = strcmp(name, "strict_reading") == 0;
    kmip_item *item = NULL, *read = NULL;
    OK(kmip_item_decode(KMIP_ENCODING_TTLV, bytes, len, NULL, &item, &error));
    if (names.strict_reading) {
        CHECK(kmip_item_decode(encoding, text, text_len,
                               &(const kmip_reading){.size = sizeof(kmip_reading), .names = &names},
                               &read, NULL) != KMIP_STATUS_OK);
        OK(kmip_item_decode(encoding, text, text_len, NULL, &read, &error));
        CHECK(kmip_item_equal(item, read));
    } else {
        kmip_buffer written = KMIP_BUFFER_INIT, plain = KMIP_BUFFER_INIT;
        OK(kmip_item_encode(item, encoding, &names, &written, &error));
        if (!has(&written, text, text_len)) {
            fprintf(stderr, "%s: %.*s\n", name, (int)written.len, (const char *)written.data);
            failures++;
        }
        OK(kmip_item_decode(encoding, written.data, written.len,
                            &(const kmip_reading){.size = sizeof(kmip_reading), .names = &names},
                            &read, &error));
        CHECK(kmip_item_equal(item, read));
        OK(kmip_item_encode(item, encoding, NULL, &plain, &error));
        CHECK(!has(&plain, text, text_len));
        kmip_buffer_free(&written);
        kmip_buffer_free(&plain);
    }
    kmip_item_free(read);
    kmip_item_free(item);
}

static void common_naming_of_an_item(void)
{
    rows("naming_of_an_item", naming_line);
}

static void another_version_line(const row *row)
{
    static uint8_t bytes[FIELD], text[FIELD];
    const uint32_t encoding = strcmp(row->field[0], "xml") == 0 ? KMIP_ENCODING_XML : KMIP_ENCODING_JSON;
    kmip_item *item = NULL, *read = NULL;
    OK(kmip_item_decode(KMIP_ENCODING_TTLV, bytes, unhex(row->field[1], bytes), NULL, &item,
                        &error));
    kmip_buffer written = KMIP_BUFFER_INIT;
    OK(kmip_item_encode(item, encoding, NULL, &written, &error));
    CHECK(has(&written, text, unhex(row->field[2], text)));
    CHECK(!has(&written, text, unhex(row->field[3], text)));
    OK(kmip_item_decode(encoding, written.data, written.len, NULL, &read, &error));
    CHECK(kmip_item_equal(item, read));
    kmip_buffer_free(&written);
    kmip_item_free(read);
    kmip_item_free(item);
}

static void common_names_of_another_version(void)
{
    rows("names_of_another_version", another_version_line);
}

/* The last message sent over a transport of the program that answers it. */
static kmip_buffer last = KMIP_BUFFER_INIT;

static void exchange(void *user, const uint8_t *request, size_t len, kmip_reply *reply)
{
    (void)user;
    kmip_item *message = NULL;
    OK(kmip_item_decode(KMIP_ENCODING_TTLV, request, len, NULL, &message, &error));
    kmip_buffer_free(&last);
    OK(kmip_item_encode(message, KMIP_ENCODING_TTLV, NULL, &last, &error));
    kmip_item_free(message);
    const kmip_handler handler = KMIP_HANDLER_INIT;
    kmip_buffer answer = KMIP_BUFFER_INIT;
    uint32_t role = 0;
    OK(kmip_respond(&handler, (kmip_bytes){request, len}, NULL, &answer, &role, &error));
    kmip_reply_set(reply, answer.data, answer.len);
    kmip_buffer_free(&answer);
}

static kmip_client *in_memory(uint32_t version)
{
    kmip_transport transport = KMIP_TRANSPORT_INIT;
    transport.exchange = exchange;
    kmip_client *client = NULL;
    OK(kmip_client_over(&transport, version, &client, &error));
    return client;
}

static size_t added(kmip_batch *batch, uint32_t operation, const void *request)
{
    size_t receipt = 0;
    OK(kmip_batch_add(batch, operation, request, &receipt, &error));
    return receipt;
}

static void sent(kmip_batch *batch)
{
    kmip_batch_results *results = NULL;
    OK(kmip_batch_send(batch, &results, &error));
    kmip_batch_results_free(results);
    kmip_batch_free(batch);
}

static void later_line(const row *row)
{
    uint8_t indicator[FIELD];
    const size_t len = unhex(row->field[0], indicator);
    kmip_client *client = in_memory(KMIP_VERSION_2_1);
    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier.text = "key";
    for (int later = 1; later >= 0; later--) {
        kmip_batch *batch = kmip_batch_new(client);
        if (later) {
            OK(kmip_batch_set_asynchronous(batch, KMIP_ASYNCHRONOUS_INDICATOR_MANDATORY, &error));
        }
        added(batch, KMIP_OPERATION_DESTROY, &destroy);
        sent(batch);
        CHECK(has(&last, indicator, len) == (later == 1));
    }
    /* None that KMIP has. */
    kmip_batch *batch = kmip_batch_new(client);
    CHECK(kmip_batch_set_asynchronous(batch, 99, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_batch_free(batch);
    kmip_client_free(client);
}

static void common_batch_that_may_be_answered_later(void)
{
    rows("batch_that_may_be_answered_later", later_line);
}

static void index_line(const row *row)
{
    uint8_t written[FIELD];
    const size_t len = unhex(row->field[0], written);
    CHECK(has(&last, written, len));
}

static void common_batch_that_names_by_index(void)
{
    kmip_client *client = in_memory(KMIP_VERSION_2_1);
    kmip_batch *batch = kmip_batch_new(client);
    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier.kind = KMIP_ID_INDEX;
    destroy.unique_identifier.number = 2;
    added(batch, KMIP_OPERATION_DESTROY, &destroy);
    kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
    encrypt.data.kind = KMIP_DATA_INDEX;
    encrypt.data.number = 1;
    added(batch, KMIP_OPERATION_ENCRYPT, &encrypt);
    sent(batch);
    rows("batch_that_names_by_index", index_line);
    kmip_client_free(client);
}

static long now_ms(void)
{
    struct timespec now;
    timespec_get(&now, TIME_UTC);
    return (long)(now.tv_sec % 1000000) * 1000 + now.tv_nsec / 1000000;
}

static void took(long started, const char *least)
{
    const long waited = now_ms() - started;
    /* The clock of the day may be corrected meanwhile, by a little. */
    CHECK(waited >= atol(least) - 20 && waited < 20000);
}

static kmip_status locate(kmip_client *client)
{
    kmip_locate_request request = KMIP_LOCATE_REQUEST_INIT;
    kmip_locate_response response = KMIP_LOCATE_RESPONSE_INIT;
    kmip_status status = kmip_locate(client, &request, &response, NULL);
    kmip_response_free(&response);
    return status;
}

static void retry_line(const row *row)
{
    kmip_retry retry = KMIP_RETRY_INIT;
    char *at = (char *)row->field[0];
    retry.attempts = (uint32_t)strtoul(at, &at, 10);
    retry.delay_ms = strtoul(at + 1, &at, 10);
    retry.backoff = (uint32_t)strtoul(at + 1, &at, 10);
    retry.max_delay_ms = strtoul(at + 1, &at, 10);
    kmip_options loses = to(watch("loses-2"));
    loses.retry = &retry;
    kmip_client *client = connected(&loses);
    long started = now_ms();
    CHECK(locate(client) == KMIP_STATUS_OK);
    took(started, row->field[1]);
    kmip_client_free(client);
    kmip_options closes = to(watch("closes-2"));
    closes.connect_retry = &retry;
    started = now_ms();
    kmip_client_free(connected(&closes));
    took(started, row->field[1]);
}

static void common_retry_as_it_was_said(void)
{
    rows("retry_as_it_was_said", retry_line);
    static const uint32_t also[] = {KMIP_OPERATION_CREATE};
    for (size_t count = 0; count < 2; count++) {
        kmip_retry retry = KMIP_RETRY_INIT;
        retry.attempts = 1;
        retry.also.items = also;
        retry.also.count = count;
        kmip_options loses = to(watch("loses-1"));
        loses.retry = &retry;
        kmip_client *client = connected(&loses);
        kmip_create_request request = create(0);
        kmip_create_response response = KMIP_CREATE_RESPONSE_INIT;
        kmip_error *error = NULL;
        kmip_status status = kmip_create(client, &request, &response, &error);
        CHECK((status == KMIP_STATUS_OK) == (count == 1));
        CHECK(count == 1
              || (kmip_error_is_connection_failure(error) && !kmip_error_nothing_was_sent(error)));
        kmip_error_free(error);
        kmip_response_free(&response);
        done(&request);
        kmip_client_free(client);
    }
    static const uint32_t encrypts[] = {KMIP_OPERATION_ENCRYPT};
    static const bool first = true;
    for (int part = 0; part < 2; part++) {
        kmip_retry retry = KMIP_RETRY_INIT;
        retry.attempts = 1;
        retry.also.items = encrypts;
        retry.also.count = 1;
        kmip_options loses = to(watch("loses-1"));
        loses.retry = &retry;
        kmip_client *client = connected(&loses);
        kmip_encrypt_request request = KMIP_ENCRYPT_REQUEST_INIT;
        request.unique_identifier.text = "a-key";
        request.data.data = (const uint8_t *)"one";
        request.data.len = 3;
        request.init_indicator = part ? &first : NULL;
        kmip_encrypt_response response = KMIP_ENCRYPT_RESPONSE_INIT;
        kmip_error *error = NULL;
        CHECK(kmip_encrypt(client, &request, &response, &error) != KMIP_STATUS_OK);
        CHECK(kmip_error_is_connection_failure(error) == (part == 1));
        kmip_error_free(error);
        kmip_response_free(&response);
        kmip_client_free(client);
    }
}

static void common_transfer_that_cannot_begin(void)
{
    char *ports = (char *)env("KMIP_TEST_TRANSFER_PORTS");
    kmip_options of_source = to((uint16_t)strtoul(ports, &ports, 10));
    kmip_options of_target = to((uint16_t)strtoul(ports, &ports, 10));
    kmip_client *source = connected(&of_source), *target = connected(&of_target);
    char journal[FIELD];
    snprintf(journal, sizeof journal, "%s/rest.journal", env("KMIP_TEST_FOLDER"));
    remove(journal);
    kmip_transfer_options options = KMIP_TRANSFER_OPTIONS_INIT;
    options.everything = true;
    options.wrapping_key_in_source = "nothing";
    options.wrapping_key_in_target = "kek-target";
    kmip_transfer_report *report = NULL;
    kmip_error *error = NULL;
    CHECK(kmip_transfer(source, target, "old", journal, &options, &report, &error)
          == KMIP_STATUS_CONFIGURATION);
    CHECK(error != NULL && strstr(kmip_error_message(error), "`nothing`") != NULL);
    CHECK(!kmip_error_nothing_was_sent(error));
    kmip_error_free(error);
    kmip_locate_request all = KMIP_LOCATE_REQUEST_INIT;
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    OK(kmip_locate(target, &all, &found, &error));
    CHECK(found.unique_identifiers.count == 1);
    kmip_response_free(&found);
    kmip_client_free(source);
    kmip_client_free(target);
}

static void journal_of_an_older_version(const row *row)
{
    uint8_t older[FIELD], now[FIELD];
    const size_t len = unhex(row->field[0], older);
    char *ports = (char *)env("KMIP_TEST_TRANSFER_PORTS");
    kmip_options of_source = to((uint16_t)strtoul(ports, &ports, 10));
    kmip_options of_target = to((uint16_t)strtoul(ports, &ports, 10));
    kmip_client *source = connected(&of_source), *target = connected(&of_target);
    char journal[FIELD];
    snprintf(journal, sizeof journal, "%s/older.journal", env("KMIP_TEST_FOLDER"));
    remove(journal);
    static const char *const both[] = {"aes", "aes-old"};
    kmip_transfer_options options = KMIP_TRANSFER_OPTIONS_INIT;
    options.only.items = both;
    options.only.count = 2;
    options.allow_clear_material = true;
    for (int again = 0; again < 2; again++) {
        kmip_transfer_report *report = NULL;
        OK(kmip_transfer(source, target, "old", journal, &options, &report, &error));
        CHECK(kmip_transfer_report_object_count(report) == 2);
        for (size_t i = 0; i < 2; i++) {
            const kmip_transferred_object *object = kmip_transfer_report_object(report, i);
            CHECK(object->outcome
                  == (again ? KMIP_TRANSFER_OUTCOME_ALREADY_THERE : KMIP_TRANSFER_OUTCOME_MOVED));
        }
        kmip_transfer_report_free(report);
        if (again) {
            FILE *file = fopen(journal, "rb");
            CHECK(file != NULL && fread(now, 1, sizeof now, file) == len);
            CHECK(memcmp(now, older, len) == 0);
            fclose(file);
        } else {
            FILE *file = fopen(journal, "wb");
            CHECK(file != NULL && fwrite(older, 1, len, file) == len);
            fclose(file);
        }
    }
    kmip_client_free(source);
    kmip_client_free(target);
}

/* After the tests that count what the target has. */
static void common_transfer_journal_of_an_older_version(void)
{
    rows("transfer_journal_of_an_older_version", journal_of_an_older_version);
}

static void count_sent(void *user, const kmip_event *event)
{
    if (event->kind == KMIP_EVENT_REQUEST) {
        ++*(int *)user;
    }
}

static void common_transfer_that_says_nothing(void)
{
    static int sent[2];
    char *ports = (char *)env("KMIP_TEST_TRANSFER_PORTS");
    kmip_options of_source = to((uint16_t)strtoul(ports, &ports, 10));
    kmip_options of_target = to((uint16_t)strtoul(ports, &ports, 10));
    of_source.trace = of_target.trace = count_sent;
    of_source.trace_user = &sent[0];
    of_target.trace_user = &sent[1];
    kmip_client *source = connected(&of_source), *target = connected(&of_target);
    const int before[] = {sent[0], sent[1]};
    char journal[FIELD];
    snprintf(journal, sizeof journal, "%s/nothing.journal", env("KMIP_TEST_FOLDER"));
    remove(journal);
    static const char *const none[] = {NULL};
    kmip_transfer_options options = KMIP_TRANSFER_OPTIONS_INIT;
    kmip_transfer_report *report = NULL;
    for (int both = 0; both < 2; both++) {
        options.everything = both == 1;
        options.only.items = both == 1 ? none : NULL;
        kmip_error *error = NULL;
        CHECK(kmip_transfer(source, target, "old", journal, &options, &report, &error)
              == KMIP_STATUS_INVALID_ARGUMENT);
        CHECK(report == NULL && kmip_error_nothing_was_sent(error));
        kmip_error_free(error);
        CHECK(sent[0] == before[0] && sent[1] == before[1]);
    }
    options.everything = false;
    OK(kmip_transfer(source, target, "old", journal, &options, &report, &error));
    CHECK(kmip_transfer_report_complete(report) && kmip_transfer_report_object_count(report) == 0);
    kmip_transfer_report_free(report);
    kmip_locate_request all = KMIP_LOCATE_REQUEST_INIT;
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    OK(kmip_locate(target, &all, &found, &error));
    CHECK(found.unique_identifiers.count == 1 && sent[0] > before[0] && sent[1] > before[1]);
    options.everything = options.dry_run = true;
    options.only.items = NULL;
    OK(kmip_transfer(source, target, "old", journal, &options, &report, &error));
    CHECK(kmip_transfer_report_object_count(report) > 2);
    kmip_transfer_report_free(report);
    kmip_response_free(&found);
    kmip_client_free(source);
    kmip_client_free(target);
}

/* A new key of the KMS that encrypts and decrypts. */
static void new_key(kmip_client *client, char id[FIELD])
{
    kmip_create_request request = create(0);
    kmip_create_response made = KMIP_CREATE_RESPONSE_INIT;
    OK(kmip_create(client, &request, &made, &error));
    snprintf(id, FIELD, "%s", made.unique_identifier.text);
    kmip_activate_request activate = KMIP_ACTIVATE_REQUEST_INIT;
    activate.unique_identifier.text = id;
    kmip_activate_response active = KMIP_ACTIVATE_RESPONSE_INIT;
    OK(kmip_activate(client, &activate, &active, &error));
    kmip_response_free(&active);
    kmip_response_free(&made);
    done(&request);
}

static void common_envelope_rewrapped_alone(void)
{
    static const uint8_t context[] = "a file";
    static char old[FIELD], other[FIELD], files[4][FIELD + 16];
    static const char *const names[] = {"plain", "sealed", "second", "opened"};
    for (int i = 0; i < 4; i++) {
        snprintf(files[i], sizeof files[i], "%s/rest-%s", env("KMIP_TEST_FOLDER"), names[i]);
    }
    FILE *plain = fopen(files[0], "wb");
    CHECK(plain != NULL && fputs("what is sealed", plain) >= 0 && fclose(plain) == 0);
    kmip_options options = to((uint16_t)atoi(env("KMIP_TEST_ENVELOPE_PORT")));
    kmip_client *client = connected(&options);
    new_key(client, old);
    new_key(client, other);
    kmip_id of_old = {0}, of_other = {0};
    of_old.text = old;
    of_other.text = other;
    kmip_envelope *envelope = NULL, *opener = NULL;
    OK(kmip_envelope_new(&of_old, &envelope, &error));
    OK(kmip_envelope_new(&of_other, &opener, &error));
    OK(kmip_envelope_seal_file(envelope, client, files[0], files[1], context, 6, &error));
    for (int file = 2; file >= 1; file--) {
        OK(kmip_envelope_rewrap_file(envelope, client, files[1], files[file], &of_other, &error));
        kmip_sealed_info *info = NULL;
        OK(kmip_envelope_info_file(files[file], &info, &error));
        CHECK(info != NULL && strcmp(info->key, other) == 0);
        kmip_sealed_info_free(info);
        OK(kmip_envelope_open_file(opener, client, files[file], files[3], context, 6, &error));
        char read[32] = "";
        FILE *opened = fopen(files[3], "rb");
        CHECK(opened != NULL && fgets(read, sizeof read, opened) != NULL
              && strcmp(read, "what is sealed") == 0);
        if (opened != NULL) {
            fclose(opened);
        }
        remove(files[3]);
    }

    /* An envelope opens what another key sealed only if it is told to accept any. */
    kmip_buffer sealed = KMIP_BUFFER_INIT, opened = KMIP_BUFFER_INIT;
    OK(kmip_envelope_seal(opener, client, context, 6, NULL, 0, &sealed, &error));
    CHECK(kmip_envelope_open(envelope, client, sealed.data, sealed.len, NULL, 0, &opened, NULL)
          != KMIP_STATUS_OK);
    OK(kmip_envelope_accept_any_key(envelope, &error));
    OK(kmip_envelope_open(envelope, client, sealed.data, sealed.len, NULL, 0, &opened, &error));
    CHECK(opened.len == 6 && memcmp(opened.data, context, 6) == 0);
    kmip_buffer_free(&sealed);
    kmip_buffer_free(&opened);
    kmip_envelope_free(envelope);
    kmip_envelope_free(opener);
    kmip_client_free(client);
}

static bool said_by(const char *answer, const char *serial, const char *field)
{
    return (strstr(answer, "SN-0042") != NULL) == (serial != NULL) && strstr(answer, field) != NULL;
}

static void common_client_changed_while_open(void)
{
    kmip_credential_device device = KMIP_CREDENTIAL_DEVICE_INIT;
    device.device_serial_number = "SN-0042";
    kmip_item *credential = NULL;
    OK(kmip_credential_device_to_item(&device, &credential, &error));
    kmip_item *field = kmip_item_structure(kmip_vendor_tag(cosmian, "CertificateAttributes"));
    struct asked asked = {KMIP_OPERATION_CREATE, create(0), KMIP_GET_ATTRIBUTES_REQUEST_INIT, {field}, 1};
    const kmip_call none = KMIP_CALL_INIT;
    kmip_options echo = to((uint16_t)atoi(env("KMIP_TEST_ECHO_PORT")));
    echo.encoding = KMIP_ENCODING_JSON;
    echo.extension_names = KMIP_EXTENSION_NAMES_BY_NAME;
    kmip_client *client = connected(&echo);
    CHECK(said_by(alone(client, &asked, none), NULL, "0x540001"));
    OK(kmip_client_add_credential(client, credential, &error));
    CHECK(said_by(alone(client, &asked, none), "SN-0042", "0x540001"));
    bool removed = false;
    OK(kmip_client_remove_credential(client, credential, &removed, &error));
    CHECK(removed);
    OK(kmip_client_remove_credential(client, credential, &removed, &error));
    CHECK(!removed);
    CHECK(said_by(alone(client, &asked, none), NULL, "0x540001"));
    kmip_vendor vendor = KMIP_VENDOR_INIT;
    vendor.product = cosmian;
    OK(kmip_client_add_vendor(client, &vendor, &error));
    CHECK(said_by(alone(client, &asked, none), NULL, "CertificateAttributes"));
    kmip_client_free(client);
    done(&asked.create);
    kmip_item_free(field);
    kmip_item_free(credential);

    asked.operation = KMIP_OPERATION_GET_ATTRIBUTES;
    asked.attributes.unique_identifier.text = "fake-1";
    asked.fields = 0;
    kmip_options given = to(watch("given"));
    client = connected(&given);
    CHECK(strcmp(alone(client, &asked, none), "refused") == 0);
    OK(unreadable(client, KMIP_UNREADABLE_ATTRIBUTES_KEEP, &error));
    CHECK(strcmp(alone(client, &asked, none), "taken") == 0);
    OK(unreadable(client, KMIP_UNREADABLE_ATTRIBUTES_FAIL, &error));
    CHECK(strcmp(alone(client, &asked, none), "refused") == 0);
    kmip_settings settings = KMIP_SETTINGS_INIT, now = KMIP_SETTINGS_INIT;
    settings.mask_names = KMIP_MASK_NAMES_NUMBER;
    OK(kmip_client_set_settings(client, &settings, &error));
    OK(kmip_client_settings(client, &now, &error));
    CHECK(now.mask_names == KMIP_MASK_NAMES_NUMBER);
    kmip_client_free(client);
}

/* The items of the functions that no other program calls, by their bytes. */
static void items(void)
{
    static const uint8_t reference[] = {0x42, 0, 0x94, 0x0D, 0, 0, 0, 1, 'k', 0, 0, 0, 0, 0, 0, 0};
    kmip_item *made[] = {
        kmip_item_identifier(KMIP_TAG_UNIQUE_IDENTIFIER, "k"),
        kmip_item_name_reference(KMIP_TAG_UNIQUE_IDENTIFIER, "k"),
    };
    /* An Identifier and a Name Reference are the types of KMIP 3.0 after a Reference. */
    for (int i = 0; i < 2; i++) {
        kmip_buffer bytes = KMIP_BUFFER_INIT;
        OK(kmip_item_encode(made[i], KMIP_ENCODING_TTLV, NULL, &bytes, &error));
        CHECK(bytes.len == sizeof reference);
        CHECK(bytes.len > 8 && memcmp(bytes.data, reference, 3) == 0
              && memcmp(bytes.data + 4, reference + 4, sizeof reference - 4) == 0);
        CHECK(bytes.data[3] == (i == 0 ? 0x0C : 0x0E));
        kmip_buffer_free(&bytes);
        kmip_item_free(made[i]);
    }
    for (int private_one = 0; private_one < 2; private_one++) {
        kmip_item *block = kmip_item_structure(KMIP_TAG_KEY_BLOCK);
        CHECK(kmip_item_add(block, kmip_item_enumeration(KMIP_TAG_KEY_FORMAT_TYPE,
                                                         KMIP_KEY_FORMAT_TYPE_PKCS_8)));
        kmip_item *key = private_one ? kmip_item_private_key(block) : kmip_item_public_key(block);
        CHECK(kmip_item_tag(key) == (private_one ? KMIP_TAG_PRIVATE_KEY : KMIP_TAG_PUBLIC_KEY));
        CHECK(kmip_item_count(key) == 1
              && kmip_item_child(key, KMIP_TAG_KEY_BLOCK) != NULL
              && kmip_item_child(kmip_item_child(key, KMIP_TAG_KEY_BLOCK), KMIP_TAG_KEY_FORMAT_TYPE));
        kmip_item_free(key);
    }
}

/* An error of a later request does not say that nothing was sent. */
static void a_later_request(void)
{
    kmip_client *client = in_memory(KMIP_VERSION_2_1);
    kmip_log_request request = KMIP_LOG_REQUEST_INIT; /* its message is required */
    kmip_log_response response = KMIP_LOG_RESPONSE_INIT;
    kmip_error *error = NULL;
    CHECK(kmip_send(client, KMIP_OPERATION_LOG, &request, &response, &error) != KMIP_STATUS_OK);
    CHECK(kmip_error_nothing_was_sent(error));
    kmip_error_set_later_request(error);
    CHECK(!kmip_error_nothing_was_sent(error));
    kmip_error_set_later_request(NULL);
    kmip_error_free(error);
    kmip_client_free(client);
}

/* A handler that `confirms` has to say that it accepts. */
static uint32_t on_notify(void *user, const kmip_notify_request *request, kmip_refusal *refusal)
{
    (void)request;
    if (*(const bool *)user) {
        kmip_refusal_accept(refusal);
    }
    return 0;
}

static void a_handler_that_confirms(void)
{
    kmip_client *server = in_memory(KMIP_VERSION_2_1);
    kmip_notify_request request = KMIP_NOTIFY_REQUEST_INIT;
    request.unique_identifier.text = "k";
    kmip_notify_response none = KMIP_NOTIFY_RESPONSE_INIT;
    CHECK(kmip_send(server, KMIP_OPERATION_NOTIFY, &request, &none, NULL) != KMIP_STATUS_OK);
    kmip_response_free(&none);
    for (int accepts = 0; accepts < 2; accepts++) {
        bool says = accepts == 1;
        kmip_handler handler = KMIP_HANDLER_INIT;
        handler.user = &says;
        handler.on_notify = on_notify;
        handler.confirms = true;
        kmip_buffer answer = KMIP_BUFFER_INIT;
        uint32_t role = 0;
        OK(kmip_respond(&handler, (kmip_bytes){last.data, last.len}, NULL, &answer, &role,
                        &error));
        kmip_item *message = NULL;
        OK(kmip_item_decode(KMIP_ENCODING_TTLV, answer.data, answer.len, NULL, &message, &error));
        const kmip_item *item = kmip_item_child(message, KMIP_TAG_BATCH_ITEM);
        uint32_t result = 99;
        CHECK(kmip_item_get_enumeration(kmip_item_child(item, KMIP_TAG_RESULT_STATUS), &result));
        CHECK((result == KMIP_RESULT_STATUS_SUCCESS) == says);
        kmip_item_free(message);
        kmip_buffer_free(&answer);
    }
    kmip_client_free(server);
}

int main(void)
{
    common_settings_in_each_place();
    common_naming_of_an_item();
    common_names_of_another_version();
    common_batch_that_may_be_answered_later();
    common_batch_that_names_by_index();
    common_retry_as_it_was_said();
    common_transfer_that_cannot_begin();
    common_transfer_that_says_nothing();
    common_transfer_journal_of_an_older_version();
    common_envelope_rewrapped_alone();
    common_client_changed_while_open();
    items();
    a_later_request();
    a_handler_that_confirms();
    kmip_buffer_free(&last);
    if (failures != 0) {
        fprintf(stderr, "%d checks failed\n", failures);
        return 1;
    }
    printf("ok\n");
    return 0;
}
