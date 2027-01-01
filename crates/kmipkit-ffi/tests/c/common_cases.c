/*
 * The common tests: one for each case of tests/common/cases.txt, under the
 * same name in every language (docs/testing.md#the-common-tests). Those that
 * were here before are in the other programs. tests/c.rs says the
 * environment: KMIP_TEST_CASES is the list, KMIP_TEST_JWT the vectors of
 * docs/jwt/vectors.txt, and KMIP_TEST_PORT a server whose signatures are real.
 */

/* strdup */
#define _POSIX_C_SOURCE 200809L

#include <inttypes.h>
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

/* That the call, whose last argument is `&error`, ends with `expected`. */
#define FAILS(expected, call)                                                 \
    do {                                                                      \
        kmip_error *error = NULL;                                             \
        CHECK((call) == (expected));                                          \
        kmip_error_free(error);                                               \
    } while (0)

/* A client over a transport of the program, which keeps the first message
 * and answers it. */
struct in_memory {
    int sent;
    kmip_item *first;
    /* Whether each Operation of the answer of Query is made an Integer. */
    bool wrong;
    kmip_client *client;
};

static void exchange(void *user, const uint8_t *request, size_t len, kmip_reply *reply)
{
    struct in_memory *on = user;
    kmip_bytes message = {request, len};
    if (on->sent++ == 0) {
        OK(kmip_item_decode(KMIP_ENCODING_TTLV, request, len, NULL, &on->first, &error));
    }
    const kmip_handler handler = KMIP_HANDLER_INIT;
    kmip_buffer answer = KMIP_BUFFER_INIT;
    uint32_t role = 0;
    OK(kmip_respond(&handler, message, NULL, &answer, &role, &error));
    static const uint8_t operation[] = {0x42, 0, 0x5C, 5, 0, 0, 0, 4,
                                        0,    0, 0,    KMIP_OPERATION_DISCOVER_VERSIONS};
    for (size_t at = 0; on->wrong && at + sizeof operation <= answer.len; at++) {
        /* It comes after the two of the batch items. */
        if (memcmp(answer.data + at, operation, sizeof operation) == 0) {
            answer.data[at + 3] = 2;
            on->wrong = false;
        }
    }
    kmip_reply_set(reply, answer.data, answer.len);
    kmip_buffer_free(&answer);
}

static void open_in(struct in_memory *on, uint32_t version)
{
    kmip_transport transport = KMIP_TRANSPORT_INIT;
    transport.user = on;
    transport.exchange = exchange;
    OK(kmip_client_over(&transport, version, &on->client, &error));
}

static void open_in_memory(struct in_memory *on)
{
    open_in(on, KMIP_VERSION_2_1);
}

static void close_in_memory(struct in_memory *on)
{
    kmip_client_free(on->client);
    kmip_item_free(on->first);
}

/* Whether the request `index` of the first message has the identifier
 * `expected`; null, none. */
static bool has_identifier(const struct in_memory *on, size_t index, const char *expected)
{
    size_t seen = 0;
    for (size_t at = 0; at < kmip_item_count(on->first); at++) {
        const kmip_item *each = kmip_item_at(on->first, at);
        if (kmip_item_tag(each) != KMIP_TAG_BATCH_ITEM || seen++ != index) {
            continue;
        }
        const kmip_item *payload = kmip_item_child(each, KMIP_TAG_REQUEST_PAYLOAD);
        const kmip_item *identifier = kmip_item_child(payload, KMIP_TAG_UNIQUE_IDENTIFIER);
        if (identifier == NULL || expected == NULL) {
            return identifier == NULL && expected == NULL;
        }
        const kmip_bytes text = kmip_item_get_text(identifier);
        return text.len == strlen(expected) && memcmp(text.data, expected, text.len) == 0;
    }
    return false;
}

static size_t add(kmip_batch *batch, uint32_t operation, const void *request)
{
    size_t receipt = 0;
    OK(kmip_batch_add(batch, operation, request, &receipt, &error));
    return receipt;
}

static size_t add_discover_versions(kmip_batch *batch)
{
    const kmip_discover_versions_request request = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
    return add(batch, KMIP_OPERATION_DISCOVER_VERSIONS, &request);
}

static kmip_status discover_versions(kmip_client *client, kmip_error **error)
{
    const kmip_discover_versions_request request = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
    kmip_discover_versions_response response = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
    const kmip_status status = kmip_discover_versions(client, &request, &response, error);
    kmip_response_free(&response);
    return status;
}

/* Items, structures and requests. */

/* A Big Integer of the fewest bytes of the two's complement of `number`. */
static kmip_item *item_of_number(int64_t number)
{
    uint8_t digits[8];
    size_t at = sizeof digits;
    digits[--at] = (uint8_t)number;
    for (int64_t rest = number >> 7; rest != 0 && rest != -1; rest >>= 8) {
        digits[--at] = (uint8_t)(rest >> 1);
    }
    return kmip_item_big_integer(KMIP_TAG_COMMENT, digits + at, sizeof digits - at);
}

static kmip_item *item_of(const char *type, const char *value)
{
    const uint32_t tag = KMIP_TAG_COMMENT;
    uint8_t bytes[FIELD];
    const size_t len = unhex(strspn(value, "0123456789abcdef") % 2 == 0 ? value : "-", bytes);
    const char *text = (const char *)bytes;
#define IS(name) (strcmp(type, name) == 0)
    return IS("integer")          ? kmip_item_integer(tag, (int32_t)strtol(value, NULL, 10))
           : IS("long")           ? kmip_item_long_integer(tag, strtoll(value, NULL, 10))
           : IS("big")            ? kmip_item_big_integer(tag, bytes, len)
           : IS("number")         ? item_of_number(strtoll(value, NULL, 10))
           : IS("enumeration")    ? kmip_item_enumeration(tag, (uint32_t)strtoul(value, NULL, 10))
           : IS("boolean")        ? kmip_item_boolean(tag, strcmp(value, "true") == 0)
           : IS("text")           ? kmip_item_text_of(tag, KMIP_ITEM_TYPE_TEXT_STRING, text, len)
           : IS("bytes")          ? kmip_item_bytes(tag, bytes, len)
           : IS("date")           ? kmip_item_date_time(tag, strtoll(value, NULL, 10))
           : IS("interval")       ? kmip_item_interval(tag, (uint32_t)strtoul(value, NULL, 10))
           : IS("date-micros")    ? kmip_item_date_time_extended(tag, strtoll(value, NULL, 10))
           : IS("identifier")     ? kmip_item_text_of(tag, KMIP_ITEM_TYPE_IDENTIFIER, text, len)
           : IS("reference")      ? kmip_item_text_of(tag, KMIP_ITEM_TYPE_REFERENCE, text, len)
           : IS("name-reference") ? kmip_item_text_of(tag, KMIP_ITEM_TYPE_NAME_REFERENCE, text, len)
                                  : NULL;
}

static bool says(const kmip_item *item, const char *type, const char *value)
{
    int32_t integer = 0;
    int64_t number = 0;
    uint32_t code = 0;
    bool yes = false;
    if (IS("integer")) {
        return kmip_item_get_integer(item, &integer) && integer == strtol(value, NULL, 10);
    } else if (IS("long")) {
        return kmip_item_get_long_integer(item, &number) && number == strtoll(value, NULL, 10);
    } else if (IS("enumeration")) {
        return kmip_item_get_enumeration(item, &code) && code == strtoul(value, NULL, 10);
    } else if (IS("boolean")) {
        return kmip_item_get_boolean(item, &yes) && yes == (strcmp(value, "true") == 0);
    } else if (IS("date") || IS("date-micros")) {
        return kmip_item_get_date_time(item, &number) && number == strtoll(value, NULL, 10);
    } else if (IS("interval")) {
        return kmip_item_get_interval(item, &code) && code == strtoul(value, NULL, 10);
    }
    uint8_t bytes[FIELD];
    const size_t len = unhex(value, bytes);
    const kmip_bytes read =
        IS("big") || IS("bytes") ? kmip_item_get_bytes(item) : kmip_item_get_text(item);
    return read.data != NULL && read.len == len && memcmp(read.data, bytes, len) == 0;
#undef IS
}

static bool encodes(const kmip_item *item, const char *digits)
{
    uint8_t bytes[FIELD];
    const size_t len = unhex(digits, bytes);
    kmip_buffer written = KMIP_BUFFER_INIT;
    OK(kmip_item_encode(item, KMIP_ENCODING_TTLV, NULL, &written, &error));
    const bool same = written.len == len && memcmp(written.data, bytes, len) == 0;
    kmip_buffer_free(&written);
    return same;
}

static void written_and_read(const row *row)
{
    kmip_item *item = item_of(row->field[0], row->field[1]), *read = NULL;
    CHECK(item != NULL && encodes(item, row->field[2]));
    uint8_t bytes[FIELD];
    const size_t len = unhex(row->field[2], bytes);
    OK(kmip_item_decode(KMIP_ENCODING_TTLV, bytes, len, NULL, &read, &error));
    CHECK(says(read, row->field[0], row->field[1]) && encodes(read, row->field[2]));
    kmip_item_free(item);
    kmip_item_free(read);
}

static void common_item_written_and_read(void)
{
    rows("item_written_and_read", written_and_read);
}

static void equal_to_another(const row *row)
{
    kmip_item *one = item_of(row->field[0], row->field[1]);
    kmip_item *other = item_of(row->field[2], row->field[3]);
    const bool equal = strcmp(row->field[4], "equal") == 0;
    CHECK(kmip_item_equal(one, other) == equal && !kmip_item_equal(one, NULL));
    kmip_item *within = kmip_item_structure(KMIP_TAG_ATTRIBUTES);
    kmip_item *beside = kmip_item_structure(KMIP_TAG_ATTRIBUTES);
    CHECK(kmip_item_add(within, one) && kmip_item_add(beside, other));
    CHECK(kmip_item_equal(within, beside) == equal);
    kmip_item_free(within);
    kmip_item_free(beside);
}

static void common_item_equal_to_another(void)
{
    rows("item_equal_to_another", equal_to_another);
    CHECK(kmip_item_equal(NULL, NULL));
}

static void read_within_limits(const row *row)
{
    uint8_t bytes[FIELD];
    const size_t len = unhex(row->field[0], bytes);
    kmip_item *item = NULL;
    kmip_error *error = NULL;
    const kmip_status status =
        kmip_item_decode(KMIP_ENCODING_TTLV, bytes, len,
                         &(const kmip_reading){.size = sizeof(kmip_reading), .max_message_size = strtoul(row->field[1], NULL, 10), .max_depth = strtoul(row->field[2], NULL, 10), .max_message_items = strtoul(row->field[3], NULL, 10)},
                         &item, &error);
    if (strcmp(row->field[4], "read") == 0) {
        CHECK(status == KMIP_STATUS_OK && item != NULL);
    } else {
        char words[FIELD];
        snprintf(words, sizeof words, "%s", row->field[4]);
        for (char *each = words; *each != '\0'; each++) {
            *each = *each == '_' ? ' ' : *each;
        }
        CHECK(status != KMIP_STATUS_OK && strstr(kmip_error_message(error), words) != NULL);
    }
    kmip_error_free(error);
    kmip_item_free(item);
}

static void common_item_read_within_limits(void)
{
    rows("item_read_within_limits", read_within_limits);
}

/* The text of an item for a person, without what may be a secret; for the
 * caller to free. */
static char *shown(const uint8_t *bytes, size_t len)
{
    kmip_item *item = NULL;
    OK(kmip_item_decode(KMIP_ENCODING_TTLV, bytes, len, NULL, &item, &error));
    char *text = kmip_item_describe(item, NULL);
    CHECK(text != NULL && strstr(text, "hidden") != NULL && strstr(text, "s3cr3t") == NULL);
    kmip_item_free(item);
    return text;
}

static void shown_to_a_person(const row *row)
{
    uint8_t bytes[FIELD];
    const size_t len = unhex(row->field[0], bytes);
    kmip_string_free(shown(bytes, len));
    if (strlen(row->field[0]) != 32) {
        return;
    }
    /* That of the first line, after many others. */
    enum { MANY = 50000 };
    const size_t inside = MANY * 8 + len;
    uint8_t *many = malloc(8 + inside);
    CHECK(many != NULL);
    const uint8_t start[] = {0x42, 0x01, 0x25, 1, (uint8_t)(inside >> 24), (uint8_t)(inside >> 16),
                             (uint8_t)(inside >> 8), (uint8_t)inside};
    static const uint8_t nothing[] = {0x42, 0, 0xC2, 8, 0, 0, 0, 0};
    memcpy(many, start, sizeof start);
    for (size_t index = 1; index <= MANY; index++) {
        memcpy(many + index * 8, nothing, sizeof nothing);
    }
    memcpy(many + 8 + MANY * 8, bytes, len);
    char *text = shown(many, 8 + inside);
    free(many);
    size_t lines = 0;
    for (const char *each = strchr(text, '\n'); each[1] != '\0'; each = strchr(each + 1, '\n')) {
        lines++;
    }
    char last[80];
    snprintf(last, sizeof last, "\n... (cut at 1 MiB, %zu items not shown whole)\n",
             MANY + 2 - lines);
    CHECK(strlen(text) > strlen(last) && strcmp(text + strlen(text) - strlen(last), last) == 0);
    kmip_string_free(text);
}

static void common_item_shown_to_a_person(void)
{
    rows("item_shown_to_a_person", shown_to_a_person);
}

/* A server that asks once, and what it is answered. */
struct asking {
    uint8_t request[FIELD];
    size_t len;
    bool refused;
};

/* The exchange of roles, before it asks. */
static void agrees(void *user, const uint8_t *request, size_t len, kmip_reply *reply)
{
    (void)user;
    const kmip_handler handler = KMIP_HANDLER_INIT;
    kmip_buffer answer = KMIP_BUFFER_INIT;
    uint32_t role = 0;
    OK(kmip_respond(&handler, (kmip_bytes){request, len}, NULL, &answer, &role, &error));
    kmip_reply_set(reply, answer.data, answer.len);
    kmip_buffer_free(&answer);
}

static void asks(void *user, kmip_reply *reply)
{
    struct asking *asking = user;
    if (asking->len > 0) {
        kmip_reply_set(reply, asking->request, asking->len);
    }
    asking->len = 0;
}

static void is_answered(void *user, const uint8_t *response, size_t len, kmip_reply *failure)
{
    (void)failure;
    struct asking *asking = user;
    static const char said[] = "item limit";
    for (size_t at = 0; at + sizeof said - 1 <= len; at++) {
        asking->refused |= memcmp(response + at, said, sizeof said - 1) == 0;
    }
}

static void of_too_many_items(const row *row)
{
    for (size_t most = 0; most <= 2; most += 2) {
        struct asking asking = {.len = 0};
        asking.len = unhex(row->field[0], asking.request);
        kmip_transport transport = KMIP_TRANSPORT_INIT;
        transport.user = &asking;
        transport.exchange = agrees;
        transport.receive = asks;
        transport.reply = is_answered;
        transport.max_message_items = most;
        kmip_client *client = NULL;
        OK(kmip_client_over(&transport, KMIP_VERSION_2_1, &client, &error));
        const kmip_handler handler = KMIP_HANDLER_INIT;
        OK(kmip_client_serve(client, &handler, NULL, &error));
        CHECK(asking.refused == (most == 2));
        kmip_client_free(client);
    }
}

static void respond_to_items(const row *row)
{
    uint8_t request[FIELD];
    const size_t len = unhex(row->field[0], request);
    const kmip_handler handler = KMIP_HANDLER_INIT;
    for (size_t most = 0; most <= 2; most += 2) {
        kmip_buffer answer = KMIP_BUFFER_INIT;
        OK(kmip_respond(&handler, (kmip_bytes){request, len},
                        &(const kmip_responding){.size = sizeof(kmip_responding), .max_message_items = most},
                        &answer, NULL, &error));
        kmip_item *item = NULL;
        OK(kmip_item_decode(KMIP_ENCODING_TTLV, answer.data, answer.len, NULL, &item, &error));
        char *text = kmip_item_describe(item, NULL);
        CHECK((strstr(text, "item limit") != NULL) == (most == 2));
        CHECK((strstr(text, "OperationFailed") != NULL) == (most == 2));
        kmip_string_free(text);
        kmip_item_free(item);
        kmip_buffer_free(&answer);
    }
}

static void common_respond_to_so_many_items(void)
{
    rows("respond_to_so_many_items", respond_to_items);
}

/* What the handler does, and how many times it was called. */
struct answers {
    const char *word;
    int calls;
};

static bool word(void *user, const char *is)
{
    return strcmp(((const struct answers *)user)->word, is) == 0;
}

/* What an answer with a tag of KMIP as an extension has; read after the function
 * returns. */
static kmip_item *of_kmip;

static kmip_item_list extension_of_kmip(void)
{
    return (kmip_item_list){(const kmip_item *const *)&of_kmip, 1};
}

/* The reason of the handler that refuses all, and 0 of the others. */
static uint32_t refuses(void *user, kmip_refusal *refusal)
{
    const int calls = ++((struct answers *)user)->calls;
    if (!word(user, "refuses") && !(word(user, "once") && calls > 1)) {
        return 0;
    }
    kmip_refusal_set_message(refusal, "not now");
    return KMIP_RESULT_REASON_PERMISSION_DENIED;
}

static uint32_t takes_put(void *user, const kmip_put_request *put, kmip_refusal *refusal)
{
    (void)put;
    return refuses(user, refusal);
}

static uint32_t answers_query(void *user, const kmip_query_request *request, uint32_t version,
                              kmip_query_response *response, kmip_refusal *refusal)
{
    static const char *const namespaces[] = {"ns"};
    static const uint32_t masks[] = {1};
    /* What is given is read after this returns: freed when the next one asks. */
    static kmip_item *item;
    (void)request, (void)version;
    kmip_item_free(item);
    item = NULL;
    if (word(user, "other")) {
        response->vendor_identification = "Example";
    } else if (word(user, "namespaces")) {
        response->application_namespaces = (kmip_text_list){namespaces, 1};
    } else if (word(user, "defaults")) {
        item = kmip_item_structure(KMIP_TAG_DEFAULTS_INFORMATION);
        response->defaults_information = item;
    } else if (word(user, "masks")) {
        response->protection_storage_masks = (kmip_u32_list){masks, 1};
    } else if (word(user, "credentials")) {
        item = kmip_item_structure(KMIP_TAG_CREDENTIAL_INFORMATION);
        kmip_item_add(item, kmip_item_enumeration(KMIP_TAG_CREDENTIAL_TYPE, 1));
        response->credential_information = item;
    } else if (word(user, "kmip-tag")) {
        response->extensions = extension_of_kmip();
    }
    return refuses(user, refusal);
}

static uint32_t answers_versions(void *user, const kmip_discover_versions_request *request,
                                 uint32_t version, kmip_discover_versions_response *response,
                                 kmip_refusal *refusal)
{
    (void)request, (void)version;
    if (word(user, "other")) {
        response->protocol_versions.items += 1;
        response->protocol_versions.count = 1;
    } else if (word(user, "kmip-tag")) {
        response->extensions = extension_of_kmip();
    } else if (word(user, "stranger")) {
        static kmip_item *newest;
        if (newest == NULL) {
            newest = kmip_item_structure(KMIP_TAG_PROTOCOL_VERSION);
            kmip_item_add(newest, kmip_item_integer(KMIP_TAG_PROTOCOL_VERSION_MAJOR, 3));
            kmip_item_add(newest, kmip_item_integer(KMIP_TAG_PROTOCOL_VERSION_MINOR, 0));
        }
        response->protocol_versions = (kmip_item_list){(const kmip_item *const *)&newest, 1};
    }
    return refuses(user, refusal);
}

static uint32_t answers_role(void *user, const kmip_set_endpoint_role_request *request,
                             uint32_t version, kmip_set_endpoint_role_response *response,
                             kmip_refusal *refusal)
{
    (void)request, (void)version;
    if (word(user, "other")) {
        response->endpoint_role = KMIP_ENDPOINT_ROLE_SERVER;
    } else if (word(user, "unknown")) {
        response->endpoint_role = 0x80000001;
    } else if (word(user, "kmip-tag")) {
        response->extensions = extension_of_kmip();
    }
    return refuses(user, refusal);
}

static void answers_of(const row *row)
{
    kmip_handler handler = KMIP_HANDLER_INIT;
    struct answers answers = {row->field[0], 0};
    handler.user = &answers;
    handler.on_put = takes_put;
    handler.on_query = answers_query;
    handler.on_discover_versions = answers_versions;
    handler.on_set_endpoint_role = answers_role;
    uint8_t request[FIELD];
    const size_t len = unhex(row->field[1], request);
    const int64_t now = 1700000000;
    kmip_buffer answer = KMIP_BUFFER_INIT;
    uint32_t role = 0;
    OK(kmip_respond(&handler, (kmip_bytes){request, len},
                    &(const kmip_responding){.size = sizeof(kmip_responding), .time_stamp = &now},
                    &answer, &role, &error));
    uint8_t expected[FIELD];
    const size_t size = unhex(row->field[2], expected);
    CHECK(answer.len == size && memcmp(answer.data, expected, size) == 0);
    const bool client = strcmp(row->field[3], "client") == 0;
    CHECK(role == (client ? KMIP_ENDPOINT_ROLE_CLIENT : KMIP_ENDPOINT_ROLE_SERVER));
    CHECK(answers.calls == atoi(row->field[4]));
    kmip_buffer_free(&answer);
}

static void common_answers_of_a_handler(void)
{
    of_kmip = kmip_item_text(KMIP_TAG_APPLICATION_NAMESPACE, "ns");
    rows("answers_of_a_handler", answers_of);
    kmip_query_response last = KMIP_QUERY_RESPONSE_INIT;
    struct answers none = {"", 0};
    answers_query(&none, NULL, 0, &last, NULL); /* which frees the last item */
    kmip_item_free(of_kmip);
}

static void common_message_of_too_many_items(void)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = (uint16_t)atoi(getenv("KMIP_TEST_PORT"));
    options.ca_file = getenv("KMIP_TEST_CA");
    options.certificate_file = getenv("KMIP_TEST_CERT");
    options.key_file = getenv("KMIP_TEST_KEY");
    options.max_message_items = 2;
    kmip_client *client = NULL;
    kmip_error *refused = NULL;
    CHECK(kmip_connect(&options, &client, &refused) == KMIP_STATUS_INVALID_RESPONSE);
    CHECK(kmip_error_get_values(refused)->ttlv_problem == KMIP_TTLV_PROBLEM_TOO_MANY_ITEMS);
    kmip_error_free(refused);
    options.max_message_items = 0;
    OK(kmip_connect(&options, &client, &error));
    kmip_client_free(client);
    rows("message_of_too_many_items", of_too_many_items);
}

static void pkcs11_by_its_name(const row *row)
{
    const uint32_t encoding =
        strcmp(row->field[0], "xml") == 0 ? KMIP_ENCODING_XML : KMIP_ENCODING_JSON;
    uint8_t text[FIELD];
    const size_t len = unhex(row->field[1], text);
    kmip_item *item = NULL;
    if (strcmp(row->field[3], "refused") == 0) {
        FAILS(KMIP_STATUS_INVALID_ARGUMENT, kmip_item_decode(encoding, text, len, NULL, &item,
                                                             &error));
        return;
    }
    OK(kmip_item_decode(encoding, text, len, NULL, &item, &error));
    CHECK(encodes(item, row->field[2]));
    kmip_buffer written = KMIP_BUFFER_INIT;
    OK(kmip_item_encode(item, encoding, NULL, &written, &error));
    char again[FIELD];
    snprintf(again, sizeof again, "%.*s", (int)written.len, (const char *)written.data);
    CHECK(strstr(again, row->field[3]) != NULL);
    kmip_buffer_free(&written);
    kmip_item_free(item);
}

static void common_item_of_pkcs11_by_its_name(void)
{
    rows("item_of_pkcs11_by_its_name", pkcs11_by_its_name);
}

static void common_item_text_that_is_no_text(void)
{
    CHECK(kmip_item_text(KMIP_TAG_COMMENT, "a\xff") == NULL);
    struct in_memory on = {0};
    open_in_memory(&on);
    kmip_destroy_request request = KMIP_DESTROY_REQUEST_INIT;
    request.unique_identifier.text = "a\xff";
    kmip_destroy_response response = KMIP_DESTROY_RESPONSE_INIT;
    FAILS(KMIP_STATUS_INVALID_ARGUMENT, kmip_destroy(on.client, &request, &response, &error));
    CHECK(on.sent == 0);
    close_in_memory(&on);
}

static bool is_key(const kmip_id *id)
{
    return id->text != NULL && strcmp(id->text, "a-key") == 0;
}

/* Reads `item` as the payload of `row`, and makes an item of what was read. */
static kmip_item *there_and_back(const row *row, const kmip_item *item)
{
    kmip_item *made = NULL;
    kmip_owner *owner = NULL;
    if (strcmp(row->field[0], "get-request") == 0) {
        kmip_get_request get = KMIP_GET_REQUEST_INIT;
        OK(kmip_request_from_item(KMIP_OPERATION_GET, item, KMIP_VERSION_2_1, &get, &owner, &error));
        CHECK(is_key(&get.unique_identifier));
        OK(kmip_request_to_item(KMIP_OPERATION_GET, &get, KMIP_VERSION_2_1, &made, &error));
        kmip_owner_free(owner);
        kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
        kmip_get_response answer = KMIP_GET_RESPONSE_INIT;
        owner = NULL;
        FAILS(KMIP_STATUS_INVALID_ARGUMENT,
              kmip_request_from_item(KMIP_OPERATION_CREATE, item, KMIP_VERSION_2_1, &create, &owner,
                                     &error));
        CHECK(owner == NULL);
        FAILS(KMIP_STATUS_INVALID_ARGUMENT,
              kmip_response_from_item(KMIP_OPERATION_GET, item, KMIP_VERSION_2_1, &answer, &error));
        CHECK(answer.owner == NULL);
    } else if (strcmp(row->field[0], "encrypt-request") == 0) {
        kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
        OK(kmip_request_from_item(KMIP_OPERATION_ENCRYPT, item, KMIP_VERSION_2_1, &encrypt, &owner,
                                  &error));
        CHECK(is_key(&encrypt.unique_identifier));
        OK(kmip_request_to_item(KMIP_OPERATION_ENCRYPT, &encrypt, KMIP_VERSION_2_1, &made, &error));
        kmip_owner_free(owner);
    } else if (strcmp(row->field[0], "get-response") == 0) {
        kmip_get_response get = KMIP_GET_RESPONSE_INIT;
        OK(kmip_response_from_item(KMIP_OPERATION_GET, item, KMIP_VERSION_2_1, &get, &error));
        CHECK(is_key(&get.unique_identifier));
        OK(kmip_response_to_item(KMIP_OPERATION_GET, &get, KMIP_VERSION_2_1, &made, &error));
        kmip_response_free(&get);
    } else {
        kmip_encrypt_response encrypt = KMIP_ENCRYPT_RESPONSE_INIT;
        OK(kmip_response_from_item(KMIP_OPERATION_ENCRYPT, item, KMIP_VERSION_2_1, &encrypt, &error));
        CHECK(is_key(&encrypt.unique_identifier));
        CHECK(encrypt.extensions.count == 1);
        OK(kmip_response_to_item(KMIP_OPERATION_ENCRYPT, &encrypt, KMIP_VERSION_2_1, &made, &error));
        kmip_response_free(&encrypt);
    }
    return made;
}

static void payload_as_an_item(const row *row)
{
    uint8_t bytes[FIELD];
    const size_t len = unhex(row->field[1], bytes);
    kmip_item *item = NULL;
    OK(kmip_item_decode(KMIP_ENCODING_TTLV, bytes, len, NULL, &item, &error));
    kmip_item *made = there_and_back(row, item);
    kmip_buffer again = KMIP_BUFFER_INIT;
    OK(kmip_item_encode(made, KMIP_ENCODING_TTLV, NULL, &again, &error));
    CHECK(again.len == len && memcmp(again.data, bytes, len) == 0);
    kmip_buffer_free(&again);
    kmip_item_free(made);
    kmip_item_free(item);
}

static void common_payload_as_an_item(void)
{
    rows("payload_as_an_item", payload_as_an_item);
    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier.text = "a name";
    get.unique_identifier.kind = KMIP_ID_NAME;
    kmip_item *made = NULL;
    kmip_error *error = NULL;
    CHECK(kmip_request_to_item(KMIP_OPERATION_GET, &get, KMIP_VERSION_2_1, &made, &error) ==
          KMIP_STATUS_INVALID_REQUEST);
    CHECK(made == NULL && kmip_error_is_not_in_version(error));
    kmip_error_free(error);
}

static void name_of_the_standard(const row *row)
{
    char name[FIELD];
    unhex(row->field[1], (uint8_t *)name);
    const bool none = strcmp(row->field[2], "-") == 0;
    const uint32_t expected = none ? 0 : (uint32_t)strtoul(row->field[2], NULL, 16);
    if (strcmp(row->field[0], "tag") == 0) {
        CHECK(kmip_tag_from_name(name) == expected);
        return;
    }
    const uint32_t tag = (uint32_t)strtoul(row->field[0], NULL, 16);
    uint32_t value = 0x7777;
    CHECK(kmip_value_from_name(tag, name, &value) == !none);
    CHECK(value == (none ? 0x7777 : expected));
    const uint32_t versions[] = {KMIP_VERSION_2_0, KMIP_VERSION_2_1, KMIP_VERSION_3_0};
    const char *names[] = {"2.0", "2.1", "3.0"};
    for (size_t at = 0; at < 3; at++) {
        if (!none) {
            CHECK(kmip_value_in_version(tag, value, versions[at]) ==
                  (strstr(row->field[3], names[at]) != NULL));
        }
        CHECK(!kmip_value_in_version(tag, 0x7777, versions[at]));
    }
}

static void common_names_of_the_standard(void)
{
    rows("names_of_the_standard", name_of_the_standard);
}

/* Whether `name` is the text of a field in hexadecimal; `-` is a null. */
static bool is_name(const char *name, const char *field)
{
    char expected[FIELD];
    unhex(field, (uint8_t *)expected);
    return strcmp(field, "-") == 0 ? name == NULL : name != NULL && strcmp(name, expected) == 0;
}

static void name_in_json_and_xml(const row *row)
{
    const uint32_t number = (uint32_t)strtoul(row->field[1], NULL, 16);
    if (strcmp(row->field[0], "tag") == 0) {
        CHECK(is_name(kmip_tag_name(number), row->field[2]));
        CHECK(is_name(kmip_tag_wire_name(number), row->field[3]));
    } else if (strcmp(row->field[0], "list") == 0) {
        char found[FIELD] = "-";
        uint32_t value = 0;
        size_t len = 0;
        for (size_t at = 0; at < kmip_value_count(number); at++) {
            CHECK(kmip_value_at(number, at, &value));
            len += (size_t)snprintf(found + len, sizeof found - len, "%s%" PRIx32, at == 0 ? "" : ",", value);
        }
        CHECK(strcmp(found, row->field[2]) == 0);
        CHECK(!kmip_value_at(number, kmip_value_count(number), &value));
    } else {
        const uint32_t tag = (uint32_t)strtoul(row->field[0], NULL, 16);
        CHECK(is_name(kmip_value_name(tag, number), row->field[2]));
        CHECK(is_name(kmip_value_wire_name(tag, number), row->field[3]));
    }
}

static void common_names_in_json_and_xml(void)
{
    rows("names_in_json_and_xml", name_in_json_and_xml);
    uint32_t last = 0;
    for (size_t at = 0; at < kmip_tag_count(); at++) {
        const uint32_t tag = kmip_tag_at(at);
        CHECK(tag > last && kmip_tag_from_name(kmip_tag_wire_name(tag)) == tag);
        last = tag;
        for (size_t of = 0; of < kmip_value_count(tag); of++) {
            uint32_t value = 0, again = 0;
            CHECK(kmip_value_at(tag, of, &value));
            CHECK(kmip_value_from_name(tag, kmip_value_wire_name(tag, value), &again) && again == value);
        }
    }
    CHECK(last != 0 && kmip_tag_at(kmip_tag_count()) == 0);
}

static bool is_byte(kmip_bytes bytes, uint8_t expected)
{
    return bytes.len == 1 && bytes.data[0] == expected;
}

static void message_written(const char *line)
{
    static const uint8_t one = 1;
    kmip_credential_username_and_password ana = KMIP_CREDENTIAL_USERNAME_AND_PASSWORD_INIT;
    ana.username = "ana";
    ana.password = "a-word";
    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier.text = "a-key";
    kmip_item *credential = NULL, *payload = NULL;
    OK(kmip_credential_username_and_password_to_item(&ana, &credential, &error));
    OK(kmip_request_to_item(KMIP_OPERATION_DESTROY, &destroy, KMIP_VERSION_2_1, &payload, &error));
    const int32_t maximum = 4096;
    const bool yes = true;
    const int64_t stamp = 1700000000;
    const uint32_t attestation = KMIP_ATTESTATION_TYPE_TPM_QUOTE;
    const kmip_item *credentials[] = {credential};
    kmip_request_header header = KMIP_REQUEST_HEADER_INIT;
    header.version = KMIP_VERSION_2_1;
    header.maximum_response_size = &maximum;
    header.client_correlation_value = "a-call";
    header.server_correlation_value = "a-log";
    header.asynchronous_indicator = KMIP_ASYNCHRONOUS_INDICATOR_OPTIONAL;
    header.attestation_capable_indicator = &yes;
    header.attestation_types = (kmip_u32_list){&attestation, 1};
    header.credentials = (kmip_item_list){credentials, 1};
    header.batch_error_continuation_option = KMIP_BATCH_ERROR_CONTINUATION_OPTION_CONTINUE;
    header.batch_order_option = &yes;
    header.time_stamp = &stamp;

    const kmip_item *fields[] = {kmip_item_at(payload, 0)};
    kmip_request_batch_item item = KMIP_REQUEST_BATCH_ITEM_INIT;
    item.operation = KMIP_OPERATION_DESTROY;
    item.unique_batch_item_id = (kmip_bytes){&one, 1};
    item.payload = (kmip_item_list){fields, 1};
    const kmip_request_batch_item *items[] = {&item};
    kmip_request_message request = KMIP_REQUEST_MESSAGE_INIT;
    request.header = &header;
    kmip_item *message = NULL;
    FAILS(KMIP_STATUS_INVALID_REQUEST, kmip_request_message_to_item(&request, &message, &error));
    request.batch_items = (kmip_request_batch_item_list){items, 1};
    OK(kmip_request_message_to_item(&request, &message, &error));
    kmip_item_free(credential);
    kmip_item_free(payload);
    kmip_buffer written = KMIP_BUFFER_INIT;
    OK(kmip_item_encode(message, KMIP_ENCODING_TTLV, NULL, &written, &error));
    static uint8_t expected[FIELD];
    const size_t len = unhex(line, expected);
    CHECK(written.len == len && memcmp(written.data, expected, len) == 0);
    kmip_buffer_free(&written);
    kmip_item_free(message);
}

static void message_read(const char *line)
{
    static uint8_t data[FIELD];
    const size_t len = unhex(line, data);
    kmip_item *message = NULL;
    OK(kmip_item_decode(KMIP_ENCODING_TTLV, data, len, NULL, &message, &error));
    kmip_response_message response = KMIP_RESPONSE_MESSAGE_INIT;
    OK(kmip_response_message_from_item(message, &response, &error));
    kmip_item_free(message);
    const kmip_response_header *header = response.header;
    CHECK(header != NULL && response.batch_items.count == 1);
    if (!header || response.batch_items.count != 1) {
        kmip_response_message_free(&response);
        return;
    }
    CHECK(header->version == KMIP_VERSION_2_1 && header->time_stamp == 1700000000);
    CHECK(header->nonce && is_byte(header->nonce->id, 10) && is_byte(header->nonce->value, 11));
    CHECK(is_byte(header->server_hashed_password, 12));
    CHECK(header->attestation_types.count == 1 &&
          header->attestation_types.items[0] == KMIP_ATTESTATION_TYPE_TPM_QUOTE);
    CHECK(header->client_correlation_value && strcmp(header->client_correlation_value, "a-call") == 0);
    CHECK(header->server_correlation_value && strcmp(header->server_correlation_value, "a-log") == 0);
    const kmip_response_batch_item *item = response.batch_items.items[0];
    CHECK(item->operation == KMIP_OPERATION_DESTROY);
    CHECK(is_byte(item->unique_batch_item_id, 1));
    CHECK(item->result_status == KMIP_RESULT_STATUS_SUCCESS);
    kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
    OK(kmip_response_from_item(KMIP_OPERATION_DESTROY, item->payload, header->version, &destroyed, &error));
    kmip_response_message_free(&response);
    CHECK(destroyed.unique_identifier.text != NULL && strcmp(destroyed.unique_identifier.text, "a-key") == 0);
    kmip_response_free(&destroyed);
}

static void message_line(const row *row)
{
    static int line = 0;
    (line++ == 0 ? message_written : message_read)(row->field[0]);
}

static void common_message_with_its_header(void)
{
    rows("message_with_its_header", message_line);
}

static void missing_or_unexpected(const row *row)
{
    uint8_t bytes[FIELD];
    const size_t len = unhex(row->field[0], bytes);
    kmip_item *item = NULL;
    OK(kmip_item_decode(KMIP_ENCODING_TTLV, bytes, len, NULL, &item, &error));
    kmip_name name = KMIP_NAME_INIT;
    kmip_error *error = NULL;
    CHECK(kmip_name_from_item(item, &name, &error) != KMIP_STATUS_OK);
    const kmip_error_values *values = kmip_error_get_values(error);
    CHECK(values != NULL && values->tag == strtoul(row->field[1], NULL, 16));
    CHECK(values != NULL && values->missing == (strcmp(row->field[2], "missing") == 0));
    CHECK(values != NULL && values->unexpected == (strcmp(row->field[2], "unexpected") == 0));
    kmip_error_free(error);
    kmip_name_free(&name);
    kmip_item_free(item);
}

/* The item of the line as the type it says, and that as an item. */
static kmip_status type_again(const char *type, const kmip_item *item, kmip_item **made, kmip_error **failure)
{
#define AGAIN(line, name, NAME)                                                                    \
    if (strcmp(type, line) == 0) {                                                                 \
        kmip_##name value = KMIP_##NAME##_INIT;                                                    \
        kmip_status status = kmip_##name##_from_item(item, &value, failure);                       \
        if (status == KMIP_STATUS_OK) {                                                            \
            status = kmip_##name##_to_item(&value, made, failure);                                 \
        }                                                                                          \
        kmip_##name##_free(&value);                                                                \
        return status;                                                                             \
    }
    AGAIN("request_header", request_header, REQUEST_HEADER)
    AGAIN("response_header", response_header, RESPONSE_HEADER)
    AGAIN("request", request_message, REQUEST_MESSAGE)
    AGAIN("response", response_message, RESPONSE_MESSAGE)
#undef AGAIN
    return KMIP_STATUS_INVALID_ARGUMENT;
}

static void message_type(const row *row)
{
    const char *type = row->field[0];
    static uint8_t data[FIELD], expected[FIELD];
    const char *result = row->field[2];
    const size_t len = unhex(row->field[1], data);
    kmip_item *item = NULL, *made = NULL;
    OK(kmip_item_decode(KMIP_ENCODING_TTLV, data, len, NULL, &item, &error));
    if (strcmp(result, "read_only") == 0) {
        kmip_response_message read = KMIP_RESPONSE_MESSAGE_INIT;
        OK(kmip_response_message_from_item(item, &read, &error));
        CHECK(read.batch_items.items[0]->result_status == KMIP_RESULT_STATUS_OPERATION_FAILED);
        CHECK(read.batch_items.items[0]->result_reason == 0);
        kmip_error *failure = NULL;
        CHECK(kmip_response_message_to_item(&read, &made, &failure) == KMIP_STATUS_INVALID_REQUEST);
        CHECK(made == NULL && strstr(kmip_error_message(failure), "Result Reason") != NULL);
        kmip_error_free(failure);
        kmip_response_message_free(&read);
        kmip_item_free(item);
        return;
    }
    if (strcmp(result, "refused") == 0) {
        kmip_error *failure = NULL;
        CHECK(type_again(type, item, &made, &failure) != KMIP_STATUS_OK && made == NULL);
        kmip_error_free(failure);
        kmip_item_free(item);
        return;
    }
    const size_t written_len = unhex(strcmp(result, "same") == 0 ? row->field[1] : result, expected);
    OK(type_again(type, item, &made, &error));
    kmip_item_free(item);
    for (uint32_t encoding = KMIP_ENCODING_TTLV; encoding <= KMIP_ENCODING_XML; encoding++) {
        kmip_buffer text = KMIP_BUFFER_INIT, written = KMIP_BUFFER_INIT;
        kmip_item *read = NULL, *back = NULL;
        OK(kmip_item_encode(made, encoding, NULL, &text, &error));
        OK(kmip_item_decode(encoding, text.data, text.len, NULL, &read, &error));
        OK(type_again(type, read, &back, &error));
        OK(kmip_item_encode(back, KMIP_ENCODING_TTLV, NULL, &written, &error));
        CHECK(written.len == written_len && memcmp(written.data, expected, written_len) == 0);
        kmip_buffer_free(&text);
        kmip_buffer_free(&written);
        kmip_item_free(read);
        kmip_item_free(back);
    }
    kmip_item_free(made);
}

static void common_message_as_its_type(void)
{
    rows("message_as_its_type", message_type);
    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier.text = "a-key";
    kmip_item *wrapper = NULL, *made = NULL;
    OK(kmip_request_to_item(KMIP_OPERATION_DESTROY, &destroy, KMIP_VERSION_2_1, &wrapper, &error));
    const kmip_item *fields[] = {wrapper};
    kmip_request_batch_item wrapped = KMIP_REQUEST_BATCH_ITEM_INIT;
    wrapped.operation = KMIP_OPERATION_DESTROY;
    wrapped.payload = (kmip_item_list){fields, 1};
    FAILS(KMIP_STATUS_INVALID_REQUEST, kmip_request_batch_item_to_item(&wrapped, &made, &error));
    CHECK(made == NULL);
    kmip_item_free(wrapper);
}

static void common_structure_missing_or_unexpected(void)
{
    rows("structure_missing_or_unexpected", missing_or_unexpected);
}

/* Whether the item, written, has these bytes. */
static bool has_bytes(const kmip_item *item, const char *digits)
{
    uint8_t bytes[FIELD];
    const size_t len = unhex(digits, bytes);
    kmip_buffer written = KMIP_BUFFER_INIT;
    OK(kmip_item_encode(item, KMIP_ENCODING_TTLV, NULL, &written, &error));
    bool found = false;
    for (size_t at = 0; !found && at + len <= written.len; at++) {
        found = memcmp(written.data + at, bytes, len) == 0;
    }
    kmip_buffer_free(&written);
    return found;
}

static void adjustment(const row *row)
{
    struct in_memory on = {0};
    open_in_memory(&on);
    uint8_t bytes[FIELD];
    const size_t len = unhex(row->field[1], bytes);
    kmip_item *amount = NULL;
    OK(kmip_item_decode(KMIP_ENCODING_TTLV, bytes, len, NULL, &amount, &error));
    kmip_item *date = kmip_item_attribute_reference(KMIP_TAG_ACTIVATION_DATE);
    kmip_adjust_attribute_request request = KMIP_ADJUST_ATTRIBUTE_REQUEST_INIT;
    request.unique_identifier.text = "a-key";
    request.attribute_reference = date;
    request.adjustment_type = KMIP_ADJUSTMENT_TYPE_INCREMENT;
    request.adjustment_value = amount;
    kmip_adjust_attribute_response response = KMIP_ADJUST_ATTRIBUTE_RESPONSE_INIT;
    kmip_error *error = NULL;
    /* The server of the test does no operation. */
    CHECK(kmip_adjust_attribute(on.client, &request, &response, &error) != KMIP_STATUS_OK);
    kmip_error_free(error);
    kmip_response_free(&response);
    CHECK(on.sent == 1 && has_bytes(on.first, row->field[1]));
    kmip_item_free(date);
    kmip_item_free(amount);
    close_in_memory(&on);
}

static void common_adjustment_of_each_type(void)
{
    rows("adjustment_of_each_type", adjustment);
}

static kmip_status send_vendor_attribute(kmip_client *client, int step, kmip_error **error)
{
    kmip_status status;
    if (step == 0) {
        kmip_attributes *attributes = kmip_attributes_new();
        CHECK(kmip_attributes_add_vendor_attribute(
            attributes, "example", "tier", kmip_item_integer(KMIP_TAG_ATTRIBUTE_VALUE, 365)));
        kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
        request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
        request.attributes = attributes;
        kmip_create_response response = KMIP_CREATE_RESPONSE_INIT;
        status = kmip_create(client, &request, &response, error);
        kmip_response_free(&response);
        kmip_attributes_free(attributes);
        return status;
    }
    kmip_item *reference = kmip_item_vendor_attribute_reference("example", "tier");
    if (step == 1) {
        const kmip_item *references[] = {reference};
        kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
        request.unique_identifier.text = "key";
        request.attribute_references = (kmip_item_list){references, 1};
        kmip_get_attributes_response response = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
        status = kmip_get_attributes(client, &request, &response, error);
        kmip_response_free(&response);
    } else {
        kmip_delete_attribute_request request = KMIP_DELETE_ATTRIBUTE_REQUEST_INIT;
        request.unique_identifier.text = "key";
        request.attribute_reference = reference;
        kmip_delete_attribute_response response = KMIP_DELETE_ATTRIBUTE_RESPONSE_INIT;
        status = kmip_delete_attribute(client, &request, &response, error);
        kmip_response_free(&response);
    }
    kmip_item_free(reference);
    return status;
}

static void vendor_attribute(const row *row)
{
    const char *kind = row->field[0];
    const char *digits = row->field[2];
    const int steps = strcmp(kind, "integer") == 0 ? 1 : 3;
    if (strcmp(kind, "integer") == 0 || strcmp(kind, "reference") == 0) {
        for (int step = steps == 1 ? 0 : 1; step < steps; step++) {
            struct in_memory on = {0};
            open_in_memory(&on);
            kmip_error *error = NULL;
            /* The server of the test does no operation. */
            CHECK(send_vendor_attribute(on.client, step, &error) != KMIP_STATUS_OK);
            kmip_error_free(error);
            CHECK(on.sent == 1 && has_bytes(on.first, digits));
            close_in_memory(&on);
        }
    }
    if (strcmp(kind, "reference") == 0) {
        return;
    }
    const uint32_t tag = KMIP_TAG_ATTRIBUTE_VALUE;
    uint8_t bytes[FIELD];
    kmip_item *values[2];
    for (int each = 0; each < 2; each++) {
        const char *value = row->field[1];
        const size_t len = unhex(strcmp(kind, "text") == 0 || strcmp(kind, "bytes") == 0 ? value : "-",
                                 bytes);
        values[each] = strcmp(kind, "text") == 0 ? kmip_item_text_of(tag, KMIP_ITEM_TYPE_TEXT_STRING,
                                                                     (const char *)bytes, len)
                       : strcmp(kind, "integer") == 0
                           ? kmip_item_integer(tag, (int32_t)strtol(value, NULL, 10))
                       : strcmp(kind, "boolean") == 0 ? kmip_item_boolean(tag, true)
                       : strcmp(kind, "date") == 0
                           ? kmip_item_date_time(tag, strtoll(value, NULL, 10))
                       : strcmp(kind, "bytes") == 0 ? kmip_item_bytes(tag, bytes, len)
                                                    : kmip_item_long_integer(tag, strtoll(value, NULL, 10));
    }
    kmip_attributes *list = kmip_attributes_new();
    CHECK(kmip_attributes_add_vendor_attribute(list, "other", "tier", kmip_item_text(tag, "x")));
    kmip_item *no_value = kmip_item_structure(KMIP_TAG_ATTRIBUTE);
    CHECK(kmip_item_add(no_value, kmip_item_text(KMIP_TAG_VENDOR_IDENTIFICATION, "example")));
    CHECK(kmip_item_add(no_value, kmip_item_text(KMIP_TAG_ATTRIBUTE_NAME, "tier")));
    CHECK(kmip_attributes_add_item(list, no_value));
    CHECK(kmip_attributes_add_vendor_attribute(list, "example", "tier", values[0]));
    CHECK(encodes(kmip_attributes_at(list, 2), digits));
    kmip_item *item = kmip_item_vendor_attribute("example", "tier", values[1]);
    CHECK(encodes(item, digits));
    const kmip_item *read = kmip_attributes_get_vendor_attribute(list, "example", "tier");
    CHECK(read != NULL && kmip_item_tag(read) == tag);
    CHECK(read == kmip_item_child(kmip_attributes_at(list, 2), tag));
    CHECK(kmip_attributes_get_vendor_attribute(list, "example", "other") == NULL);
    kmip_item_free(item);
    CHECK(kmip_item_vendor_attribute("example", "tier", kmip_item_integer(KMIP_TAG_COMMENT, 1)) == NULL);
    CHECK(!kmip_attributes_add_vendor_attribute(list, "example", "tier", NULL));
    kmip_attributes_free(list);
}

static void common_vendor_attribute_by_its_name(void)
{
    rows("vendor_attribute_by_its_name", vendor_attribute);
}

/* The bytes of `request`, and how many messages ended with them, once. */
static uint8_t extended[FIELD];
static size_t extended_len = 0;

struct canned {
    uint8_t answer[FIELD];
    size_t len;
    int sent;
};

static void answer_canned(void *user, const uint8_t *request, size_t len, kmip_reply *reply)
{
    struct canned *with = user;
    size_t first = 0;
    while (first + extended_len <= len && memcmp(request + first, extended, extended_len) != 0) {
        first++;
    }
    CHECK(first + extended_len == len);
    with->sent++;
    kmip_reply_set(reply, with->answer, with->len);
}

static kmip_item *message_extension(const char *vendor, bool critical, kmip_item *field)
{
    const kmip_item *fields[] = {field};
    kmip_message_extension extension = KMIP_MESSAGE_EXTENSION_INIT;
    extension.vendor_identification = vendor;
    extension.criticality_indicator = critical;
    extension.vendor_extension = (kmip_item_list){fields, 1};
    kmip_item *item = NULL;
    OK(kmip_message_extension_to_item(&extension, &item, &error));
    kmip_item_free(field);
    return item;
}

static void message_extensions(const row *row)
{
    if (strcmp(row->field[0], "request") == 0) {
        extended_len = unhex(row->field[1], extended);
        return;
    }
    struct canned with = {.sent = 0};
    with.len = unhex(row->field[1], with.answer);
    kmip_transport transport = KMIP_TRANSPORT_INIT;
    transport.user = &with;
    transport.exchange = answer_canned;
    kmip_client *client = NULL;
    OK(kmip_client_over(&transport, KMIP_VERSION_2_1, &client, &error));
    kmip_item *gold = message_extension("example", false, kmip_item_text(0x540001, "gold"));
    kmip_item *seven = message_extension("acme", true, kmip_item_integer(0x540002, 7));
    const kmip_item *both[] = {gold, seven};

    kmip_call call = KMIP_CALL_INIT;
    call.message_extensions = (kmip_item_list){both, 2};
    kmip_destroy_request request = KMIP_DESTROY_REQUEST_INIT;
    request.unique_identifier.text = "key";
    kmip_destroy_response response = KMIP_DESTROY_RESPONSE_INIT;
    kmip_error *error = NULL;
    const kmip_status status =
        kmip_send_with(client, KMIP_OPERATION_DESTROY, &request, &call, &response, &error);
    kmip_error_free(error);
    error = NULL;
    if (strcmp(row->field[0], "read") == 0) {
        CHECK(status == KMIP_STATUS_OK && response.message_extensions.count == 1);
        kmip_buffer read = KMIP_BUFFER_INIT, expected = KMIP_BUFFER_INIT;
        OK(kmip_item_encode(response.message_extensions.items[0], KMIP_ENCODING_TTLV, NULL,
                            &read, &error));
        OK(kmip_item_encode(gold, KMIP_ENCODING_TTLV, NULL, &expected, &error));
        CHECK(read.len == expected.len && memcmp(read.data, expected.data, read.len) == 0);
        kmip_buffer_free(&read);
        kmip_buffer_free(&expected);
    } else {
        CHECK(status != KMIP_STATUS_OK);
    }
    kmip_response_free(&response);

    kmip_batch *batch = kmip_batch_new(client);
    add(batch, KMIP_OPERATION_DESTROY, &request);
    const size_t second = add(batch, KMIP_OPERATION_DESTROY, &request);
    OK(kmip_batch_set_message_extensions(batch, second, both, 2, &error));
    kmip_batch_results *results = NULL;
    /* The answer has one item: only what was sent matters. */
    (void)kmip_batch_send(batch, &results, &error);
    kmip_error_free(error);
    kmip_batch_results_free(results);
    kmip_batch_free(batch);
    CHECK(with.sent == 2);
    kmip_item_free(gold);
    kmip_item_free(seven);
    kmip_client_free(client);
}

static void common_message_extensions(void)
{
    rows("message_extensions", message_extensions);
}

static void vendor_of_the_program(const row *row)
{
    static const char *const products[] = {"Acme KMS"};
    kmip_naming names = KMIP_NAMING_INIT;
    names.vendors = (kmip_text_list){products, 1};
    names.vendor_names = true;
    uint8_t bytes[FIELD];
    const size_t len = unhex(row->field[0], bytes);
    kmip_item *item = NULL, *back = NULL;
    OK(kmip_item_decode(KMIP_ENCODING_TTLV, bytes, len, NULL, &item, &error));
    kmip_buffer json = KMIP_BUFFER_INIT, again = KMIP_BUFFER_INIT;
    OK(kmip_item_encode(item, KMIP_ENCODING_JSON, &names, &json, &error));
    char text[FIELD] = "";
    snprintf(text, sizeof text, "%.*s", (int)json.len, (const char *)json.data);
    CHECK(strstr(text, row->field[1]) != NULL);
    OK(kmip_item_decode(KMIP_ENCODING_JSON, json.data, json.len,
                        &(const kmip_reading){.size = sizeof(kmip_reading), .names = &names},
                        &back, &error));
    OK(kmip_item_encode(back, KMIP_ENCODING_TTLV, NULL, &again, &error));
    CHECK(again.len == len && memcmp(again.data, bytes, len) == 0);
    kmip_buffer_free(&json);
    kmip_buffer_free(&again);
    kmip_item_free(item);
    kmip_item_free(back);
}

/* The text of vendors/example.yaml. */
static char *vendor_text(void)
{
    static char text[65537];
    FILE *file = fopen(getenv("KMIP_TEST_VENDOR"), "r");
    CHECK(file != NULL);
    text[fread(text, 1, sizeof text - 1, file)] = '\0';
    fclose(file);
    return text;
}

static const kmip_error *checked;
static size_t problem;

static void vendor_file_that_is_checked(const row *row)
{
    const kmip_load_problem *found = kmip_error_problem_at(checked, problem);
    const kmip_load_problem *before = problem == 0 ? NULL : kmip_error_problem_at(checked, problem - 1);
    problem++;
    CHECK(found != NULL);
    if (found == NULL) {
        return;
    }
    CHECK(found->line > (before == NULL ? 0 : before->line) && found->column > 0);
    CHECK(strcmp(found->key, row->field[0]) == 0);
    CHECK(strstr(found->message, row->field[1]) != NULL);
}

static void common_vendor_file_that_is_checked(void)
{
    char *text = vendor_text();
    memcpy(strstr(text, "product: Acme"), "product: Test", 13);
    const size_t known = kmip_vendor_product_count();
    OK(kmip_vendor_validate(text, &error));
    CHECK(kmip_vendor_product_count() == known);
    memcpy(strstr(text, "\"54A001\""), "\"420001\"", 8);
    memcpy(strstr(text, "\"8000A002\""), "\"00000002\"", 10);
    for (int load = 0; load < 2; load++) {
        kmip_error *error = NULL;
        CHECK((load ? kmip_vendor_load_text(text, NULL, &error)
                    : kmip_vendor_validate(text, &error)) == KMIP_STATUS_INVALID_ARGUMENT);
        checked = error;
        problem = 0;
        rows("vendor_file_that_is_checked", vendor_file_that_is_checked);
        CHECK(problem == 2 && kmip_error_problem_count(error) == 2);
        CHECK(kmip_error_problem_at(error, 2) == NULL);
        CHECK(kmip_error_get_values(error)->profile_line == kmip_error_problem_at(error, 0)->line);
        kmip_error_free(error);
    }
    kmip_error *other = NULL;
    CHECK(kmip_vendor_validate(NULL, &other) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_error_problem_count(other) == 0 && kmip_error_problem_at(other, 0) == NULL);
    kmip_error_free(other);
}

static void written_as(const kmip_item *item, uint32_t encoding, const kmip_naming *names,
                       const char *expected)
{
    uint8_t bytes[FIELD];
    const size_t len = unhex(expected, bytes);
    kmip_buffer written = KMIP_BUFFER_INIT;
    OK(kmip_item_encode(item, encoding, names, &written, &error));
    CHECK(written.len == len && memcmp(written.data, bytes, len) == 0);
    kmip_buffer_free(&written);
}

static void settings_as_a_naming(const row *row)
{
    kmip_settings settings = KMIP_SETTINGS_INIT;
    const char *cosmian = "Cosmian KMS";
    kmip_naming names = KMIP_NAMING_INIT;
    names.vendors.items = &cosmian;
    names.vendors.count = 1;
    /* What was in it is written over. */
    kmip_naming plain = KMIP_NAMING_INIT;
    plain.mask_numbers = true;
    OK(kmip_settings_naming(&settings, &plain, &error));
    CHECK(!plain.mask_numbers);
    settings.tag_names = KMIP_TAG_NAMES_HEXADECIMAL;
    settings.enumeration_names = KMIP_ENUMERATION_NAMES_HEXADECIMAL;
    settings.mask_names = KMIP_MASK_NAMES_NUMBER;
    settings.extension_names = KMIP_EXTENSION_NAMES_BY_NAME;
    settings.json_numbers = KMIP_JSON_NUMBERS_HEXADECIMAL;
    settings.json_date_times = KMIP_JSON_DATE_TIMES_HEXADECIMAL;
    settings.structure_types = KMIP_STRUCTURE_TYPES_WRITTEN;
    settings.xml_namespace = KMIP_XML_NAMESPACE_WRITTEN;
    settings.text_reading = KMIP_TEXT_READING_STRICT;
    OK(kmip_settings_naming(&settings, &names, &error));
    uint8_t bytes[FIELD];
    const size_t len = unhex(row->field[0], bytes);
    kmip_item *item = NULL;
    OK(kmip_item_decode(KMIP_ENCODING_TTLV, bytes, len, NULL, &item, &error));
    written_as(item, KMIP_ENCODING_JSON, &names, row->field[1]);
    written_as(item, KMIP_ENCODING_XML, &names, row->field[2]);
    kmip_buffer standard = KMIP_BUFFER_INIT, same = KMIP_BUFFER_INIT;
    OK(kmip_item_encode(item, KMIP_ENCODING_JSON, NULL, &standard, &error));
    OK(kmip_item_encode(item, KMIP_ENCODING_JSON, &plain, &same, &error));
    CHECK(same.len == standard.len && memcmp(same.data, standard.data, same.len) == 0);
    kmip_buffer_free(&standard);
    kmip_buffer_free(&same);
    kmip_item_free(item);
    const char *username = "{\"tag\":\"username\",\"type\":\"TextString\",\"value\":\"x\"}";
    const uint8_t *text = (const uint8_t *)username;
    item = NULL;
    FAILS(KMIP_STATUS_INVALID_ARGUMENT, kmip_item_decode(KMIP_ENCODING_JSON, text,
                                                         strlen(username),
                                                         &(const kmip_reading){.size = sizeof(kmip_reading), .names = &names},
                                                         &item, &error));
    OK(kmip_item_decode(KMIP_ENCODING_JSON, text, strlen(username),
                        &(const kmip_reading){.size = sizeof(kmip_reading), .names = &plain},
                        &item, &error));
    kmip_item_free(item);
}

static void common_settings_as_a_naming(void)
{
    rows("settings_as_a_naming", settings_as_a_naming);
}

static void profile_that_is_refused(const row *row)
{
    char text[FIELD] = "";
    unhex(row->field[0], (uint8_t *)text);
    kmip_error *refused = NULL;
    CHECK(kmip_profile_load_text(text, NULL, NULL, &refused) == KMIP_STATUS_INVALID_ARGUMENT);
    const char *message = kmip_error_message(refused);
    CHECK(strstr(message, row->field[1]) != NULL);
    CHECK(strpbrk(message, "\n\x1b") == NULL && strstr(message, "\xe2\x80\xa8") == NULL);
    kmip_error_free(refused);
}

static void common_profile_that_is_refused(void)
{
    rows("profile_that_is_refused", profile_that_is_refused);
}

static void common_vendor_of_the_program(void)
{
    const char *path = getenv("KMIP_TEST_VENDOR");
    const char *product = NULL;
    OK(kmip_vendor_load_file(path, &product, &error));
    CHECK(strcmp(product, "Acme KMS") == 0);
    CHECK(kmip_vendor_product_at(kmip_vendor_product_count() - 1) == product);
    rows("vendor_of_the_program", vendor_of_the_program);

    char *text = vendor_text();
    const char *again = NULL;
    OK(kmip_vendor_load_text(text, &again, &error));
    CHECK(again == product);
    memcpy(strstr(text, "name: Rack Position"), "name: Rack Placemat", 19);
    kmip_error *error = NULL;
    CHECK(kmip_vendor_load_text(text, NULL, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "something else") != NULL);
    kmip_error_free(error);
    error = NULL;
    memcpy(strstr(text, "\"54A001\""), "\"420001\"", 8);
    memcpy(strstr(text, "\"8000A002\""), "\"00000002\"", 10);
    CHECK(kmip_vendor_load_text(text, NULL, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "420001") != NULL);
    CHECK(strstr(kmip_error_message(error), "00000002") != NULL);
    kmip_error_free(error);
}

static void common_request_with_an_empty_identifier(void)
{
    struct in_memory on = {0};
    open_in_memory(&on);
    kmip_batch *batch = kmip_batch_new(on.client);
    kmip_destroy_request request = KMIP_DESTROY_REQUEST_INIT;
    request.unique_identifier.text = "";
    add(batch, KMIP_OPERATION_DESTROY, &request);
    request.unique_identifier.text = NULL;
    add(batch, KMIP_OPERATION_DESTROY, &request);
    kmip_batch_results *results = NULL;
    OK(kmip_batch_send(batch, &results, &error));
    CHECK(has_identifier(&on, 0, "") && has_identifier(&on, 1, NULL));
    kmip_batch_results_free(results);
    kmip_batch_free(batch);
    close_in_memory(&on);
}

/* The Client Correlation Value and the Maximum Response Size of the header of
 * the last message sent. */
static const kmip_item *header_field(const struct in_memory *on, uint32_t tag)
{
    return kmip_item_child(kmip_item_child(on->first, KMIP_TAG_REQUEST_HEADER), tag);
}

/* A Destroy sent with `call`, which this server does not know. */
static void destroy_with(struct in_memory *on, const kmip_call *call)
{
    open_in_memory(on);
    kmip_destroy_request request = KMIP_DESTROY_REQUEST_INIT;
    request.unique_identifier.text = "a-key";
    kmip_destroy_response response = KMIP_DESTROY_RESPONSE_INIT;
    CHECK(kmip_send_with(on->client, KMIP_OPERATION_DESTROY, &request, call, &response, NULL) ==
          KMIP_STATUS_SERVER);
    CHECK(on->sent == 1);
}

static void common_request_with_an_empty_text(void)
{
    kmip_call call = KMIP_CALL_INIT;
    call.client_correlation_value = "";
    struct in_memory on = {0};
    destroy_with(&on, &call);
    const kmip_item *value = header_field(&on, KMIP_TAG_CLIENT_CORRELATION_VALUE);
    CHECK(value != NULL && kmip_item_get_text(value).len == 0);
    close_in_memory(&on);

    call.client_correlation_value = NULL;
    struct in_memory none = {0};
    destroy_with(&none, &call);
    CHECK(header_field(&none, KMIP_TAG_CLIENT_CORRELATION_VALUE) == NULL);
    close_in_memory(&none);
}

/* A zero is one not given here. */
static void common_request_with_limits_of_zero(void)
{
    kmip_header_fields fields = KMIP_HEADER_FIELDS_INIT;
    fields.maximum_response_size = 0;
    kmip_call call = KMIP_CALL_INIT;
    call.header_fields = &fields;
    call.exchange_timeout_ms = 0;
    struct in_memory on = {0};
    destroy_with(&on, &call);
    CHECK(header_field(&on, KMIP_TAG_MAXIMUM_RESPONSE_SIZE) == NULL);
    close_in_memory(&on);
}

static int references = 0;

static void reference_of_a_tag(const row *row)
{
    kmip_item *reference = references++ == 0 ? kmip_item_attribute_reference(KMIP_TAG_STATE)
                                             : kmip_item_vendor_attribute_reference("example", "tier");
    CHECK(encodes(reference, row->field[0]));
    kmip_item_free(reference);
}

static void common_attribute_reference_of_a_tag(void)
{
    rows("attribute_reference_of_a_tag", reference_of_a_tag);
}

static void link_to_a_name(const row *row)
{
    const uint32_t type = KMIP_LINK_TYPE_REPLACEMENT_OBJECT_LINK;
    kmip_id name = {.text = "new-key", .kind = KMIP_ID_NAME};
    kmip_item *named = kmip_item_link_to(type, &name, KMIP_VERSION_3_0);
    CHECK(encodes(named, row->field[0]));
    kmip_item *plain = kmip_item_link(type, "new-key", KMIP_VERSION_2_1);
    const kmip_item *links[] = {named, plain};
    for (int each = 0; each < 2; each++) {
        kmip_id read = {.text = NULL};
        CHECK(kmip_item_copy_linked_id(links[each], &read));
        CHECK(read.kind == (each == 0 ? KMIP_ID_NAME : KMIP_ID_TEXT) && read.number == 0);
        CHECK(read.text != NULL && strcmp(read.text, "new-key") == 0);
        kmip_string_free((char *)read.text);
    }
    CHECK(!kmip_item_copy_linked_id(named, NULL) && !kmip_item_copy_linked_id(NULL, &name));
    CHECK(kmip_item_link_to(type, &name, KMIP_VERSION_2_1) == NULL);
    CHECK(kmip_item_link_to(type, NULL, KMIP_VERSION_3_0) == NULL);
    /* The one before it in a batch, which has a number and no text. */
    kmip_id placeholder = {.kind = KMIP_ID_PLACEHOLDER, .number = KMIP_UNIQUE_IDENTIFIER_ID_PLACEHOLDER};
    kmip_item *before = kmip_item_link_to(type, &placeholder, KMIP_VERSION_2_1);
    kmip_id read = {.text = "x"};
    CHECK(kmip_item_copy_linked_id(before, &read) && read.text == NULL);
    CHECK(read.kind == placeholder.kind && read.number == placeholder.number);
    kmip_item_free(before);
    kmip_item_free(plain);
    kmip_item_free(named);
}

static void common_link_to_a_name(void)
{
    rows("link_to_a_name", link_to_a_name);
}

static void common_object_type_of_an_item(void)
{
    kmip_item *key = kmip_item_structure(KMIP_TAG_SYMMETRIC_KEY);
    kmip_item *name = kmip_item_name("a-key");
    CHECK(kmip_item_object_type(key) == KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
    CHECK(kmip_item_object_type(name) == 0);
    kmip_item_free(name);
    kmip_item_free(key);
}

static void common_structure_with_a_zero(void)
{
    static const int32_t zero = 0;
    for (int given = 0; given < 2; given++) {
        kmip_key_block block = KMIP_KEY_BLOCK_INIT;
        block.key_format_type = KMIP_KEY_FORMAT_TYPE_RAW;
        block.key_material = (kmip_bytes){(const uint8_t *)"k", 1};
        block.cryptographic_length = given ? &zero : NULL;
        kmip_item *item = NULL;
        OK(kmip_key_block_to_item(&block, &item, &error));
        int32_t length = -1;
        CHECK(kmip_item_get_integer(kmip_item_child(item, KMIP_TAG_CRYPTOGRAPHIC_LENGTH), &length) ==
              (given == 1));
        CHECK(length == (given ? 0 : -1));
        kmip_key_block read = KMIP_KEY_BLOCK_INIT;
        OK(kmip_key_block_from_item(item, &read, &error));
        CHECK(given ? read.cryptographic_length != NULL && *read.cryptographic_length == 0
                    : read.cryptographic_length == NULL);
        kmip_key_block_free(&read);
        kmip_item_free(item);

        kmip_cryptographic_domain_parameters domain = KMIP_CRYPTOGRAPHIC_DOMAIN_PARAMETERS_INIT;
        domain.qlength = given ? &zero : NULL;
        OK(kmip_cryptographic_domain_parameters_to_item(&domain, &item, &error));
        CHECK((kmip_item_child(item, KMIP_TAG_QLENGTH) != NULL) == (given == 1));
        kmip_cryptographic_domain_parameters back = KMIP_CRYPTOGRAPHIC_DOMAIN_PARAMETERS_INIT;
        OK(kmip_cryptographic_domain_parameters_from_item(item, &back, &error));
        CHECK(given ? back.qlength != NULL && *back.qlength == 0 : back.qlength == NULL);
        kmip_cryptographic_domain_parameters_free(&back);
        kmip_item_free(item);
    }
}

/* A `const char *` ends at its zero: the text whole is an item. */
static void common_request_with_a_zero_in_a_text(void)
{
    static const char identifier[] = {'a', '\0', 'b'};
    struct in_memory on = {0};
    open_in_memory(&on);
    kmip_batch *batch = kmip_batch_new(on.client);
    kmip_item *payload = kmip_item_structure(KMIP_TAG_REQUEST_PAYLOAD);
    CHECK(kmip_item_add(payload, kmip_item_text_of(KMIP_TAG_UNIQUE_IDENTIFIER, KMIP_ITEM_TYPE_TEXT_STRING,
                                                   identifier, sizeof identifier)));
    size_t receipt = 0;
    OK(kmip_batch_add_operation(batch, KMIP_OPERATION_DESTROY, payload, &receipt, &error));
    kmip_batch_results *results = NULL;
    OK(kmip_batch_send(batch, &results, &error));
    const kmip_bytes text = kmip_item_get_text(kmip_item_find(on.first, KMIP_TAG_UNIQUE_IDENTIFIER));
    CHECK(text.len == sizeof identifier && memcmp(text.data, identifier, text.len) == 0);
    kmip_batch_results_free(results);
    kmip_batch_free(batch);
    kmip_item_free(payload);
    close_in_memory(&on);
}

/* The language prints nothing by itself: what there is to print is what the
 * library describes. */
static void common_secrets_are_not_shown(void)
{
    static const uint8_t secret[] = {'h', 'u', 'n', 't', 'e', 'r', '2'};
    struct in_memory on = {0};
    open_in_memory(&on);
    kmip_credential_username_and_password password = KMIP_CREDENTIAL_USERNAME_AND_PASSWORD_INIT;
    password.username = "ana";
    password.password = "hunter2";
    kmip_item *credential = NULL, *object = NULL;
    OK(kmip_credential_username_and_password_to_item(&password, &credential, &error));
    OK(kmip_client_add_credential(on.client, credential, &error));
    kmip_key_block block = KMIP_KEY_BLOCK_INIT;
    block.key_format_type = KMIP_KEY_FORMAT_TYPE_OPAQUE;
    block.key_material = (kmip_bytes){secret, sizeof secret};
    kmip_secret_data data = KMIP_SECRET_DATA_INIT;
    data.secret_data_type = KMIP_SECRET_DATA_TYPE_PASSWORD;
    data.key_block = &block;
    OK(kmip_secret_data_to_item(&data, &object, &error));
    kmip_register_request request = KMIP_REGISTER_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SECRET_DATA;
    request.object = object;
    char *texts[3] = {NULL, kmip_item_describe(credential, NULL), kmip_item_describe(object,
                                                                                     NULL)};
    OK(kmip_request_preview(on.client, KMIP_OPERATION_REGISTER, &request, NULL, &texts[0], &error));
    for (size_t each = 0; each < 3; each++) {
        CHECK(texts[each] != NULL && strstr(texts[each], "hunter2") == NULL &&
              strstr(texts[each], "68756e74657232") == NULL &&
              strstr(texts[each], "68756E74657232") == NULL &&
              strstr(texts[each], "aHVudGVyM") == NULL);
        kmip_string_free(texts[each]);
    }
    kmip_item_free(credential);
    kmip_item_free(object);
    close_in_memory(&on);
}

/* What a line asks for: its parameters, or the value of its algorithm. */
static kmip_status ready_to_use(const row *row, kmip_item **made, uint32_t *algorithm,
                                kmip_error **error)
{
    const char *name = row->field[0], *one = row->field[1], *two = row->field[2];
    const char *three = row->field[3], *four = row->field[4];
#define IS(text) (strcmp(name, text) == 0)
#define YES(text) (strcmp(text, "true") == 0)
#define NUMBER(text) ((int32_t)strtol(text, NULL, 10))
#define VALUE(text) ((uint32_t)strtoul(text, NULL, 10))
    static uint8_t bytes[FIELD];
    if (IS("aes_gcm")) {
        return kmip_parameters_aes_gcm(YES(one), made, error);
    } else if (IS("aes_ccm")) {
        return kmip_parameters_aes_ccm(strtoull(one, NULL, 10), NUMBER(two), NUMBER(three),
                                       YES(four), made, error);
    } else if (IS("aes_cbc_pkcs5")) {
        return kmip_parameters_aes_cbc_pkcs5(YES(one), made, error);
    } else if (IS("aes_ctr")) {
        const int32_t start = NUMBER(two);
        return kmip_parameters_aes_ctr(NUMBER(one), strcmp(two, "-") == 0 ? NULL : &start,
                                       YES(three), made, error);
    } else if (IS("aes_key_wrap")) {
        return kmip_parameters_aes_key_wrap(YES(one), made, error);
    } else if (IS("chacha20_poly1305")) {
        return kmip_parameters_chacha20_poly1305(YES(one), made, error);
    } else if (IS("rsa_oaep")) {
        const kmip_bytes label = {bytes, unhex(three, bytes)};
        return kmip_parameters_rsa_oaep(VALUE(one), VALUE(two), label, made, error);
    } else if (IS("rsa_pss")) {
        return kmip_parameters_rsa_pss(VALUE(one), NUMBER(two), made, error);
    } else if (IS("rsa_pkcs1_v15")) {
        return kmip_parameters_rsa_pkcs1_v15(VALUE(one), made, error);
    } else if (IS("ecdsa")) {
        return kmip_parameters_ecdsa(VALUE(one), made, error);
    } else if (IS("hmac")) {
        return kmip_parameters_hmac(VALUE(one), made, error);
    } else if (IS("cmac")) {
        return kmip_parameters_cmac(VALUE(one), made, error);
    } else if (IS("ml_kem_algorithm")) {
        return kmip_algorithm_ml_kem(NUMBER(one), algorithm, error);
    } else if (IS("ml_dsa_algorithm")) {
        return kmip_algorithm_ml_dsa(NUMBER(one), YES(two), algorithm, error);
    } else if (IS("slh_dsa_algorithm")) {
        return kmip_algorithm_slh_dsa(NUMBER(one), YES(two), YES(three), YES(four), algorithm,
                                      error);
    }
    const kmip_bytes context = {bytes, unhex(two, bytes)};
    if (IS("ml_dsa")) {
        return kmip_parameters_ml_dsa(VALUE(one), context, YES(three), made, error);
    } else if (IS("hash_ml_dsa")) {
        return kmip_parameters_hash_ml_dsa(VALUE(one), context, YES(three), made, error);
    }
    CHECK(IS("slh_dsa"));
    return kmip_parameters_slh_dsa(VALUE(one), context, YES(three), made, error);
#undef IS
#undef YES
#undef NUMBER
#undef VALUE
}

static void parameters_ready_to_use(const row *row)
{
    /* If it fails, nothing is left of what they had. */
    static char other;
    kmip_item *made = (kmip_item *)&other;
    kmip_error *failure = NULL;
    uint32_t algorithm = 1;
    const bool selects = strstr(row->field[0], "_algorithm") != NULL;
    size_t last = FIELDS - 1;
    while (row->field[last][0] == '\0') {
        last--;
    }
    const char *expected = row->field[last];
    const kmip_status status = ready_to_use(row, &made, &algorithm, &failure);
    if (strcmp(expected, "refused") == 0) {
        CHECK(status == KMIP_STATUS_INVALID_REQUEST);
        CHECK(selects ? algorithm == 0 : made == NULL);
        kmip_error_free(failure);
        return;
    }
    CHECK(status == KMIP_STATUS_OK && failure == NULL);
    kmip_error_free(failure);
    if (selects) {
        CHECK(algorithm == strtoul(expected, NULL, 10));
        return;
    }
    CHECK(encodes(made, expected));
    kmip_item_free(made);
}

static void common_parameters_ready_to_use(void)
{
    rows("parameters_ready_to_use", parameters_ready_to_use);
    kmip_item *made = NULL;
    /* The arguments that the bindings cannot forget. */
    CHECK(kmip_parameters_hmac(0, &made, NULL) == KMIP_STATUS_INVALID_ARGUMENT && made == NULL);
    CHECK(kmip_parameters_aes_gcm(true, NULL, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_algorithm_ml_kem(3, NULL, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    /* Its fields, by name. */
    OK(kmip_parameters_aes_gcm(true, &made, &error));
    kmip_cryptographic_parameters read = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    OK(kmip_cryptographic_parameters_from_item(made, &read, &error));
    CHECK(*read.random_iv && *read.iv_length == 96 && *read.tag_length == 16);
    kmip_cryptographic_parameters_free(&read);
    kmip_item_free(made);
}

static void parameters_in_a_request(const row *row)
{
    const char *version = row->field[0], *expected = row->field[2];
    struct in_memory on = {0};
    open_in(&on, strcmp(version, "2.0") == 0   ? KMIP_VERSION_2_0
                 : strcmp(version, "2.1") == 0 ? KMIP_VERSION_2_1
                                               : KMIP_VERSION_3_0);
    const kmip_data data = {.data = (const uint8_t *)"hello", .len = 5};
    kmip_item *parameters = NULL;
    kmip_error *failure = NULL;
    kmip_status status;
    if (strcmp(row->field[1], "aes_gcm") == 0) {
        OK(kmip_parameters_aes_gcm(true, &parameters, &error));
        kmip_encrypt_request request = KMIP_ENCRYPT_REQUEST_INIT;
        kmip_encrypt_response response = KMIP_ENCRYPT_RESPONSE_INIT;
        request.unique_identifier.text = "key-1";
        request.data = data;
        request.cryptographic_parameters = parameters;
        status = kmip_encrypt(on.client, &request, &response, &failure);
        kmip_response_free(&response);
    } else {
        const size_t len = strcmp(row->field[1], "ml_dsa") == 0 ? 8 : 0;
        const kmip_bytes context = {(const uint8_t *)"payments", len};
        OK(kmip_parameters_ml_dsa(KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_DSA_65, context, false,
                                  &parameters, &error));
        kmip_sign_request request = KMIP_SIGN_REQUEST_INIT;
        kmip_sign_response response = KMIP_SIGN_RESPONSE_INIT;
        request.unique_identifier.text = "key-1";
        request.data = data;
        request.cryptographic_parameters = parameters;
        status = kmip_sign(on.client, &request, &response, &failure);
        kmip_response_free(&response);
    }
    kmip_error_free(failure);
    kmip_item_free(parameters);
    if (strcmp(expected, "refused") == 0) {
        CHECK(status == KMIP_STATUS_INVALID_REQUEST && on.sent == 0);
    } else {
        CHECK(status != KMIP_STATUS_INVALID_REQUEST && on.sent == 1);
        const kmip_item *item = kmip_item_child(on.first, KMIP_TAG_BATCH_ITEM);
        item = kmip_item_child(item, KMIP_TAG_REQUEST_PAYLOAD);
        item = kmip_item_child(item, KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS);
        CHECK(item != NULL && encodes(item, expected));
    }
    close_in_memory(&on);
}

static void common_parameters_in_a_request(void)
{
    rows("parameters_in_a_request", parameters_in_a_request);
}

/* Asks for the key of a line, to be active. */
static kmip_status make_the_key(kmip_client *client, const row *row, kmip_error **error)
{
    const char *kind = row->field[1];
    const uint32_t one = (uint32_t)strtoul(row->field[2], NULL, 10);
    const int32_t first = (int32_t)one;
    const int32_t second = (int32_t)strtol(row->field[3], NULL, 10);
    const uint32_t two = (uint32_t)second;
    const uint32_t three = (uint32_t)strtoul(row->field[4], NULL, 10);
    kmip_attributes *lists[3] = {kmip_attributes_new(), kmip_attributes_new(),
                                 kmip_attributes_new()};
    kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
    kmip_create_key_pair_request pair = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
    kmip_status status = KMIP_STATUS_OK;
    if (strcmp(kind, "register") == 0) {
        static const uint8_t zeros[16] = {0};
        kmip_item *key = kmip_item_symmetric_key(kmip_item_key_block(
            KMIP_KEY_FORMAT_TYPE_RAW, zeros, sizeof zeros, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 128));
        kmip_register_request request = KMIP_REGISTER_REQUEST_INIT;
        kmip_register_response response = KMIP_REGISTER_RESPONSE_INIT;
        CHECK(kmip_attributes_add_active(lists[0]));
        status = kmip_register_request_set_object(&request, lists[0], key, error);
        CHECK(status == KMIP_STATUS_OK);
        status = kmip_register(client, &request, &response, error);
        kmip_response_free(&response);
        kmip_item_free(key);
    } else if (strcmp(kind, "aes_key") == 0) {
        status = kmip_create_request_set_aes_key(&create, lists[0], first, two, error);
    } else if (strcmp(kind, "symmetric_key") == 0) {
        status = kmip_create_request_set_symmetric_key(&create, lists[0], one, second, three, error);
    } else if (strcmp(kind, "algorithm") == 0) {
        status = kmip_create_key_pair_request_set_algorithm(&pair, lists[0], lists[1], lists[2],
                                                            one, second, three, error);
    } else if (strcmp(kind, "hmac_key") == 0) {
        status = kmip_create_request_set_hmac_key(&create, lists[0], one, second, error);
    } else if (strcmp(kind, "rsa") == 0) {
        status = kmip_create_key_pair_request_set_rsa(&pair, lists[0], lists[1], lists[2], first,
                                                      two, error);
    } else if (strcmp(kind, "ec") == 0) {
        status = kmip_create_key_pair_request_set_ec(&pair, lists[0], lists[1], lists[2], one, two,
                                                     error);
    } else {
        status = kmip_create_key_pair_request_set_algorithm_of(&pair, lists[0], lists[1], lists[2],
                                                               one, error);
    }
    if (status != KMIP_STATUS_OK) {
        /* What is refused writes nothing. */
        CHECK(strcmp(kind, "register") == 0 || kmip_attributes_count(lists[0]) == 0);
    } else if (create.attributes != NULL) {
        kmip_create_response response = KMIP_CREATE_RESPONSE_INIT;
        CHECK(kmip_attributes_add_active(lists[0]));
        status = kmip_create(client, &create, &response, error);
        kmip_response_free(&response);
    } else if (pair.common_attributes != NULL) {
        kmip_create_key_pair_response response = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
        CHECK(kmip_attributes_add_active(lists[0]));
        status = kmip_create_key_pair(client, &pair, &response, error);
        kmip_response_free(&response);
    }
    for (size_t at = 0; at < 3; at++) {
        kmip_attributes_free(lists[at]);
    }
    return status;
}

/* Whether the payload is that of the line, whose date is a 0: it has to be of
 * one hour ago. */
static bool is_the_payload(const kmip_item *payload, const char *digits)
{
    static const uint8_t start[] = {0x42, 0, 1, 9, 0, 0, 0, 8};
    uint8_t expected[FIELD];
    const size_t len = unhex(digits, expected);
    kmip_buffer written = KMIP_BUFFER_INIT;
    OK(kmip_item_encode(payload, KMIP_ENCODING_TTLV, NULL, &written, &error));
    bool same = false;
    for (size_t at = 0; at + 16 <= written.len; at++) {
        if (memcmp(written.data + at, start, sizeof start) == 0) {
            int64_t date = 0;
            for (size_t byte = at + 8; byte < at + 16; byte++) {
                date = date * 256 + written.data[byte];
                written.data[byte] = 0;
            }
            const int64_t ago = (int64_t)time(NULL) - date;
            /* time() may be a tick behind the clock of the library: a second less. */
            CHECK(ago >= 3599 && ago < 3660);
            same = written.len == len && memcmp(written.data, expected, len) == 0;
            break;
        }
    }
    kmip_buffer_free(&written);
    return same;
}

static void keys_made_for_one_thing(const row *row)
{
    const char *version = row->field[0];
    size_t last = FIELDS - 1;
    while (row->field[last][0] == '\0') {
        last--;
    }
    struct in_memory on = {0};
    open_in(&on, strcmp(version, "2.0") == 0   ? KMIP_VERSION_2_0
                 : strcmp(version, "2.1") == 0 ? KMIP_VERSION_2_1
                                               : KMIP_VERSION_3_0);
    kmip_error *failure = NULL;
    const kmip_status status = make_the_key(on.client, row, &failure);
    kmip_error_free(failure);
    if (strcmp(row->field[last], "refused") == 0) {
        CHECK(status == KMIP_STATUS_INVALID_REQUEST && on.sent == 0);
    } else {
        CHECK(status != KMIP_STATUS_INVALID_REQUEST && on.sent == 1);
        const kmip_item *item = kmip_item_child(on.first, KMIP_TAG_BATCH_ITEM);
        CHECK(is_the_payload(kmip_item_child(item, KMIP_TAG_REQUEST_PAYLOAD), row->field[last]));
    }
    close_in_memory(&on);
}

static void common_keys_made_for_one_thing(void)
{
    rows("keys_made_for_one_thing", keys_made_for_one_thing);
    CHECK(!kmip_attributes_add_active(NULL));
    /* A list that is missing: nothing is written in the others. */
    kmip_attributes *common = kmip_attributes_new(), *own = kmip_attributes_new();
    CHECK(kmip_create_key_pair_request_set_rsa(NULL, common, own, NULL, 2048,
                                               KMIP_KEY_PURPOSE_SIGN, NULL) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_attributes_count(common) == 0 && kmip_attributes_count(own) == 0);
    /* Without a request, the list. */
    OK(kmip_create_request_set_aes_key(NULL, own, 256, KMIP_KEY_PURPOSE_WRAP, &error));
    CHECK(kmip_attributes_count(own) == 4);
    CHECK(kmip_create_request_set_aes_key(NULL, own, 256, 9, NULL) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_attributes_free(common);
    kmip_attributes_free(own);
}

/* Whether the line needs what OpenSSL's FIPS provider has not, and it is on (docs/fips.md). */
static bool without(const char *mark)
{
    if (strcmp(mark, "not_in_fips") != 0 || !kmip_copy_fips_state(NULL, NULL, NULL, NULL)) {
        return false;
    }
    fprintf(stderr, "not tried with the FIPS provider: a line of the common cases\n");
    return true;
}

static void key_or_certificate_registered(const row *row)
{
    struct in_memory on = {0};
    open_in(&on, KMIP_VERSION_2_1);
    static uint8_t data[FIELD], secret[FIELD];
    const size_t len = strcmp(row->field[4], "-") == 0 ? 0 : unhex(row->field[4], data);
    const uint32_t usage = (uint32_t)strtoul(row->field[2], NULL, 10);
    kmip_register_request request = KMIP_REGISTER_REQUEST_INIT;
    kmip_attributes *list = kmip_attributes_new();
    kmip_item *object = NULL;
    kmip_error *failure = NULL;
    kmip_status status;
    if (strcmp(row->field[0], "symmetric_key") == 0) {
        status = kmip_register_request_set_symmetric_key(
            &request, list, &object, (uint32_t)strtoul(row->field[1], NULL, 10), data, len, usage,
            &failure);
    } else if (strcmp(row->field[0], "private_key") == 0) {
        const bool open = strcmp(row->field[3], "-") == 0;
        secret[open ? 0 : unhex(row->field[3], secret)] = 0;
        status = kmip_register_request_set_private_key(
            &request, list, &object, data, len, usage, open ? NULL : (const char *)secret, &failure);
    } else if (strcmp(row->field[0], "public_key") == 0) {
        status = kmip_register_request_set_public_key(&request, list, &object, data, len, usage,
                                                      &failure);
    } else {
        status = kmip_register_request_set_certificate(&request, list, &object, data, len, usage,
                                                       &failure);
    }
    const char *expected = without(row->field[6]) ? "unreadable" : row->field[5];
    if (strcmp(expected, "unreadable") == 0 || strcmp(expected, "refused") == 0) {
        CHECK(status == (expected[0] == 'r' ? KMIP_STATUS_INVALID_REQUEST
                                            : KMIP_STATUS_CONFIGURATION));
        CHECK(strstr(kmip_error_message(failure), "another") == NULL);
        CHECK(object == NULL && kmip_attributes_count(list) == 0 && request.object == NULL);
    } else {
        CHECK(status == KMIP_STATUS_OK && request.object == object && request.attributes == list);
        kmip_register_response response = KMIP_REGISTER_RESPONSE_INIT;
        (void)kmip_register(on.client, &request, &response, &failure);
        kmip_response_free(&response);
        const kmip_item *item = kmip_item_child(on.first, KMIP_TAG_BATCH_ITEM);
        kmip_buffer written = KMIP_BUFFER_INIT;
        OK(kmip_item_encode(kmip_item_child(item, KMIP_TAG_REQUEST_PAYLOAD),
                            KMIP_ENCODING_TTLV, NULL, &written, &error));
        const size_t size = unhex(expected, data);
        CHECK(written.len == size && memcmp(written.data, data, size) == 0);
        kmip_buffer_free(&written);
    }
    kmip_error_free(failure);
    kmip_item_free(object);
    kmip_attributes_free(list);
    close_in_memory(&on);
}

static void common_keys_and_certificates_registered(void)
{
    rows("keys_and_certificates_registered", key_or_certificate_registered);
    /* Without a list, or a place for the object, nothing is filled. */
    static const uint8_t key[16] = {0};
    kmip_item *object = NULL;
    CHECK(kmip_register_request_set_symmetric_key(NULL, NULL, &object,
                                                  KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, key, 16, 4,
                                                  NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(object == NULL);
    kmip_attributes *list = kmip_attributes_new();
    CHECK(kmip_register_request_set_symmetric_key(NULL, list, NULL,
                                                  KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, key, 16, 4,
                                                  NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_attributes_count(list) == 0);
    kmip_attributes_free(list);
}

static void object_as_a_file(const row *row)
{
    static uint8_t bytes[FIELD];
    kmip_item *object = NULL;
    OK(kmip_item_decode(KMIP_ENCODING_TTLV, bytes, unhex(row->field[0], bytes), NULL, &object,
                        &error));
    for (int form = 0; form < 2; form++) {
        kmip_buffer out = KMIP_BUFFER_INIT;
        kmip_error *failure = NULL;
        const kmip_status status = form == 0 ? kmip_item_to_der(object, &out, &failure)
                                             : kmip_item_to_pem(object, &out, &failure);
        if (strcmp(row->field[1], "unreadable") == 0) {
            CHECK(status == KMIP_STATUS_CONFIGURATION && out.data == NULL);
            CHECK(strstr(kmip_error_message(failure), row->field[2]) != NULL);
        } else {
            const size_t len = unhex(row->field[1 + form], bytes);
            CHECK(status == KMIP_STATUS_OK && out.len == len && memcmp(out.data, bytes, len) == 0);
        }
        kmip_error_free(failure);
        kmip_buffer_free(&out);
    }
    kmip_item_free(object);
}

static void common_objects_as_files(void)
{
    rows("objects_as_files", object_as_a_file);
    CHECK(kmip_item_to_der(NULL, NULL, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
}

/* The only value of `tag` in the list; -1 if there is none, or more than one. */
static int64_t only(const kmip_attributes *list, uint32_t tag)
{
    int64_t found = -1;
    size_t times = 0;
    for (size_t at = 0; at < kmip_attributes_count(list); at++) {
        const kmip_item *each = kmip_attributes_at(list, at);
        int32_t mask = 0;
        if (kmip_item_tag(each) == tag) {
            times++;
            if (kmip_item_get_integer(each, &mask)) {
                found = mask;
            } else {
                CHECK(kmip_item_get_date_time(each, &found));
            }
        }
    }
    return times == 1 ? found : -1;
}

static void common_usage_and_date_said_again(void)
{
    kmip_attributes *lists[3] = {kmip_attributes_new(), kmip_attributes_new(),
                                 kmip_attributes_new()};
    OK(kmip_create_request_set_aes_key(NULL, lists[0], 256, KMIP_KEY_PURPOSE_ENCRYPT, &error));
    CHECK(kmip_attributes_add_usage(lists[0], KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT));
    CHECK(only(lists[0], KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK) == 4);
    CHECK(kmip_attributes_add_date_time(lists[0], KMIP_TAG_ACTIVATION_DATE, 1000));
    CHECK(only(lists[0], KMIP_TAG_ACTIVATION_DATE) == 1000);
    CHECK(kmip_attributes_add_active(lists[0]));
    CHECK(only(lists[0], KMIP_TAG_ACTIVATION_DATE) > 1000);
    kmip_attributes_free(lists[0]);
    lists[0] = kmip_attributes_new();
    OK(kmip_create_key_pair_request_set_rsa(NULL, lists[0], lists[1], lists[2], 3072,
                                            KMIP_KEY_PURPOSE_SIGN, &error));
    CHECK(kmip_attributes_add_usage(lists[1], KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN |
                                                  KMIP_CRYPTOGRAPHIC_USAGE_MASK_CERTIFICATE_SIGN));
    CHECK(only(lists[1], KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK) == 4097);
    CHECK(only(lists[2], KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK) == 2);
    /* Said before, and with the function of any mask. */
    kmip_attributes *before = kmip_attributes_new();
    CHECK(kmip_attributes_add_usage(before, KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT));
    OK(kmip_create_request_set_aes_key(NULL, before, 256, KMIP_KEY_PURPOSE_ENCRYPT, &error));
    CHECK(only(before, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK) == 8);
    kmip_attributes_free(before);
    before = kmip_attributes_new();
    OK(kmip_create_request_set_aes_key(NULL, before, 256, KMIP_KEY_PURPOSE_ENCRYPT, &error));
    CHECK(kmip_attributes_add_mask(before, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                                   KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT));
    CHECK(only(before, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK) == 8);
    kmip_attributes_free(before);
    for (size_t at = 0; at < 3; at++) {
        kmip_attributes_free(lists[at]);
        lists[at] = kmip_attributes_new();
    }
    struct in_memory on = {0};
    open_in_memory(&on);
    kmip_create_key_pair_request pair = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
    OK(kmip_create_key_pair_request_set_rsa(&pair, lists[0], lists[1], lists[2], 3072,
                                            KMIP_KEY_PURPOSE_SIGN, &error));
    CHECK(kmip_attributes_add_mask(
        lists[0], KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
        KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN | KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY));
    kmip_batch *batch = kmip_batch_new(on.client);
    add(batch, KMIP_OPERATION_CREATE_KEY_PAIR, &pair);
    kmip_batch_results *results = NULL;
    OK(kmip_batch_send(batch, &results, &error));
    const kmip_item *payload = kmip_item_child(on.first, KMIP_TAG_BATCH_ITEM);
    payload = kmip_item_child(payload, KMIP_TAG_REQUEST_PAYLOAD);
    const kmip_item *common = kmip_item_child(payload, KMIP_TAG_COMMON_ATTRIBUTES);
    int32_t mask = 0;
    CHECK(kmip_item_get_integer(kmip_item_child(common, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK), &mask));
    CHECK(mask == 3);
    CHECK(kmip_item_child(payload, KMIP_TAG_PRIVATE_KEY_ATTRIBUTES) == NULL);
    CHECK(kmip_item_child(payload, KMIP_TAG_PUBLIC_KEY_ATTRIBUTES) == NULL);
    kmip_batch_results_free(results);
    kmip_batch_free(batch);
    close_in_memory(&on);
    for (size_t at = 0; at < 3; at++) {
        kmip_attributes_free(lists[at]);
    }
}

/* Functions of the program. */

static void gone(void *user, const uint8_t *request, size_t len, kmip_reply *reply)
{
    (void)user, (void)request, (void)len;
    kmip_reply_fail(reply, "the tunnel is gone");
}

static void common_transport_that_throws(void)
{
    kmip_transport transport = KMIP_TRANSPORT_INIT;
    transport.exchange = gone;
    kmip_client *client = NULL;
    OK(kmip_client_over(&transport, KMIP_VERSION_2_1, &client, &error));
    kmip_error *error = NULL;
    CHECK(discover_versions(client, &error) == KMIP_STATUS_CONNECTION);
    CHECK(strstr(kmip_error_message(error), "the tunnel is gone") != NULL);
    kmip_error_free(error);
    kmip_client_free(client);
}

/* The kind of error a line says, for a transport that fails with it. */
static uint32_t kind_said;

static void fail_so(void *user, const uint8_t *request, size_t len, kmip_reply *reply)
{
    (void)user, (void)request, (void)len;
    kmip_reply_fail_with(reply, kind_said, "the tunnel is gone");
}

static void fail_so_async(void *user, const uint8_t *request, size_t len, kmip_async_reply *reply)
{
    (void)user, (void)request, (void)len;
    kmip_async_reply_fail_with(reply, kind_said, "the tunnel is gone");
}

static void is_said(kmip_status status, const kmip_error *error)
{
    CHECK(status == kind_said);
    CHECK(strstr(kmip_error_message(error), "the tunnel is gone") != NULL ||
          strstr(kmip_error_detail(error), "the tunnel is gone") != NULL);
}

static void on_said(void *user, kmip_status status, const void *response, const kmip_error *error)
{
    (void)user, (void)response;
    is_said(status, error);
}

static void transport_that_says(const row *row)
{
    static const struct {
        const char *name;
        uint32_t kind;
    } kinds[] = {{"timeout", KMIP_STATUS_TIMEOUT},
                 {"tls", KMIP_STATUS_TLS},
                 {"http", KMIP_STATUS_HTTP},
                 {"invalid_response", KMIP_STATUS_INVALID_RESPONSE},
                 {"connection", KMIP_STATUS_CONNECTION}};
    kind_said = 0;
    for (size_t each = 0; each < sizeof kinds / sizeof kinds[0]; each++) {
        if (strcmp(kinds[each].name, row->field[0]) == 0) {
            kind_said = kinds[each].kind;
        }
    }
    CHECK(kind_said != 0);
    kmip_transport transport = KMIP_TRANSPORT_INIT;
    transport.exchange = fail_so;
    kmip_client *client = NULL;
    OK(kmip_client_over(&transport, KMIP_VERSION_2_1, &client, &error));
    kmip_error *error = NULL;
    const kmip_status status = discover_versions(client, &error);
    is_said(status, error);
    kmip_error_free(error);
    kmip_client_free(client);
    kmip_async_transport async_transport = KMIP_ASYNC_TRANSPORT_INIT;
    async_transport.exchange = fail_so_async;
    kmip_async_pool *pool = NULL;
    OK(kmip_async_pool_over(&async_transport, KMIP_VERSION_2_1, &pool, &error));
    const kmip_discover_versions_request request = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
    OK(kmip_async_discover_versions(pool, &request, on_said, NULL, &error));
    kmip_async_pool_free(pool);
}

static void common_transport_that_says_its_error(void)
{
    rows("transport_that_says_its_error", transport_that_says);
}

static kmip_options nobody(void)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "127.0.0.1";
    options.port = 1;
    options.version = KMIP_VERSION_2_1;
    return options;
}

static void common_nobody_listens(void)
{
    const kmip_options options = nobody();
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    CHECK(kmip_connect(&options, &client, &error) == KMIP_STATUS_CONNECTION);
    CHECK(kmip_error_nothing_was_sent(error));
    kmip_error_free(error);
}

static void answer_no_kmip(void *user, const uint8_t *request, size_t len, kmip_reply *reply)
{
    (void)user, (void)request, (void)len;
    kmip_reply_set(reply, (const uint8_t *)"{}", 2);
}

static void common_unread_answer_says_its_encoding(void)
{
    kmip_transport transport = KMIP_TRANSPORT_INIT;
    transport.exchange = answer_no_kmip;
    transport.encoding = KMIP_ENCODING_JSON;
    kmip_client *client = NULL;
    OK(kmip_client_over(&transport, KMIP_VERSION_2_1, &client, &error));
    const kmip_discover_versions_request request = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
    for (int kept = 0; kept < 2; kept++) {
        kmip_call call = KMIP_CALL_INIT;
        call.keep_unread_answer = kept;
        kmip_discover_versions_response response = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
        kmip_error *error = NULL;
        CHECK(kmip_send_with(client, KMIP_OPERATION_DISCOVER_VERSIONS, &request, &call, &response,
                             &error) == KMIP_STATUS_INVALID_RESPONSE);
        CHECK(kmip_error_has_unread_answer(error));
        CHECK(kmip_error_unread_encoding(error) == KMIP_ENCODING_JSON);
        CHECK((kmip_error_unread_answer(error).data != NULL) == (kept == 1));
        kmip_error_free(error);
        kmip_response_free(&response);
    }
    /* -1 keeps nothing: a 0 says nothing. */
    for (int64_t kept = 1; kept >= -1; kept -= 2) {
        kmip_settings settings = KMIP_SETTINGS_INIT;
        settings.keep_unread_answer = kept;
        OK(kmip_client_set_settings(client, &settings, &error));
        settings.keep_unread_answer = 0;
        OK(kmip_client_settings(client, &settings, &error));
        CHECK(settings.keep_unread_answer == kept);
        OK(kmip_client_set_settings(client, &settings, &error));
    }
    kmip_client_free(client);
    const kmip_options options = nobody();
    kmip_error *error = NULL;
    CHECK(kmip_connect(&options, &client, &error) == KMIP_STATUS_CONNECTION);
    CHECK(!kmip_error_has_unread_answer(error));
    CHECK(kmip_error_unread_encoding(error) == KMIP_ENCODING_UNKNOWN);
    kmip_error_free(error);
}

/* Another connection each time it is asked. */
static void renewed(void *user, kmip_tls_details *details)
{
    int *times = user;
    const bool first = ++*times == 1;
    kmip_tls_details_set(details, first ? "TLSv1.2" : "TLSv1.3", first ? "one" : "two",
                         first ? "one" : "two");
}

static void common_tls_details_of_one_connection(void)
{
    int times = 0;
    kmip_transport transport = KMIP_TRANSPORT_INIT;
    transport.user = &times;
    transport.exchange = gone;
    transport.tls_details = renewed;
    kmip_client *client = NULL;
    OK(kmip_client_over(&transport, KMIP_VERSION_2_1, &client, &error));
    for (int first = 1; first >= 0; first--) {
        char *version = NULL, *suite = NULL, *group = NULL;
        CHECK(kmip_client_copy_tls_details(client, &version, &suite, &group));
        CHECK(strcmp(version, first ? "TLSv1.2" : "TLSv1.3") == 0);
        CHECK(strcmp(suite, first ? "one" : "two") == 0 && strcmp(group, suite) == 0);
        kmip_string_free(version);
        kmip_string_free(suite);
        kmip_string_free(group);
    }
    kmip_client_free(client);
}

static void answer_about_another(void *user, const uint8_t *request, size_t len, kmip_reply *reply)
{
    const struct canned *with = user;
    (void)request;
    (void)len;
    kmip_reply_set(reply, with->answer, with->len);
}

static void refusal_says_how_it_was_sent(const row *row)
{
    struct canned with = {0};
    with.len = unhex(row->field[0], with.answer);
    kmip_transport transport = KMIP_TRANSPORT_INIT;
    transport.user = &with;
    transport.exchange = answer_about_another;
    transport.encoding = KMIP_ENCODING_JSON;
    kmip_client *client = NULL;
    OK(kmip_client_over(&transport, KMIP_VERSION_2_1, &client, &error));
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = "nothing";
    kmip_get_response response = KMIP_GET_RESPONSE_INIT;
    kmip_call call = KMIP_CALL_INIT;
    call.mask_names = KMIP_MASK_NAMES_NUMBER;
    kmip_error *error = NULL;
    CHECK(kmip_send_with(client, KMIP_OPERATION_GET, &request, &call, &response, &error) ==
          KMIP_STATUS_SERVER);
    const kmip_sent *sent = kmip_error_sent(error);
    CHECK(sent != NULL && sent->operation == KMIP_OPERATION_GET);
    CHECK(sent->encoding == KMIP_ENCODING_JSON && sent->profile == NULL);
    CHECK(sent->settings->mask_names == KMIP_MASK_NAMES_NUMBER);
    CHECK(sent->settings->tag_names == 0 && sent->settings->identifier_check == 0);
    kmip_error_free(error);
    kmip_client_free(client);
    const kmip_options options = nobody();
    error = NULL;
    CHECK(kmip_connect(&options, &client, &error) == KMIP_STATUS_CONNECTION);
    CHECK(kmip_error_sent(error) == NULL);
    kmip_error_free(error);
}

static void common_refusal_says_how_it_was_sent(void)
{
    rows("refusal_says_how_it_was_sent", refusal_says_how_it_was_sent);
}

static void refusal_in_another_version(const row *row)
{
    const bool done = strcmp(row->field[0], "done") == 0;
    struct canned with = {.sent = 0};
    with.len = unhex(row->field[1], with.answer);
    kmip_transport transport = KMIP_TRANSPORT_INIT;
    transport.user = &with;
    transport.exchange = answer_about_another;
    kmip_client *client = NULL;
    OK(kmip_client_over(&transport, KMIP_VERSION_2_1, &client, &error));
    kmip_destroy_request request = KMIP_DESTROY_REQUEST_INIT;
    request.unique_identifier.text = "key";
    kmip_destroy_response response = KMIP_DESTROY_RESPONSE_INIT;
    kmip_batch *batch = kmip_batch_new(client);
    add(batch, KMIP_OPERATION_DESTROY, &request);
    kmip_batch_results *results = NULL;
    for (int alone = 1; alone >= 0; alone--) {
        kmip_error *error = NULL;
        const kmip_status status = alone ? kmip_destroy(client, &request, &response, &error)
                                         : kmip_batch_send(batch, &results, &error);
        CHECK(status == (done ? KMIP_STATUS_INVALID_RESPONSE : KMIP_STATUS_SERVER));
        if (!done) {
            const char *text = kmip_error_result_message(error), *said = kmip_error_message(error);
            CHECK(kmip_error_result_reason(error) == KMIP_RESULT_REASON_INVALID_MESSAGE);
            CHECK(text != NULL && strcmp(text, "it cannot be read") == 0);
            CHECK(strstr(said, "it cannot be read") != NULL && strstr(said, "KMIP 1.4") != NULL);
        }
        kmip_error_free(error);
    }
    kmip_batch_results_free(results);
    kmip_batch_free(batch);
    kmip_client_free(client);
}

static void common_refusal_in_another_version(void)
{
    rows("refusal_in_another_version", refusal_in_another_version);
}

/* The same with the asynchronous pool and with a client taken from it, whose answers
 * come to a function on the thread of the pool. */
struct refusals {
    bool done;
    _Atomic int arrived;
};

static void check_refusal(struct refusals *refusals, kmip_status status, const kmip_error *error)
{
    CHECK(status == (refusals->done ? KMIP_STATUS_INVALID_RESPONSE : KMIP_STATUS_SERVER));
    if (!refusals->done) {
        const char *text = kmip_error_result_message(error);
        CHECK(kmip_error_result_reason(error) == KMIP_RESULT_REASON_INVALID_MESSAGE);
        CHECK(text != NULL && strcmp(text, "it cannot be read") == 0);
        CHECK(strstr(kmip_error_message(error), "KMIP 1.4") != NULL);
    }
    refusals->arrived++;
}

static void on_refusal(void *user, kmip_status status, const void *response, const kmip_error *error)
{
    CHECK(response == NULL);
    check_refusal(user, status, error);
}

static void on_batch_refusal(void *user, kmip_status status, const kmip_batch_results *results,
                             const kmip_error *error)
{
    CHECK(results == NULL);
    check_refusal(user, status, error);
}

static void answer_always(void *user, const uint8_t *request, size_t len, kmip_async_reply *reply)
{
    const struct canned *with = user;
    (void)request;
    (void)len;
    kmip_async_reply_set(reply, with->answer, with->len);
}

static void on_client(void *user, kmip_status status, kmip_async_client *client, const kmip_error *error)
{
    kmip_async_client *_Atomic *taken = user;
    CHECK(status == KMIP_STATUS_OK && client != NULL && error == NULL);
    *taken = client;
}

static void ask_to_destroy(const kmip_async_pool *pool, struct refusals *refusals)
{
    kmip_destroy_request request = KMIP_DESTROY_REQUEST_INIT;
    request.unique_identifier.text = "key";
    OK(kmip_async_destroy(pool, &request, on_refusal, refusals, &error));
    kmip_batch *batch = kmip_async_batch_new(pool);
    add(batch, KMIP_OPERATION_DESTROY, &request);
    OK(kmip_async_batch_send(pool, batch, on_batch_refusal, refusals, &error));
    kmip_batch_free(batch);
}

static void refusal_through_the_asynchronous_pool(const row *row)
{
    struct refusals refusals = {.done = strcmp(row->field[0], "done") == 0};
    struct canned with = {.sent = 0};
    with.len = unhex(row->field[1], with.answer);
    kmip_async_transport transport = KMIP_ASYNC_TRANSPORT_INIT;
    transport.user = &with;
    transport.exchange = answer_always;
    kmip_async_pool *pool = NULL;
    OK(kmip_async_pool_over(&transport, KMIP_VERSION_2_1, &pool, &error));
    ask_to_destroy(pool, &refusals);
    kmip_async_client *_Atomic client = NULL;
    OK(kmip_async_pool_acquire(pool, on_client, &client, &error));
    while (client == NULL) {
        nanosleep(&(struct timespec){0, 1000000}, NULL);
    }
    ask_to_destroy(kmip_async_client_pool(client), &refusals);
    kmip_async_client_free(client);
    /* It waits for all that is in flight. */
    kmip_async_pool_free(pool);
    CHECK(refusals.arrived == 4);
}

static void error_with_a_long_identifier(const row *row)
{
    const size_t length = strtoul(row->field[0], NULL, 10);
    char letters[FIELD] = "";
    memset(letters, 'k', length);
    struct canned with = {.sent = 0};
    with.len = unhex(row->field[1], with.answer);
    kmip_transport transport = KMIP_TRANSPORT_INIT;
    transport.user = &with;
    transport.exchange = answer_about_another;
    kmip_client *client = NULL;
    OK(kmip_client_over(&transport, KMIP_VERSION_2_1, &client, &error));
    kmip_destroy_request request = KMIP_DESTROY_REQUEST_INIT;
    request.unique_identifier.text = "key";
    kmip_destroy_response response = KMIP_DESTROY_RESPONSE_INIT;
    kmip_error *error = NULL;
    CHECK(kmip_destroy(client, &request, &response, &error) == KMIP_STATUS_INVALID_RESPONSE);
    CHECK(strcmp(kmip_error_get_values(error)->answered_identifier, letters) == 0);
    const char *said = kmip_error_message(error);
    const char *quoted = strstr(said, "about the object `");
    CHECK(quoted != NULL && strspn(strchr(quoted, '`') + 1, "k") == 128);
    CHECK((strstr(said, "of 300 characters") != NULL) == (length > 128));
    kmip_error_free(error);
    kmip_client_free(client);
}

static void common_error_with_a_long_identifier(void)
{
    rows("error_with_a_long_identifier", error_with_a_long_identifier);
}

/* Batches. */

static void refuse(void *user, const uint8_t *message, size_t len, kmip_verdict *verdict)
{
    (void)user, (void)message, (void)len;
    kmip_verdict_refuse(verdict, "not now", NULL);
}

static void common_batch_setting_taken_back(void)
{
    struct in_memory on = {0};
    open_in_memory(&on);
    kmip_destroy_request request = KMIP_DESTROY_REQUEST_INIT;
    request.unique_identifier.text = "a-key";
    kmip_batch *batch = kmip_batch_new(on.client);
    add(batch, KMIP_OPERATION_DESTROY, &request);
    kmip_call call = KMIP_CALL_INIT;
    call.client_correlation_value = "first";
    OK(kmip_batch_set_call(batch, &call, &error));
    OK(kmip_batch_set_error_continuation(batch, KMIP_BATCH_ERROR_CONTINUATION_OPTION_CONTINUE, &error));
    OK(kmip_batch_set_any_order(batch, true, &error));
    OK(kmip_client_set_request_hook(on.client, refuse, NULL, &error));
    kmip_batch_results *results = NULL;
    FAILS(KMIP_STATUS_REFUSED, kmip_batch_send(batch, &results, &error));
    CHECK(on.sent == 0);
    OK(kmip_client_set_request_hook(on.client, NULL, NULL, &error));
    OK(kmip_batch_clear_settings(batch, &error));
    OK(kmip_batch_send(batch, &results, &error));
    CHECK(on.sent == 1 && header_field(&on, KMIP_TAG_CLIENT_CORRELATION_VALUE) == NULL);
    CHECK(header_field(&on, KMIP_TAG_BATCH_ERROR_CONTINUATION_OPTION) == NULL);
    CHECK(header_field(&on, KMIP_TAG_BATCH_ORDER_OPTION) == NULL);
    FAILS(KMIP_STATUS_INVALID_REQUEST, kmip_batch_clear_settings(batch, &error));
    kmip_batch_results_free(results);
    kmip_batch_free(batch);
    close_in_memory(&on);
}

static void common_batch_answer_that_cannot_be_read(void)
{
    struct in_memory on = {.wrong = true};
    open_in_memory(&on);
    static const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_OPERATIONS};
    kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
    query.query_functions = (kmip_u32_list){functions, 1};
    kmip_batch *batch = kmip_batch_new(on.client);
    const size_t asked = add(batch, KMIP_OPERATION_QUERY, &query);
    const size_t versions = add_discover_versions(batch);
    kmip_batch_results *results = NULL;
    OK(kmip_batch_send(batch, &results, &error));
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    FAILS(KMIP_STATUS_INVALID_RESPONSE,
          kmip_batch_get(results, asked, KMIP_OPERATION_QUERY, &answer, &error));
    kmip_item *payload = NULL;
    OK(kmip_batch_get_payload(results, asked, &payload, &error));
    CHECK(kmip_item_child(payload, KMIP_TAG_OPERATION) != NULL);
    kmip_discover_versions_response read = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
    OK(kmip_batch_get(results, versions, KMIP_OPERATION_DISCOVER_VERSIONS, &read, &error));
    kmip_response_free(&read);
    kmip_item_free(payload);
    kmip_batch_results_free(results);
    kmip_batch_free(batch);
    close_in_memory(&on);
}

static void common_batch_with_the_request_as_it_was_added(void)
{
    struct in_memory on = {0};
    open_in_memory(&on);
    kmip_batch *batch = kmip_batch_new(on.client);
    char identifier[] = "first";
    kmip_destroy_request request = KMIP_DESTROY_REQUEST_INIT;
    request.unique_identifier.text = identifier;
    add(batch, KMIP_OPERATION_DESTROY, &request);
    memset(identifier, 'x', sizeof identifier - 1);
    request.unique_identifier.text = "second";
    add(batch, KMIP_OPERATION_DESTROY, &request);
    kmip_batch_results *results = NULL;
    OK(kmip_batch_send(batch, &results, &error));
    CHECK(has_identifier(&on, 0, "first") && has_identifier(&on, 1, "second"));
    kmip_batch_results_free(results);
    kmip_batch_free(batch);
    close_in_memory(&on);
}

static void common_batch_with_the_receipt_of_another(void)
{
    struct in_memory on = {0};
    open_in_memory(&on);
    kmip_batch *one = kmip_batch_new(on.client), *other = kmip_batch_new(on.client);
    const size_t receipt = add_discover_versions(one);
    const size_t own = add_discover_versions(other);
    kmip_batch_results *first = NULL, *second = NULL;
    OK(kmip_batch_send(one, &first, &error));
    OK(kmip_batch_send(other, &second, &error));
    kmip_discover_versions_response answer = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
    FAILS(KMIP_STATUS_INVALID_ARGUMENT,
          kmip_batch_get(second, receipt, KMIP_OPERATION_DISCOVER_VERSIONS, &answer, &error));
    OK(kmip_batch_get(second, own, KMIP_OPERATION_DISCOVER_VERSIONS, &answer, &error));
    kmip_response_free(&answer);
    kmip_batch_results_free(first);
    kmip_batch_results_free(second);
    kmip_batch_free(one);
    kmip_batch_free(other);
    close_in_memory(&on);
}

static void common_batch_is_sent_once(void)
{
    struct in_memory on = {0};
    open_in_memory(&on);
    kmip_batch *batch = kmip_batch_new(on.client);
    const size_t receipt = add_discover_versions(batch);
    kmip_batch_results *results = NULL, *again = NULL;
    OK(kmip_batch_send(batch, &results, &error));
    FAILS(KMIP_STATUS_INVALID_REQUEST, kmip_batch_send(batch, &again, &error));
    CHECK(kmip_batch_set_extensions(batch, receipt, NULL, 0, NULL) != KMIP_STATUS_OK);
    CHECK(on.sent == 1);
    kmip_batch_results_free(results);
    kmip_batch_free(batch);
    close_in_memory(&on);
}

static void common_batch_that_is_empty(void)
{
    struct in_memory on = {0};
    open_in_memory(&on);
    kmip_batch *batch = kmip_batch_new(on.client);
    kmip_batch_results *results = NULL;
    FAILS(KMIP_STATUS_INVALID_REQUEST, kmip_batch_send(batch, &results, &error));
    CHECK(on.sent == 0);
    kmip_batch_free(batch);
    close_in_memory(&on);
}

/* Pools. */

static void common_pool_of_size_zero(void)
{
    const kmip_options options = nobody();
    kmip_pool *pool = NULL;
    FAILS(KMIP_STATUS_INVALID_ARGUMENT, kmip_pool_new(&options, 0, &pool, &error));
    kmip_async_pool *async_pool = NULL;
    FAILS(KMIP_STATUS_INVALID_ARGUMENT, kmip_async_pool_new(&options, 0, NULL, &async_pool,
                                                            &error));
}

/* To close an asynchronous pool is to free it here: there is nothing to ask
 * then. */
static void common_pool_counts_after_closing(void)
{
    const kmip_options options = nobody();
    kmip_pool *pool = NULL;
    OK(kmip_pool_new(&options, 3, &pool, &error));
    CHECK(kmip_pool_size(pool) == 3);
    kmip_pool_close_now(pool);
    CHECK(kmip_pool_size(pool) == 3 && kmip_pool_idle(pool) == 0 && kmip_pool_in_use(pool) == 0);
    kmip_pool_free(pool);
}

static void common_credentials_in_their_order(void)
{
    kmip_credential_device device = KMIP_CREDENTIAL_DEVICE_INIT;
    device.device_serial_number = "serial-1";
    kmip_item *credential = NULL;
    OK(kmip_credential_device_to_item(&device, &credential, &error));
    const kmip_item *credentials[] = {credential};
    kmip_options options = nobody();
    options.username = "ana";
    options.credentials = (kmip_item_list){credentials, 1};
    kmip_pool *pool = NULL;
    OK(kmip_pool_new(&options, 1, &pool, &error));
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = "a-key";
    char *text = NULL;
    OK(kmip_pool_request_preview(pool, KMIP_OPERATION_GET, &request, NULL, &text, &error));
    const char *user = text == NULL ? NULL : strstr(text, "UsernameAndPassword");
    CHECK(user != NULL && strstr(user, "Device") != NULL && strstr(text, "Device") > user);
    kmip_string_free(text);
    kmip_pool_free(pool);
    kmip_item_free(credential);
}

static void common_pool_checks_without_a_connection(void)
{
    const kmip_options options = nobody();
    kmip_pool *pool = NULL;
    OK(kmip_pool_new(&options, 1, &pool, &error));
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = "a-key";
    OK(kmip_pool_request_validate(pool, KMIP_OPERATION_GET, &request, NULL, &error));
    char *text = NULL;
    OK(kmip_pool_request_preview(pool, KMIP_OPERATION_GET, &request, NULL, &text, &error));
    CHECK(text != NULL && strstr(text, "a-key") != NULL);
    CHECK(kmip_pool_in_use(pool) == 0 && kmip_pool_idle(pool) == 0);
    kmip_string_free(text);
    kmip_pool_free(pool);
}

static void asked(void *user, const uint8_t *request, size_t len, kmip_async_reply *reply)
{
    (void)request, (void)len;
    ++*(_Atomic int *)user;
    kmip_async_reply_fail(reply, "nothing is asked");
}

static void common_async_pool_says_its_version(void)
{
    _Atomic int count = 0;
    kmip_async_transport transport = KMIP_ASYNC_TRANSPORT_INIT;
    transport.user = &count;
    transport.exchange = asked;
    kmip_async_pool *pool = NULL;
    OK(kmip_async_pool_over(&transport, KMIP_VERSION_2_0, &pool, &error));
    CHECK(kmip_async_pool_version(pool) == KMIP_VERSION_2_0);
    kmip_async_pool_free(pool);
    CHECK(count == 0);
}

/* The envelope. */

static void limit(const row *row)
{
    static const struct {
        const char *name;
        uint64_t value;
    } limits[] = {
        {"segment_size", KMIP_ENVELOPE_SEGMENT_SIZE},
        {"min_segment_size", KMIP_ENVELOPE_MIN_SEGMENT_SIZE},
        {"max_segment_size", KMIP_ENVELOPE_MAX_SEGMENT_SIZE},
        {"reuse_bytes", KMIP_ENVELOPE_REUSE_BYTES},
        {"max_reuse_messages", KMIP_ENVELOPE_MAX_REUSE_MESSAGES},
        {"max_reuse_bytes", KMIP_ENVELOPE_MAX_REUSE_BYTES},
    };
    bool found = false;
    for (size_t each = 0; each < sizeof limits / sizeof limits[0]; each++) {
        found |= strcmp(limits[each].name, row->field[0]) == 0 &&
                 limits[each].value == strtoull(row->field[1], NULL, 10);
    }
    CHECK(found);
}

static void common_envelope_limits(void)
{
    rows("envelope_limits", limit);
    kmip_envelope *envelope = NULL;
    OK(kmip_envelope_new(&(kmip_id){.text = "a-key"}, &envelope, &error));
    CHECK(strcmp(kmip_envelope_key(envelope)->text, "a-key") == 0);
    kmip_envelope_free(envelope);
}

/* The attributes of the keys of tapes. */

static uint32_t tape_format(const char *name)
{
    static const struct {
        const char *name;
        uint32_t number;
    } formats[] = {{"lto", KMIP_TAPE_FORMAT_LTO},
                   {"lto4", KMIP_TAPE_FORMAT_LTO4},
                   {"lto5", KMIP_TAPE_FORMAT_LTO5},
                   {"lto6", KMIP_TAPE_FORMAT_LTO6},
                   {"lto7", KMIP_TAPE_FORMAT_LTO7}};
    for (size_t at = 0; at < sizeof formats / sizeof formats[0]; at++) {
        if (strcmp(formats[at].name, name) == 0) {
            return formats[at].number;
        }
    }
    CHECK(!"a format of the list");
    return 0;
}

/* That the attribute at `index` is the Application Specific Information of the
 * line. */
static void is_key_of(const kmip_attributes *attributes, size_t index, const row *row)
{
    kmip_application_specific_information key = KMIP_APPLICATION_SPECIFIC_INFORMATION_INIT;
    OK(kmip_application_specific_information_from_item(kmip_attributes_at(attributes, index), &key,
                                                       &error));
    CHECK(key.namespace_ != NULL && strcmp(key.namespace_, row->field[4]) == 0);
    CHECK(key.data != NULL && strcmp(key.data, row->field[5]) == 0);
    kmip_application_specific_information_free(&key);
}

static void tape_key(const row *row)
{
    const uint32_t format = tape_format(row->field[0]);
    uint8_t u[FIELD], a[FIELD], barcode[FIELD];
    const size_t u_len = unhex(row->field[1], u), a_len = unhex(row->field[2], a);
    unhex(row->field[3], barcode);

    char *identifier = NULL;
    OK(kmip_tape_key_identifier(format, u, u_len, a, a_len, &identifier, &error));
    CHECK(identifier != NULL && strcmp(identifier, row->field[5]) == 0);
    kmip_string_free(identifier);

    kmip_attributes *attributes = kmip_attributes_new();
    OK(kmip_tape_attributes_to_locate(format, u, u_len, a, a_len, attributes, &error));
    CHECK(kmip_attributes_count(attributes) == 1);
    is_key_of(attributes, 0, row);
    kmip_attributes_free(attributes);

    /* After what the list has. */
    attributes = kmip_attributes_new();
    CHECK(kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256));
    OK(kmip_tape_attributes_to_create(format, u, u_len, a, a_len, (const char *)barcode,
                                      attributes, &error));
    CHECK(kmip_attributes_count(attributes) == 3);
    kmip_alternative_name name = KMIP_ALTERNATIVE_NAME_INIT;
    OK(kmip_alternative_name_from_item(kmip_attributes_at(attributes, 1), &name, &error));
    CHECK(name.value != NULL && strcmp(name.value, (const char *)barcode) == 0);
    CHECK(name.name_type == KMIP_ALTERNATIVE_NAME_TYPE_UNINTERPRETED_TEXT_STRING);
    kmip_alternative_name_free(&name);
    is_key_of(attributes, 2, row);
    kmip_attributes_free(attributes);
}

static void common_tape_key_attributes(void)
{
    rows("tape_key_attributes", tape_key);
}

/* That the call of `error` was refused with these words, and frees it. */
static void refused_with(kmip_status status, kmip_error *error, const char *words)
{
    CHECK(status == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(error != NULL && strstr(kmip_error_message(error), words) != NULL);
    kmip_error_free(error);
}

static void tape_refused(const row *row)
{
    const uint32_t format = tape_format(row->field[0]);
    uint8_t kad[FIELD];
    memset(kad, 171, sizeof kad);
    const size_t u_len = strtoul(row->field[1], NULL, 10), a_len = strtoul(row->field[2], NULL, 10);
    char *end = NULL;
    const size_t length = strtoul(row->field[3], &end, 10);
    char *identifier = NULL;
    kmip_attributes *attributes = kmip_attributes_new();
    if (*end == '\0') {
        OK(kmip_tape_key_identifier(format, kad, u_len, kad, a_len, &identifier, &error));
        CHECK(identifier != NULL && strlen(identifier) == length);
        OK(kmip_tape_attributes_to_create(format, kad, u_len, kad, a_len, "XXA012A1", attributes,
                                          &error));
        OK(kmip_tape_attributes_to_locate(format, kad, u_len, kad, a_len, attributes, &error));
        CHECK(kmip_attributes_count(attributes) == 3);
    } else {
        char words[FIELD];
        snprintf(words, sizeof words, "%s", row->field[3]);
        for (char *at = words; *at != '\0'; at++) {
            *at = *at == '_' ? ' ' : *at;
        }
        kmip_error *error = NULL;
        kmip_status status =
            kmip_tape_key_identifier(format, kad, u_len, kad, a_len, &identifier, &error);
        refused_with(status, error, words);
        CHECK(identifier == NULL);
        error = NULL;
        status = kmip_tape_attributes_to_create(format, kad, u_len, kad, a_len, "XXA012A1",
                                                attributes, &error);
        refused_with(status, error, words);
        error = NULL;
        status = kmip_tape_attributes_to_locate(format, kad, u_len, kad, a_len, attributes, &error);
        refused_with(status, error, words);
        CHECK(kmip_attributes_count(attributes) == 0);
    }
    kmip_string_free(identifier);
    kmip_attributes_free(attributes);
}

static void common_tape_key_refused(void)
{
    rows("tape_key_refused", tape_refused);
    const uint8_t kad[] = {1};
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_error *error = NULL;
    kmip_status status = kmip_tape_attributes_to_create(KMIP_TAPE_FORMAT_LTO4, kad, 1, kad, 1, "",
                                                        attributes, &error);
    refused_with(status, error, "the barcode of the tape is empty");
    /* What only C can get wrong. */
    error = NULL;
    status = kmip_tape_attributes_to_create(KMIP_TAPE_FORMAT_LTO4, kad, 1, kad, 1, NULL, attributes,
                                            &error);
    refused_with(status, error, "barcode is required");
    error = NULL;
    status = kmip_tape_attributes_to_locate(0, kad, 1, kad, 1, attributes, &error);
    refused_with(status, error, "format is not one of KMIP_TAPE_FORMAT_*");
    error = NULL;
    status = kmip_tape_attributes_to_locate(KMIP_TAPE_FORMAT_LTO, kad, 1, NULL, 1, attributes,
                                            &error);
    refused_with(status, error, "authenticated_kad is required");
    error = NULL;
    status = kmip_tape_attributes_to_locate(KMIP_TAPE_FORMAT_LTO, kad, 1, kad, 1, NULL, &error);
    refused_with(status, error, "attributes is required");
    CHECK(kmip_attributes_count(attributes) == 0);
    kmip_attributes_free(attributes);
}

/* Signing tokens. */

static const char *env(const char *name)
{
    const char *value = getenv(name);
    if (value == NULL) {
        fprintf(stderr, "%s is not set: run this through `cargo test -p kmipkit-ffi`\n", name);
        exit(2);
    }
    return value;
}

/* Registers a key of the vectors and activates it: its identifier. */
static char *registered(kmip_client *client, uint32_t object_type, uint32_t algorithm,
                        const char *digits)
{
    const bool is_private = object_type == KMIP_OBJECT_TYPE_PRIVATE_KEY;
    uint8_t material[FIELD];
    const size_t len = unhex(digits, material);
    kmip_key_block block = KMIP_KEY_BLOCK_INIT;
    block.key_format_type = is_private ? KMIP_KEY_FORMAT_TYPE_PKCS_8 : KMIP_KEY_FORMAT_TYPE_X_509;
    block.key_material = (kmip_bytes){material, len};
    block.cryptographic_algorithm = algorithm;
    kmip_item *object = NULL, *key_block = NULL;
    OK(kmip_key_block_to_item(&block, &key_block, &error));
    object = kmip_item_structure(is_private ? KMIP_TAG_PRIVATE_KEY : KMIP_TAG_PUBLIC_KEY);
    CHECK(kmip_item_add(object, key_block));
    kmip_attributes *attributes = kmip_attributes_new();
    CHECK(kmip_attributes_add_usage(attributes, is_private
                                                    ? KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN
                                                    : KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY));
    kmip_register_request request = KMIP_REGISTER_REQUEST_INIT;
    request.object_type = object_type;
    request.object = object;
    request.attributes = attributes;
    kmip_register_response made = KMIP_REGISTER_RESPONSE_INIT;
    OK(kmip_register(client, &request, &made, &error));
    char *identifier = strdup(made.unique_identifier.text ? made.unique_identifier.text : "");
    kmip_response_free(&made);
    kmip_activate_request activate = KMIP_ACTIVATE_REQUEST_INIT;
    activate.unique_identifier.text = identifier;
    kmip_activate_response active = KMIP_ACTIVATE_RESPONSE_INIT;
    OK(kmip_activate(client, &activate, &active, &error));
    kmip_response_free(&active);
    kmip_attributes_free(attributes);
    kmip_item_free(object);
    return identifier;
}

/* Whether `text` is `bytes` in base64url, without padding. */
static bool is_base64url(const char *text, const uint8_t *bytes, size_t len)
{
    static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    uint32_t held = 0;
    unsigned bits = 0;
    size_t at = 0;
    for (; *text != '\0'; text++) {
        const char *digit = strchr(digits, *text);
        if (digit == NULL) {
            return false;
        }
        held = (held << 6 | (uint32_t)(digit - digits)) & 0xFFFF;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (at >= len || bytes[at++] != (uint8_t)(held >> bits)) {
                return false;
            }
        }
    }
    return at == len;
}

/* A client of the server whose signatures are real. */
static kmip_client *connected(void)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = (uint16_t)atoi(env("KMIP_TEST_PORT"));
    options.ca_file = env("KMIP_TEST_CA");
    options.certificate_file = env("KMIP_TEST_CERT");
    options.key_file = env("KMIP_TEST_KEY");
    kmip_client *client = NULL;
    OK(kmip_connect(&options, &client, &error));
    return client;
}

static void not_now(void *user, const uint8_t *message, size_t length, kmip_verdict *verdict)
{
    (void)user;
    kmip_item *read = NULL;
    OK(kmip_item_decode(KMIP_ENCODING_TTLV, message, length, NULL, &read, &error));
    uint32_t operation = 0;
    CHECK(kmip_item_get_enumeration(kmip_item_find(read, KMIP_TAG_OPERATION), &operation));
    if (operation == KMIP_OPERATION_DESTROY || operation == KMIP_OPERATION_ENCRYPT) {
        kmip_verdict_refuse(verdict, "not now", NULL);
    }
    kmip_item_free(read);
}

static void refused_now(kmip_status status, kmip_error *why, bool nothing_was_sent)
{
    CHECK(status == KMIP_STATUS_REFUSED);
    CHECK(strstr(kmip_error_message(why), "not now") != NULL);
    CHECK(kmip_error_nothing_was_sent(why) == nothing_was_sent);
    kmip_error_free(why);
}

static void common_later_request_refused(void)
{
    kmip_client *client = connected();
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    kmip_attributes *attributes = kmip_attributes_new();
    CHECK(kmip_attributes_add_item(attributes, kmip_item_enumeration(KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                                                     KMIP_CRYPTOGRAPHIC_ALGORITHM_AES)));
    CHECK(kmip_attributes_add_item(attributes, kmip_item_integer(KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256)));
    CHECK(kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                                    KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT));
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_create_response made = KMIP_CREATE_RESPONSE_INIT;
    OK(kmip_create(client, &request, &made, &error));
    kmip_activate_request activate = KMIP_ACTIVATE_REQUEST_INIT;
    activate.unique_identifier = made.unique_identifier;
    kmip_activate_response active = KMIP_ACTIVATE_RESPONSE_INIT;
    OK(kmip_activate(client, &activate, &active, &error));
    kmip_response_free(&active);
    kmip_envelope *envelope = NULL;
    OK(kmip_envelope_new(&made.unique_identifier, &envelope, &error));
    kmip_buffer sealed = KMIP_BUFFER_INIT, out = KMIP_BUFFER_INIT;
    OK(kmip_envelope_seal(envelope, client, (const uint8_t *)"data", 4, NULL, 0, &sealed, &error));

    OK(kmip_client_set_request_hook(client, not_now, NULL, &error));
    kmip_error *why = NULL;
    kmip_status status = kmip_envelope_rewrap(envelope, client, sealed.data, sealed.len,
                                              &made.unique_identifier, &out, &why);
    refused_now(status, why, false);
    kmip_item *reason = kmip_item_revocation_reason(KMIP_REVOCATION_REASON_CODE_SUPERSEDED, NULL);
    kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
    why = NULL;
    status = kmip_retire(client, &made.unique_identifier, reason, 0, &destroyed, &why);
    refused_now(status, why, false);
    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier = made.unique_identifier;
    why = NULL;
    status = kmip_destroy(client, &destroy, &destroyed, &why);
    refused_now(status, why, true);
    kmip_item_free(reason);
    kmip_buffer_free(&sealed);
    kmip_envelope_free(envelope);
    kmip_attributes_free(attributes);
    kmip_response_free(&made);
    kmip_client_free(client);
}

static void common_key_error_after_the_server_was_asked(void)
{
    kmip_client *client = connected();
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    kmip_attributes *attributes = kmip_attributes_new();
    CHECK(kmip_attributes_add_item(attributes, kmip_item_enumeration(KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                                                     KMIP_CRYPTOGRAPHIC_ALGORITHM_AES)));
    CHECK(kmip_attributes_add_item(attributes, kmip_item_integer(KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256)));
    CHECK(kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                                    KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT));
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_create_response made = KMIP_CREATE_RESPONSE_INIT;
    OK(kmip_create(client, &request, &made, &error));
    kmip_activate_request activate = KMIP_ACTIVATE_REQUEST_INIT;
    activate.unique_identifier = made.unique_identifier;
    kmip_activate_response active = KMIP_ACTIVATE_RESPONSE_INIT;
    OK(kmip_activate(client, &activate, &active, &error));
    kmip_response_free(&active);
    const uint8_t *data = (const uint8_t *)"data";
    kmip_envelope *envelope = NULL, *none = NULL;
    OK(kmip_envelope_new(&made.unique_identifier, &envelope, &error));
    kmip_buffer sealed = KMIP_BUFFER_INIT;
    OK(kmip_envelope_seal(envelope, client, data, 4, NULL, 0, &sealed, &error));
    char letters[1026];
    memset(letters, 'a', 1025);
    letters[1025] = '\0';
    const kmip_id too_long = {.text = letters};
    OK(kmip_envelope_new(&too_long, &none, &error));
    kmip_jws_key *key = NULL;
    kmip_error *why = NULL;
    CHECK(kmip_jws_key_read(client, &made.unique_identifier, NULL, &key, &why) ==
          KMIP_STATUS_CONFIGURATION);
    CHECK(why != NULL && !kmip_error_nothing_was_sent(why));
    kmip_error_free(why);
    kmip_buffer out = KMIP_BUFFER_INIT;
    CHECK(kmip_envelope_rewrap(envelope, client, sealed.data, sealed.len, &too_long, &out, &why) ==
          KMIP_STATUS_CONFIGURATION);
    CHECK(!kmip_error_nothing_was_sent(why));
    kmip_error_free(why);
    CHECK(kmip_byok_wrap(client, &made.unique_identifier, KMIP_CLOUD_AWS, (const uint8_t *)"none", 4,
                         NULL, &out, &why) == KMIP_STATUS_CONFIGURATION);
    CHECK(kmip_error_nothing_was_sent(why));
    kmip_error_free(why);
    CHECK(kmip_envelope_seal(none, client, data, 4, NULL, 0, &out, &why) ==
          KMIP_STATUS_CONFIGURATION);
    CHECK(kmip_error_nothing_was_sent(why));
    kmip_error_free(why);
    kmip_buffer_free(&sealed);
    kmip_envelope_free(none);
    kmip_envelope_free(envelope);
    kmip_response_free(&made);
    kmip_attributes_free(attributes);
    kmip_client_free(client);
}

static void common_jwt_vectors(void)
{
    kmip_client *client = connected();
    char path[512], line[2 * FIELD];
    snprintf(path, sizeof path, "%s/vectors.txt", env("KMIP_TEST_JWT"));
    FILE *list = fopen(path, "r");
    CHECK(list != NULL);
    int checked = 0;
    while (client != NULL && list != NULL && fgets(line, sizeof line, list) != NULL) {
        line[strcspn(line, "\r\n")] = '\0';
        /* The name, the algorithm, the kid, the two keys, the input and the signature. */
        const char *words[7] = {""};
        int count = 0;
        for (char *next = strtok(line, " "); next != NULL && count < 7; next = strtok(NULL, " ")) {
            words[count++] = next;
        }
        if (count < 7 || words[0][0] == '#' || strcmp(words[3], "-") == 0) {
            continue;
        }
        const bool ecdsa = strncmp(words[1], "ES", 2) == 0;
        const uint32_t algorithm = ecdsa ? KMIP_CRYPTOGRAPHIC_ALGORITHM_ECDSA
                                   : strncmp(words[1], "RS", 2) == 0
                                       ? KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA
                                       : KMIP_CRYPTOGRAPHIC_ALGORITHM_ED25519;
        char *public_key = registered(client, KMIP_OBJECT_TYPE_PUBLIC_KEY, algorithm, words[4]);
        char *private_key = registered(client, KMIP_OBJECT_TYPE_PRIVATE_KEY, algorithm, words[3]);
        kmip_jws_key *key = NULL;
        OK(kmip_jws_key_read(client, &(kmip_id){.text = public_key}, NULL, &key, &error));
        CHECK(key != NULL && strcmp(kmip_jws_key_algorithm(key), words[1]) == 0 &&
              strcmp(kmip_jws_key_kid(key), words[2]) == 0);
        kmip_buffer signature = KMIP_BUFFER_INIT;
        OK(kmip_jws_key_sign(key, client, &(kmip_id){.text = private_key}, (const uint8_t *)words[5], strlen(words[5]),
                             &signature, &error));
        /* ECDSA signs with a random number. */
        CHECK(is_base64url(words[6], signature.data, signature.len) == !ecdsa);
        kmip_buffer_free(&signature);
        kmip_jws_key_free(key);
        free(public_key);
        free(private_key);
        checked++;
    }
    if (list != NULL) {
        fclose(list);
    }
    CHECK(checked == 4);
    kmip_client_free(client);
}

/* The first message named the object by the Reference k1. */
static void named_by_reference(struct in_memory *on)
{
    const kmip_item *sent = kmip_item_find(on->first, KMIP_TAG_UNIQUE_IDENTIFIER);
    const kmip_bytes text = kmip_item_get_text(sent);
    CHECK(sent != NULL && kmip_item_type(sent) == KMIP_ITEM_TYPE_REFERENCE);
    CHECK(text.len == 2 && memcmp(text.data, "k1", 2) == 0);
    close_in_memory(on);
}

static void give_a_reference(const row *row)
{
    const kmip_id key = {.text = "k1", .kind = KMIP_ID_REFERENCE};
    struct in_memory retired = {0}, wrapped = {0}, read = {0}, sealed = {0};

    open_in(&retired, KMIP_VERSION_3_0);
    kmip_item *reason = kmip_item_revocation_reason(KMIP_REVOCATION_REASON_CODE_SUPERSEDED, NULL);
    kmip_destroy_response response = KMIP_DESTROY_RESPONSE_INIT;
    CHECK(kmip_retire(retired.client, &key, reason, 0, &response, NULL) == KMIP_STATUS_SERVER);
    kmip_item_free(reason);
    named_by_reference(&retired);

    open_in(&wrapped, KMIP_VERSION_3_0);
    uint8_t wrapping[FIELD];
    const size_t len = unhex(row->field[0], wrapping);
    kmip_buffer out = KMIP_BUFFER_INIT;
    CHECK(kmip_byok_wrap(wrapped.client, &key, KMIP_CLOUD_AWS, wrapping, len, NULL, &out, NULL) ==
          KMIP_STATUS_SERVER);
    named_by_reference(&wrapped);

    open_in(&read, KMIP_VERSION_3_0);
    kmip_jws_key *signer = NULL;
    CHECK(kmip_jws_key_read(read.client, &key, NULL, &signer, NULL) == KMIP_STATUS_SERVER);
    named_by_reference(&read);

    open_in(&sealed, KMIP_VERSION_3_0);
    kmip_envelope *envelope = NULL;
    OK(kmip_envelope_new(&key, &envelope, &error));
    CHECK(kmip_envelope_key(envelope)->kind == KMIP_ID_REFERENCE);
    CHECK(kmip_envelope_seal(envelope, sealed.client, (const uint8_t *)"data", 4,
                             (const uint8_t *)"context", 7, &out, NULL) == KMIP_STATUS_SERVER);
    kmip_envelope_free(envelope);
    named_by_reference(&sealed);
}

static void common_helpers_take_a_reference(void)
{
    rows("helpers_take_a_reference", give_a_reference);
}

static void common_request_of_re_provision(void)
{
    struct in_memory on = {0};
    open_in_memory(&on);
    kmip_item *certificate =
        kmip_item_certificate(KMIP_CERTIFICATE_TYPE_X_509, (const uint8_t *)"der", 3);
    kmip_re_provision_request request = KMIP_RE_PROVISION_REQUEST_INIT;
    request.certificate = certificate;
    kmip_re_provision_response response = KMIP_RE_PROVISION_RESPONSE_INIT;
    CHECK(kmip_re_provision(on.client, &request, &response, NULL) == KMIP_STATUS_SERVER);
    kmip_item_free(certificate);
    uint32_t operation = 0;
    CHECK(kmip_item_get_enumeration(kmip_item_find(on.first, KMIP_TAG_OPERATION), &operation) &&
          operation == KMIP_OPERATION_RE_PROVISION);
    const kmip_bytes value =
        kmip_item_get_bytes(kmip_item_find(on.first, KMIP_TAG_CERTIFICATE_VALUE));
    CHECK(value.len == 3 && memcmp(value.data, "der", 3) == 0);
    close_in_memory(&on);
}

static void common_probe_with_a_connection_for_each_request(void)
{
    kmip_options connection = nobody();
    connection.port = 0;
    connection.version = 0;
    connection.connection = KMIP_CONNECTION_PER_REQUEST;
    kmip_probe_options options = KMIP_PROBE_OPTIONS_INIT;
    options.connection = &connection;
    options.tls_port = options.https_port = 1;
    kmip_probe_result *result = NULL;
    OK(kmip_probe_run(&options, &result, &error));
    CHECK(kmip_probe_result_exit(result) == KMIP_PROBE_EXIT_FAILED);
    kmip_probe_result_free(result);
    connection.mask_names = KMIP_MASK_NAMES_NUMBER;
    kmip_error *error = NULL;
    CHECK(kmip_probe_run(&options, &result, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "connection.mask_names") != NULL);
    kmip_error_free(error);
}

/* Without a delay: a longest wait of zero is one not given here. */
static void count_retries(void *user, const kmip_event *event)
{
    *(int *)user += event->kind == KMIP_EVENT_RETRYING;
}

static void common_retry_without_a_wait(void)
{
    kmip_retry retry = KMIP_RETRY_INIT;
    retry.attempts = 3;
    int retries = 0;
    kmip_options options = nobody();
    options.connect_retry = &retry;
    options.trace = count_retries;
    options.trace_user = &retries;
    kmip_client *client = NULL;
    const time_t started = time(NULL);
    CHECK(kmip_connect(&options, &client, NULL) == KMIP_STATUS_CONNECTION);
    CHECK(retries == 3 && difftime(time(NULL), started) < 30);
    retry.attempts = 0;
    retry.backoff = 2;
    retry.max_delay_ms = 30000;
    CHECK(kmip_connect(&options, &client, NULL) == KMIP_STATUS_CONNECTION);
    CHECK(retries == 3);
}

/* The settings of TLS are checked without a server. */
static void common_tls_suite_that_openssl_does_not_have(void)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.cipher_suites = "TLS_AES_256_GCM_SHA384:TLS_AES_256_GCM_SHA348";
    kmip_error *refused = NULL;
    CHECK(kmip_options_check_tls(&options, &refused) == KMIP_STATUS_CONFIGURATION);
    CHECK(strstr(kmip_error_message(refused), "TLS_AES_256_GCM_SHA348") != NULL);
    CHECK(strcmp(kmip_error_get_values(refused)->setting, "cipher_suites") == 0);
    kmip_error_free(refused);
    options.cipher_suites = "TLS_AES_256_GCM_SHA384";
    OK(kmip_options_check_tls(&options, &error));
}

int main(void)
{
    common_tls_suite_that_openssl_does_not_have();
    common_retry_without_a_wait();
    common_request_of_re_provision();
    common_helpers_take_a_reference();
    common_item_written_and_read();
    common_item_equal_to_another();
    common_item_read_within_limits();
    common_item_shown_to_a_person();
    common_parameters_ready_to_use();
    common_parameters_in_a_request();
    common_keys_made_for_one_thing();
    common_usage_and_date_said_again();
    common_keys_and_certificates_registered();
    common_objects_as_files();
    common_message_of_too_many_items();
    common_answers_of_a_handler();
    common_respond_to_so_many_items();
    common_probe_with_a_connection_for_each_request();
    common_item_of_pkcs11_by_its_name();
    common_item_text_that_is_no_text();
    common_payload_as_an_item();
    common_names_of_the_standard();
    common_names_in_json_and_xml();
    common_message_with_its_header();
    common_message_as_its_type();
    common_structure_missing_or_unexpected();
    common_adjustment_of_each_type();
    common_vendor_attribute_by_its_name();
    common_message_extensions();
    common_vendor_of_the_program();
    common_vendor_file_that_is_checked();
    common_settings_as_a_naming();
    common_profile_that_is_refused();
    common_request_with_an_empty_identifier();
    common_request_with_an_empty_text();
    common_request_with_limits_of_zero();
    common_attribute_reference_of_a_tag();
    common_link_to_a_name();
    common_object_type_of_an_item();
    common_structure_with_a_zero();
    common_request_with_a_zero_in_a_text();
    common_secrets_are_not_shown();
    common_transport_that_throws();
    common_transport_that_says_its_error();
    common_nobody_listens();
    common_unread_answer_says_its_encoding();
    common_tls_details_of_one_connection();
    common_refusal_says_how_it_was_sent();
    common_batch_setting_taken_back();
    common_error_with_a_long_identifier();
    common_refusal_in_another_version();
    rows("refusal_in_another_version", refusal_through_the_asynchronous_pool);
    common_batch_answer_that_cannot_be_read();
    common_batch_with_the_request_as_it_was_added();
    common_batch_with_the_receipt_of_another();
    common_batch_is_sent_once();
    common_batch_that_is_empty();
    common_pool_of_size_zero();
    common_pool_counts_after_closing();
    common_credentials_in_their_order();
    common_pool_checks_without_a_connection();
    common_async_pool_says_its_version();
    common_envelope_limits();
    common_key_error_after_the_server_was_asked();
    common_later_request_refused();
    common_tape_key_attributes();
    common_tape_key_refused();
    common_jwt_vectors();
    if (failures != 0) {
        fprintf(stderr, "%d checks failed\n", (int)failures);
        return 1;
    }
    printf("ok\n");
    return 0;
}
