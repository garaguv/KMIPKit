/*
 * The C ABI, used from C: what a C program does with the header, against a
 * server on the loopback interface (the fake server of the Rust tests,
 * started by tests/c.rs, which also compiles and runs this file with the
 * address and undefined-behaviour sanitizers).
 *
 * The environment says where the server is and where the certificates are:
 * KMIP_TEST_PORT, KMIP_TEST_CA, KMIP_TEST_CERT, KMIP_TEST_KEY, and for the
 * listener of this program KMIP_TEST_SERVER_CERT and KMIP_TEST_SERVER_KEY;
 * the same keys encrypted are KMIP_TEST_ENCRYPTED_KEY and
 * KMIP_TEST_ENCRYPTED_SERVER_KEY, with the passphrase
 * KMIP_TEST_KEY_PASSPHRASE. KMIP_TEST_ECHO_PORT is a server that answers
 * each request in JSON or XML with a failure whose message is the request
 * as it arrived: what the tests of the settings look at.
 * KMIP_TEST_UNREADABLE_PORT is one that answers every request with a
 * message that cannot be read, in the encoding of the request, with
 * `hunter2` in it: what the tests of `keep_unread_answer` look at.
 * KMIP_TEST_OTHER_IDENTIFIER_PORT is one whose answers name another object
 * than their request did (`id` comes back as `id-other`; Create is answered
 * as it is): what the tests of `identifier_check` look at.
 * KMIP_TEST_TRICKLING_PORT is one that answers a byte at a time, 20 ms
 * apart: what the test of `exchange_timeout_ms` looks at.
 * KMIP_TEST_POSTING_PORT takes a line, `<port> <what>`, posts to the listener
 * over HTTPS at that port what cannot be read, or what comes after the header of
 * a balancer, and gives back the answers.
 * KMIP_TEST_SESSIONS_PORT is one that gives TLS sessions; `<port> resumed`, to
 * KMIP_TEST_POSTING_PORT, gives how many of its connections took one up.
 * KMIP_TEST_OTHER_CERT and KMIP_TEST_OTHER_KEY are those of another client.
 * KMIP_TEST_COSMIAN_PORT, KMIP_TEST_COSMIAN_NEXT_PORT and
 * KMIP_TEST_EXAMPLE_PORT answer Query Server Information as Cosmian KMS
 * 5.30.0, Cosmian KMS 5.31.0 and Example KMS 1.2.0, the product of the
 * profile in the file KMIP_TEST_PROFILE_FILE: what the tests of detecting
 * and loading profiles look at.
 */

/* strdup */
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "kmipkit.h"
#include "relay.h"

/* Below, for the tests before it. */
static kmip_client *echo_client(kmip_options opts, uint32_t encoding);
static char *echoed_create(kmip_client *client, const kmip_call *call);

/* The threads of a test count in it too. */
static _Atomic int failures = 0;

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__,  \
                    #condition);                                              \
            failures++;                                                       \
        }                                                                     \
    } while (0)

/* Fails the test with the error's message if the call did not work. */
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

/* The call is refused for an argument of the caller; its last one is
 * `&error`. */
#define REFUSED(call)                                                         \
    do {                                                                      \
        kmip_error *error = NULL;                                             \
        CHECK((call) == KMIP_STATUS_INVALID_ARGUMENT);                        \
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

static kmip_options options(void)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = (uint16_t)atoi(env("KMIP_TEST_PORT"));
    options.ca_file = env("KMIP_TEST_CA");
    options.certificate_file = env("KMIP_TEST_CERT");
    options.key_file = env("KMIP_TEST_KEY");
    options.timeout_ms = 10000;
    return options;
}

/* TTLV may have any size, but for who gives limits: also if they are all 0. */
static void test_ttlv_of_any_size(void)
{
    const size_t large = 17 * 1024 * 1024;
    uint8_t *bytes = calloc(large, 1);
    kmip_item *item = kmip_item_bytes(KMIP_TAG_DATA, bytes, large), *read = NULL;
    free(bytes);
    kmip_buffer ttlv = KMIP_BUFFER_INIT;
    OK(kmip_item_encode(item, KMIP_ENCODING_TTLV, NULL, &ttlv, &error));
    OK(kmip_item_decode(KMIP_ENCODING_TTLV, ttlv.data, ttlv.len, NULL, &read, &error));
    kmip_item_free(read);
    read = NULL;
    const kmip_reading how = KMIP_READING_INIT;
    kmip_error *refused = NULL;
    CHECK(kmip_item_decode(KMIP_ENCODING_TTLV, ttlv.data, ttlv.len, &how, &read, &refused) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(read == NULL);
    kmip_error_free(refused);
    kmip_buffer_free(&ttlv);
    kmip_item_free(item);
}

/* Says what is done with attributes that cannot be read, and nothing else. */
static kmip_status unreadable(kmip_client *client, uint32_t what, kmip_error **error)
{
    kmip_settings settings = KMIP_SETTINGS_INIT;
    settings.unreadable_attributes = what;
    return kmip_client_set_settings(client, &settings, error);
}

/* An AES key of 256 bits called `name`; the caller frees the identifier. */
static char *create_key(kmip_client *client, const char *name)
{
    kmip_attributes *attributes = kmip_attributes_new();
    CHECK(kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                          KMIP_CRYPTOGRAPHIC_ALGORITHM_AES));
    CHECK(kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256));
    CHECK(kmip_attributes_add_integer(
        attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
        KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT | KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT));
    CHECK(kmip_attributes_add_name(attributes, name, 0));

    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_create_response response = KMIP_CREATE_RESPONSE_INIT;
    char *id = NULL;
    OK(kmip_create(client, &request, &response, &error));
    if (response.owner != NULL) {
        CHECK(response.object_type == KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
        CHECK(response.unique_identifier.kind == KMIP_ID_TEXT);
        CHECK(response.unique_identifier.text != NULL);
        /* The response as it arrived, in the encoding of the connection. */
        CHECK((response.raw_ttlv.data != NULL && response.raw_ttlv.len > 8) ||
              (response.raw_json.data != NULL && response.raw_json.len > 8));
        id = strdup(response.unique_identifier.text);
    }
    kmip_response_free(&response);
    CHECK(response.owner == NULL);
    kmip_attributes_free(attributes);
    return id;
}

static void test_names_and_statuses(void)
{
    CHECK(strcmp(kmip_status_name(KMIP_STATUS_OK), "OK") == 0);
    CHECK(strcmp(kmip_status_name(KMIP_STATUS_TIMEOUT), "TIMEOUT") == 0);
    CHECK(strcmp(kmip_status_name(KMIP_STATUS_INVALID_ARGUMENT), "INVALID_ARGUMENT") == 0);
    CHECK(kmip_status_name(999) == NULL);

    /* Where an error comes from: the server's KMIP answer for three
     * statuses, the library for every other. */
    for (kmip_status status = 1; status <= 13; status++) {
        int server = status == KMIP_STATUS_SERVER || status == KMIP_STATUS_PENDING ||
                     status == KMIP_STATUS_NOT_PERFORMED;
        CHECK(kmip_status_origin(status) ==
              (server ? KMIP_ORIGIN_SERVER : KMIP_ORIGIN_LIBRARY));
    }
    CHECK(kmip_status_origin(KMIP_STATUS_INVALID_ARGUMENT) == KMIP_ORIGIN_LIBRARY);
    CHECK(kmip_status_origin(KMIP_STATUS_INTERNAL) == KMIP_ORIGIN_LIBRARY);
    CHECK(kmip_status_origin(KMIP_STATUS_OK) == 0);
    CHECK(kmip_status_origin(999) == 0);
    CHECK(kmip_error_origin(NULL) == 0);
    CHECK(kmip_error_detail(NULL) == NULL);
    CHECK(strcmp(kmip_tag_name(KMIP_TAG_UNIQUE_IDENTIFIER), "Unique Identifier") == 0);
    CHECK(kmip_tag_name(0x123456) == NULL);
    CHECK(strcmp(kmip_value_name(KMIP_TAG_OBJECT_TYPE, KMIP_OBJECT_TYPE_SYMMETRIC_KEY),
                 "Symmetric Key") == 0);
    CHECK(strcmp(kmip_value_name(KMIP_TAG_OPERATION, KMIP_OPERATION_RE_KEY), "Re-key") == 0);
    CHECK(strcmp(kmip_value_name(KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                                 KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT),
                 "Encrypt") == 0);
    CHECK(kmip_value_name(KMIP_TAG_OBJECT_TYPE, 0x7777) == NULL);
    CHECK(kmip_tag_in_version(KMIP_TAG_UNIQUE_IDENTIFIER, KMIP_VERSION_2_0));
    CHECK(kmip_tag_in_version(KMIP_TAG_ROTATE_NAME, KMIP_VERSION_2_1));
    CHECK(!kmip_tag_in_version(KMIP_TAG_ROTATE_NAME, KMIP_VERSION_2_0));
    CHECK(!kmip_tag_in_version(0x123456, KMIP_VERSION_2_0));
    CHECK(!kmip_tag_in_version(KMIP_TAG_UNIQUE_IDENTIFIER, 7));
    CHECK(strlen(kmip_library_version()) >= 5);
    CHECK(strncmp(kmip_openssl_version(), "OpenSSL ", 8) == 0);
    bool by_default = false, loaded = false;
    char *module = NULL, *module_version = NULL;
    bool in_use = kmip_copy_fips_state(&by_default, &loaded, &module, &module_version);
    CHECK(in_use == (by_default && loaded));
    CHECK(loaded == (module_version != NULL) && loaded == (module != NULL));
    /* The job of CI that turns the FIPS module on says so (docs/fips.md). */
    CHECK(in_use || getenv("KMIPKIT_TESTS_FIPS") == NULL);
    CHECK(kmip_copy_fips_state(NULL, NULL, NULL, NULL) == in_use);
    kmip_string_free(module);
    kmip_string_free(module_version);
    /* The library this program runs with is of the ABI of its header. */
    CHECK(kmip_abi_version() == KMIP_ABI_VERSION);
    CHECK(KMIP_ABI_VERSION >= 1);
    CHECK(strcmp(kmip_vendor_product("cosmian"), "Cosmian KMS") == 0);
    CHECK(kmip_vendor_product("no such product") == NULL);
    CHECK(kmip_vendor_product_count() >= 1);
    CHECK(kmip_vendor_product_at(0) != NULL);
    CHECK(kmip_vendor_product_at(kmip_vendor_product_count()) == NULL);
    CHECK(kmip_vendor_tag("Cosmian KMS", "CertificateAttributes") ==
          KMIP_COSMIAN_TAG_CERTIFICATE_ATTRIBUTES);
    /* The whole list of what a product adds, by any name of the product. */
    CHECK(kmip_vendor_tag_count("cosmian") >= 1);
    CHECK(kmip_vendor_tag_count("no such product") == 0);
    CHECK(kmip_vendor_tag_at("cosmian", kmip_vendor_tag_count("cosmian")) == NULL);
    CHECK(kmip_vendor_value_at("cosmian", kmip_vendor_value_count("cosmian")) == NULL);
    bool listed = false;
    for (size_t i = 0; i < kmip_vendor_tag_count("cosmian"); i++) {
        const kmip_vendor_entry *entry = kmip_vendor_tag_at("cosmian", i);
        if (entry->value == KMIP_COSMIAN_TAG_CERTIFICATE_ATTRIBUTES) {
            listed = strcmp(entry->wire_name, "CertificateAttributes") == 0 &&
                     entry->item_type == KMIP_ITEM_TYPE_STRUCTURE && entry->enumeration == NULL &&
                     entry->tags.count == 0;
        }
    }
    CHECK(listed);
    listed = false;
    for (size_t i = 0; i < kmip_vendor_value_count("cosmian"); i++) {
        const kmip_vendor_entry *entry = kmip_vendor_value_at("cosmian", i);
        if (entry->value == KMIP_COSMIAN_BLOCK_CIPHER_MODE_GCM_SIV &&
            strcmp(entry->enumeration, "Block Cipher Mode") == 0) {
            listed = entry->tags.count == 1 &&
                     entry->tags.items[0] == KMIP_TAG_BLOCK_CIPHER_MODE &&
                     entry->item_type == 0 && !entry->introduced && entry->until == NULL &&
                     strcmp(entry->since, "5.30.0") == 0;
        }
    }
    CHECK(listed);
    CHECK(KMIP_COSMIAN_TAG_CERTIFICATE_ATTRIBUTES >= KMIP_TAG_EXTENSION_FIRST &&
          KMIP_COSMIAN_TAG_CERTIFICATE_ATTRIBUTES <= KMIP_TAG_EXTENSION_LAST);
    CHECK(KMIP_COSMIAN_BLOCK_CIPHER_MODE_GCM_SIV >= KMIP_ENUMERATION_EXTENSION_FIRST);

    char *mask = kmip_mask_describe(KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                                    KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                        KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);
    CHECK(mask != NULL && strcmp(mask, "Encrypt | Decrypt") == 0);
    kmip_string_free(mask);
    mask = kmip_mask_describe(KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, 0);
    CHECK(mask != NULL && strcmp(mask, "0") == 0);
    kmip_string_free(mask);
    mask = kmip_mask_describe(KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, 0x80000004u);
    CHECK(mask != NULL && strcmp(mask, "Encrypt | 0x80000000") == 0);
    kmip_string_free(mask);
    CHECK(kmip_mask_describe(KMIP_TAG_OBJECT_TYPE, 1) == NULL);
    CHECK(kmip_value_name(KMIP_TAG_NAME_VALUE, 1) == NULL);
}

static void test_items(void)
{
    kmip_item *parameters = kmip_item_structure(KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS);
    bool added = true;
    added &= kmip_item_add(parameters, kmip_item_enumeration(KMIP_TAG_BLOCK_CIPHER_MODE,
                                                             KMIP_BLOCK_CIPHER_MODE_GCM));
    added &= kmip_item_add(parameters, kmip_item_integer(KMIP_TAG_TAG_LENGTH, 16));
    added &= kmip_item_add(parameters, kmip_item_text(KMIP_TAG_NAME_VALUE, "héllo"));
    CHECK(added);
    CHECK(!kmip_item_add(NULL, kmip_item_integer(KMIP_TAG_TAG_LENGTH, 1)));
    CHECK(kmip_item_structure(0x12) == NULL);

    /* The identifier of an object has the type its version gives it. */
    kmip_item *before = kmip_item_unique_identifier(KMIP_TAG_UNIQUE_IDENTIFIER, "a-key",
                                                    KMIP_VERSION_2_1);
    kmip_item *since = kmip_item_unique_identifier(KMIP_TAG_UNIQUE_IDENTIFIER, "a-key",
                                                   KMIP_VERSION_3_0);
    CHECK(kmip_item_type(before) == KMIP_ITEM_TYPE_TEXT_STRING);
    CHECK(kmip_item_type(since) == KMIP_ITEM_TYPE_IDENTIFIER);
    CHECK(kmip_item_unique_identifier(KMIP_TAG_UNIQUE_IDENTIFIER, "a-key", 7) == NULL);
    kmip_item_free(before);
    kmip_item_free(since);
    kmip_item *mask = kmip_item_mask(KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                                     KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                         KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);
    int32_t bits = 0;
    CHECK(kmip_item_type(mask) == KMIP_ITEM_TYPE_INTEGER);
    CHECK(kmip_item_get_integer(mask, &bits) && bits == 12);
    kmip_item_free(mask);

    CHECK(kmip_item_tag(parameters) == KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS);
    CHECK(kmip_item_type(parameters) == KMIP_ITEM_TYPE_STRUCTURE);
    CHECK(kmip_item_count(parameters) == 3);
    uint32_t mode = 0;
    CHECK(kmip_item_get_enumeration(kmip_item_child(parameters, KMIP_TAG_BLOCK_CIPHER_MODE), &mode));
    CHECK(mode == KMIP_BLOCK_CIPHER_MODE_GCM);
    int32_t length = 0;
    CHECK(kmip_item_get_integer(kmip_item_at(parameters, 1), &length) && length == 16);
    CHECK(!kmip_item_get_integer(kmip_item_at(parameters, 0), &length));
    CHECK(kmip_item_at(parameters, 3) == NULL);
    kmip_bytes text = kmip_item_get_text(kmip_item_find(parameters, KMIP_TAG_NAME_VALUE));
    CHECK(text.len == 6 && memcmp(text.data, "h\xc3\xa9llo", 6) == 0);
    char *copy = kmip_item_copy_text(kmip_item_at(parameters, 2));
    CHECK(copy != NULL && strcmp(copy, "héllo") == 0);
    kmip_string_free(copy);

    /* The three encodings, there and back. */
    for (uint32_t encoding = KMIP_ENCODING_TTLV; encoding <= KMIP_ENCODING_XML; encoding++) {
        kmip_buffer encoded = KMIP_BUFFER_INIT;
        OK(kmip_item_encode(parameters, encoding, NULL, &encoded, &error));
        kmip_item *decoded = NULL;
        OK(kmip_item_decode(encoding, encoded.data, encoded.len, NULL, &decoded, &error));
        CHECK(kmip_item_count(decoded) == 3);
        CHECK(kmip_item_get_enumeration(kmip_item_at(decoded, 0), &mode) &&
              mode == KMIP_BLOCK_CIPHER_MODE_GCM);
        kmip_item_free(decoded);
        kmip_buffer_free(&encoded);
        CHECK(encoded.data == NULL);
    }

    /* A text with a zero byte is written again, of the four types that are text. */
    static const uint32_t texts[] = {KMIP_ITEM_TYPE_TEXT_STRING, KMIP_ITEM_TYPE_IDENTIFIER,
                                     KMIP_ITEM_TYPE_REFERENCE, KMIP_ITEM_TYPE_NAME_REFERENCE};
    for (size_t i = 0; i < 4; i++) {
        kmip_item *zero = kmip_item_text_of(KMIP_TAG_COMMENT, texts[i], "a\0b", 3);
        CHECK(kmip_item_type(zero) == texts[i]);
        kmip_buffer once = KMIP_BUFFER_INIT, twice = KMIP_BUFFER_INIT;
        OK(kmip_item_encode(zero, KMIP_ENCODING_TTLV, NULL, &once, &error));
        kmip_item_free(zero);
        OK(kmip_item_decode(KMIP_ENCODING_TTLV, once.data, once.len, NULL, &zero, &error));
        kmip_bytes read = kmip_item_get_text(zero);
        CHECK(read.len == 3 && memcmp(read.data, "a\0b", 3) == 0);
        kmip_item *again = kmip_item_text_of(KMIP_TAG_COMMENT, kmip_item_type(zero),
                                             (const char *)read.data, read.len);
        OK(kmip_item_encode(again, KMIP_ENCODING_TTLV, NULL, &twice, &error));
        CHECK(twice.len == once.len && memcmp(twice.data, once.data, once.len) == 0);
        kmip_item_free(zero);
        kmip_item_free(again);
        kmip_buffer_free(&once);
        kmip_buffer_free(&twice);
    }
    CHECK(kmip_item_text_of(KMIP_TAG_COMMENT, KMIP_ITEM_TYPE_INTEGER, "a", 1) == NULL);
    CHECK(kmip_item_text_of(KMIP_TAG_COMMENT, KMIP_ITEM_TYPE_TEXT_STRING, "\xff", 1) == NULL);
    CHECK(kmip_item_text_of(KMIP_TAG_COMMENT, KMIP_ITEM_TYPE_TEXT_STRING, NULL, 0) == NULL);

    char *described = kmip_item_describe(parameters, NULL);
    CHECK(described != NULL && strstr(described, "GCM") != NULL);
    kmip_string_free(described);

    kmip_item *clone = kmip_item_clone(parameters);
    kmip_item_free(parameters);
    CHECK(kmip_item_count(clone) == 3);
    /* What it takes grows with what is put in it. */
    size_t empty = kmip_item_memory(clone);
    CHECK(empty > 0 && kmip_item_memory(NULL) == 0);
    static const uint8_t nonce[4096] = {0};
    CHECK(kmip_item_add(clone, kmip_item_bytes(KMIP_TAG_IV_COUNTER_NONCE, nonce, sizeof nonce)));
    CHECK(kmip_item_memory(clone) >= empty + sizeof nonce);
    CHECK(kmip_item_memory(clone) < empty + sizeof nonce + 200);
    kmip_item_free(clone);

    /* JSON and XML with the names a vendor uses, and with numbers. */
    kmip_item *theirs = kmip_item_structure(KMIP_COSMIAN_TAG_CERTIFICATE_ATTRIBUTES);
    kmip_item_add(theirs, kmip_item_enumeration(KMIP_TAG_OBJECT_TYPE,
                                                KMIP_OBJECT_TYPE_SYMMETRIC_KEY));
    const char *products[] = {"cosmian"};
    kmip_naming names = KMIP_NAMING_INIT;
    names.vendors.items = products;
    names.vendors.count = 1;
    names.vendor_names = true;
    names.hexadecimal_enumerations = true;
    kmip_error *naming_error = NULL;
    for (uint32_t encoding = KMIP_ENCODING_TTLV; encoding <= KMIP_ENCODING_XML; encoding++) {
        kmip_buffer plain = KMIP_BUFFER_INIT, named = KMIP_BUFFER_INIT;
        kmip_item *back = NULL;
        CHECK(kmip_item_encode(theirs, encoding, NULL, &plain, &naming_error) == KMIP_STATUS_OK);
        CHECK(kmip_item_encode(theirs, encoding, &names, &named, &naming_error) ==
              KMIP_STATUS_OK);
        if (encoding != KMIP_ENCODING_TTLV && named.data != NULL && plain.data != NULL) {
            char *text = calloc(named.len + 1, 1);
            memcpy(text, named.data, named.len);
            CHECK(strstr(text, "CertificateAttributes") != NULL);
            CHECK(strstr(text, "0x00000002") != NULL && strstr(text, "SymmetricKey") == NULL);
            free(text);
            text = calloc(plain.len + 1, 1);
            memcpy(text, plain.data, plain.len);
            CHECK(strstr(text, "CertificateAttributes") == NULL);
            CHECK(strstr(text, "SymmetricKey") != NULL);
            free(text);
        }
        CHECK(kmip_item_decode(encoding, named.data, named.len,
                               &(const kmip_reading){.size = sizeof(kmip_reading), .names = &names},
                               &back, &naming_error) == KMIP_STATUS_OK);
        CHECK(kmip_item_tag(back) == KMIP_COSMIAN_TAG_CERTIFICATE_ATTRIBUTES);
        CHECK(kmip_item_count(back) == 1);
        kmip_item_free(back);
        back = NULL;
        /* Without the vendor, its name means nothing. */
        if (encoding != KMIP_ENCODING_TTLV) {
            CHECK(kmip_item_decode(encoding, named.data, named.len, NULL, &back, &naming_error) == KMIP_STATUS_INVALID_ARGUMENT);
            kmip_error_free(naming_error);
            naming_error = NULL;
        }
        kmip_buffer_free(&plain);
        kmip_buffer_free(&named);
    }
    /* The text for a person names what is the vendor's only when told whose. */
    char *plainly = kmip_item_describe(theirs, NULL);
    char *by_name = kmip_item_describe(theirs, &names);
    char *unnamed = kmip_item_describe(theirs, NULL);
    CHECK(plainly != NULL && strstr(plainly, "Certificate Attributes") == NULL);
    CHECK(by_name != NULL && strncmp(by_name, "Certificate Attributes\n", 23) == 0);
    CHECK(unnamed != NULL && strcmp(unnamed, plainly) == 0);
    CHECK(kmip_item_describe(NULL, &names) == NULL);
    kmip_string_free(plainly);
    kmip_string_free(by_name);
    kmip_string_free(unnamed);

    /* An item read within limits: its size in bytes, and how deep it nests. */
    for (uint32_t encoding = KMIP_ENCODING_TTLV; encoding <= KMIP_ENCODING_XML; encoding++) {
        kmip_buffer whole = KMIP_BUFFER_INIT;
        kmip_item *back = NULL;
        CHECK(kmip_item_encode(theirs, encoding, NULL, &whole, &naming_error) == KMIP_STATUS_OK);
        CHECK(kmip_item_decode(encoding, whole.data, whole.len,
                               &(const kmip_reading){.size = sizeof(kmip_reading)}, &back,
                               &naming_error) == KMIP_STATUS_OK);
        kmip_item_free(back);
        back = NULL;
        CHECK(kmip_item_decode(encoding, whole.data, whole.len,
                               &(const kmip_reading){.size = sizeof(kmip_reading), .max_message_size = whole.len, .max_depth = 2},
                               &back, &naming_error) == KMIP_STATUS_OK);
        CHECK(kmip_item_count(back) == 1);
        kmip_item_free(back);
        back = NULL;
        CHECK(kmip_item_decode(encoding, whole.data, whole.len,
                               &(const kmip_reading){.size = sizeof(kmip_reading), .max_message_size = whole.len - 1},
                               &back, &naming_error) == KMIP_STATUS_INVALID_ARGUMENT);
        CHECK(back == NULL && naming_error != NULL);
        kmip_error_free(naming_error);
        naming_error = NULL;
        CHECK(kmip_item_decode(encoding, whole.data, whole.len,
                               &(const kmip_reading){.size = sizeof(kmip_reading), .max_depth = 1},
                               &back, &naming_error) == KMIP_STATUS_INVALID_ARGUMENT);
        CHECK(back == NULL && naming_error != NULL);
        kmip_error_free(naming_error);
        naming_error = NULL;
        kmip_buffer_free(&whole);
    }

    products[0] = "no such product";
    CHECK(kmip_item_describe(theirs, &names) == NULL);
    kmip_buffer never = KMIP_BUFFER_INIT;
    CHECK(kmip_item_encode(theirs, KMIP_ENCODING_JSON, &names, &never, &naming_error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(naming_error);
    kmip_item_free(theirs);

    /* What is not KMIP is an error with a message, not a crash. */
    kmip_error *error = NULL;
    kmip_item *nothing = NULL;
    const uint8_t garbage[] = {1, 2, 3};
    CHECK(kmip_item_decode(KMIP_ENCODING_TTLV, garbage, sizeof garbage, NULL, &nothing, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(nothing == NULL && error != NULL && strlen(kmip_error_message(error)) > 0);
    CHECK(kmip_error_status(error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
}

static void test_attributes(void)
{
    kmip_attributes *attributes = kmip_attributes_new();
    CHECK(kmip_attributes_add_name(attributes, "a key", 0));
    CHECK(kmip_attributes_add_boolean(attributes, KMIP_TAG_SENSITIVE, true));
    CHECK(kmip_attributes_add_date_time(attributes, KMIP_TAG_ACTIVATION_DATE, 978307200));
    CHECK(kmip_attributes_add_item(attributes, kmip_item_text(KMIP_TAG_OBJECT_GROUP, "group")));
    CHECK(!kmip_attributes_add_text(attributes, KMIP_TAG_OBJECT_GROUP, NULL));
    CHECK(kmip_attributes_count(attributes) == 4);
    bool sensitive = false;
    CHECK(kmip_item_get_boolean(kmip_attributes_get(attributes, KMIP_TAG_SENSITIVE), &sensitive));
    CHECK(sensitive);
    CHECK(kmip_attributes_get(attributes, KMIP_TAG_STATE) == NULL);
    CHECK(kmip_item_tag(kmip_attributes_at(attributes, 2)) == KMIP_TAG_ACTIVATION_DATE);
    char *name = kmip_attributes_copy_name(attributes);
    CHECK(name != NULL && strcmp(name, "a key") == 0);
    kmip_string_free(name);
    kmip_attributes_free(attributes);
}

struct trace {
    int requests;
    int responses;
    int failed;
    int asynchronous;
    int vendor_fields;
    int calls;
    int refused_calls;
};

static void on_event(void *user, const kmip_event *event)
{
    struct trace *trace = user;
    /* The library that made the event says how much of it there is. */
    CHECK(event->size == sizeof(kmip_event));
    CHECK(event->text != NULL);
    /* A call of a client is of no request of an asynchronous pool. */
    CHECK(event->call_user == NULL);
    if (event->kind == KMIP_EVENT_REQUEST) {
        CHECK(event->message != NULL && strstr(event->message, "RequestMessage") != NULL);
        trace->requests++;
        if (event->message != NULL) {
            trace->asynchronous += strstr(event->message, "AsynchronousIndicator") != NULL;
            trace->vendor_fields += strstr(event->message, "0x540002: (hidden)") != NULL;
        }
    } else if (event->kind == KMIP_EVENT_RESPONSE) {
        trace->responses++;
    } else if (event->kind == KMIP_EVENT_FAILED) {
        CHECK(event->error != NULL);
        trace->failed++;
    } else if (event->kind == KMIP_EVENT_CALL) {
        /* One a call: what metrics are made of. */
        CHECK(event->operation != NULL);
        trace->calls++;
        if (event->error_kind == KMIP_STATUS_SERVER) {
            CHECK(event->result_reason != NULL);
            trace->refused_calls++;
        }
    }
}

static void test_key_lifecycle(void)
{
    struct trace trace = {0};
    kmip_options opts = options();
    opts.trace = on_event;
    opts.trace_user = &trace;
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    if (client == NULL) {
        return;
    }
    CHECK(kmip_client_version(client) == KMIP_VERSION_2_1);

    char *id = create_key(client, "abi-test-key");
    CHECK(id != NULL);
    if (id == NULL) {
        kmip_client_free(client);
        return;
    }

    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier.text = id;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    OK(kmip_get(client, &get, &got, &error));
    CHECK(got.object_type == KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
    CHECK(strcmp(got.unique_identifier.text, id) == 0);
    CHECK(kmip_item_tag(got.object) == KMIP_TAG_SYMMETRIC_KEY);
    kmip_bytes material = kmip_item_get_bytes(kmip_item_find(got.object, KMIP_TAG_KEY_MATERIAL));
    CHECK(material.data != NULL && material.len == 32);
    kmip_buffer key = KMIP_BUFFER_INIT;
    OK(kmip_object_key_bytes(got.object, kmip_client_version(client), &key, &error));
    CHECK(key.len == 32 && memcmp(key.data, material.data, 32) == 0);
    kmip_buffer_free(&key);
    kmip_response_free(&got);

    /* A certificate holds no key: the error says what to read instead. */
    static const uint8_t der[] = {0x30, 0x00};
    kmip_item *certificate = kmip_item_structure(KMIP_TAG_CERTIFICATE);
    kmip_item_add(certificate,
                  kmip_item_enumeration(KMIP_TAG_CERTIFICATE_TYPE, KMIP_CERTIFICATE_TYPE_X_509));
    kmip_item_add(certificate, kmip_item_bytes(KMIP_TAG_CERTIFICATE_VALUE, der, sizeof der));
    kmip_error *no_key = NULL;
    CHECK(kmip_object_key_bytes(certificate, KMIP_VERSION_2_1, &key, &no_key) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(key.data == NULL && key.len == 0);
    CHECK(no_key != NULL && strstr(kmip_error_message(no_key), "Certificate") != NULL);
    CHECK(kmip_error_hint(no_key) != NULL &&
          strstr(kmip_error_hint(no_key), "Certificate Value") != NULL);
    kmip_error_free(no_key);
    kmip_item_free(certificate);

    /* What is not what a function asks for is an argument that is wrong, not a
     * request. */
    kmip_item *other = kmip_item_name("x");
    REFUSED(kmip_object_key_bytes(other, KMIP_VERSION_2_1, &key, &error));
    REFUSED(kmip_client_add_credential(client, other, &error));
    REFUSED(kmip_client_remove_credential(client, other, NULL, &error));
    kmip_query_response odd = KMIP_QUERY_RESPONSE_INIT;
    odd.server_information = other;
    kmip_detected *detected = NULL;
    kmip_error *why = NULL;
    CHECK(kmip_profile_identify(&odd, &detected, &why) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(why != NULL && strstr(kmip_error_message(why), "server_information: ") != NULL);
    kmip_error_free(why);
    kmip_item_free(other);

    /* A request the caller got wrong never leaves: nothing was sent. */
    kmip_get_request empty = KMIP_GET_REQUEST_INIT;
    empty.unique_identifier.kind = 77;
    kmip_error *error = NULL;
    CHECK(kmip_get(client, &empty, &got, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(error != NULL && strstr(kmip_error_message(error), "unique_identifier") != NULL);
    CHECK(kmip_error_nothing_was_sent(error));
    kmip_error_free(error);
    error = NULL;

    /* What the server refuses comes back with its reason. */
    kmip_get_request missing = KMIP_GET_REQUEST_INIT;
    missing.unique_identifier.text = "no-such-object";
    CHECK(kmip_get(client, &missing, &got, &error) == KMIP_STATUS_SERVER);
    CHECK(kmip_error_result_status(error) == KMIP_RESULT_STATUS_OPERATION_FAILED);
    CHECK(kmip_error_result_reason(error) == KMIP_RESULT_REASON_ITEM_NOT_FOUND ||
          kmip_error_result_reason(error) == KMIP_RESULT_REASON_OBJECT_NOT_FOUND);
    CHECK(!kmip_error_nothing_was_sent(error));
    CHECK(!kmip_error_is_connection_failure(error));
    kmip_error_free(error);
    error = NULL;

    /* A request can be checked and read before it is sent. */
    char *preview = NULL;
    OK(kmip_request_validate(client, KMIP_OPERATION_GET, &get, NULL, &error));
    OK(kmip_request_preview(client, KMIP_OPERATION_GET, &get, NULL, &preview, &error));
    CHECK(preview != NULL && strstr(preview, "Get") != NULL);
    CHECK(preview != NULL && strstr(preview, id) != NULL);
    kmip_string_free(preview);
    preview = NULL;
    kmip_get_request by_name = KMIP_GET_REQUEST_INIT;
    by_name.unique_identifier.kind = KMIP_ID_NAME;
    by_name.unique_identifier.text = "a-name";
    CHECK(kmip_request_validate(client, KMIP_OPERATION_GET, &by_name, NULL, &error) ==
          KMIP_STATUS_INVALID_REQUEST);
    CHECK(kmip_error_nothing_was_sent(error));
    /* The hint speaks of the header, not of the Rust behind it. */
    CHECK(kmip_error_hint(error) != NULL && strstr(kmip_error_hint(error), "::") == NULL);
    CHECK(strstr(kmip_error_hint(error), "kmip_client_version") != NULL);
    CHECK(kmip_error_is_not_in_version(error));
    /* An error can be copied, to keep one that is only lent. */
    kmip_error *copy = kmip_error_clone(error);
    kmip_error_free(error);
    error = NULL;
    CHECK(copy != NULL && kmip_error_status(copy) == KMIP_STATUS_INVALID_REQUEST);
    CHECK(copy != NULL && kmip_error_message(copy) != NULL && kmip_error_hint(copy) != NULL);
    kmip_error_free(copy);
    CHECK(kmip_error_clone(NULL) == NULL);
    CHECK(kmip_request_preview(client, KMIP_OPERATION_GET, &by_name, NULL, &preview, &error) ==
          KMIP_STATUS_INVALID_REQUEST);
    CHECK(preview == NULL);
    kmip_error_free(error);
    error = NULL;
    CHECK(kmip_request_validate(client, 0x7777, &get, NULL, NULL) == KMIP_STATUS_INVALID_ARGUMENT);

    /* A request is sent with more than its fields: an Asynchronous Indicator
     * and fields of a vendor, which the server must find in the message. */
    kmip_call call = KMIP_CALL_INIT;
    call.asynchronous = KMIP_ASYNCHRONOUS_INDICATOR_PROHIBITED;
    const kmip_item *fields[] = {kmip_item_text(0x540002, "a vendor's field")};
    call.extensions.items = fields;
    call.extensions.count = 1;
    int before = trace.asynchronous + trace.vendor_fields;
    /* The server of the test knows no vendor, and says what it found. */
    CHECK(kmip_send_with(client, KMIP_OPERATION_GET, &get, &call, &got, &error) ==
          KMIP_STATUS_SERVER);
    CHECK(error != NULL && strstr(kmip_error_result_message(error), "0x540002") != NULL);
    CHECK(!kmip_error_is_not_in_version(error));
    kmip_error_free(error);
    error = NULL;
    CHECK(trace.asynchronous + trace.vendor_fields == before + 2);
    call.extensions.count = 0;
    OK(kmip_send_with(client, KMIP_OPERATION_GET, &get, &call, &got, &error));
    CHECK(got.object_type == KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
    kmip_response_free(&got);
    CHECK(trace.asynchronous + trace.vendor_fields == before + 3);
    OK(kmip_send_with(client, KMIP_OPERATION_GET, &get, NULL, &got, &error));
    kmip_response_free(&got);
    CHECK(trace.asynchronous + trace.vendor_fields == before + 3);
    call.asynchronous = 77;
    CHECK(kmip_send_with(client, KMIP_OPERATION_GET, &get, &call, &got, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;
    kmip_item_free((kmip_item *)fields[0]);

    /* An attribute of a later version is refused by the library, unless it
     * is given to be sent as it is. */
    kmip_create_request later = KMIP_CREATE_REQUEST_INIT;
    later.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    kmip_attributes *checked = kmip_attributes_new();
    kmip_attributes *raw = kmip_attributes_new();
    CHECK(kmip_attributes_add_item(checked, kmip_item_text(KMIP_TAG_CERTIFICATE_SUBJECT_DN, "x")));
    CHECK(kmip_attributes_add_raw(raw, kmip_item_text(KMIP_TAG_CERTIFICATE_SUBJECT_DN, "x")));
    CHECK(kmip_attributes_count(raw) == 1);
    later.attributes = checked;
    CHECK(kmip_request_validate(client, KMIP_OPERATION_CREATE, &later, NULL, &error) ==
          KMIP_STATUS_INVALID_REQUEST);
    kmip_error_free(error);
    error = NULL;
    later.attributes = raw;
    OK(kmip_request_validate(client, KMIP_OPERATION_CREATE, &later, NULL, &error));
    /* A Rotate Name, like a Name, is read in the form it is written in: the
     * text of KMIP 3.0 is sent as this connection writes it. */
    kmip_attributes *as_text = kmip_attributes_new();
    CHECK(kmip_attributes_add_item(as_text, kmip_item_text(KMIP_TAG_ROTATE_NAME, "next")));
    later.attributes = as_text;
    OK(kmip_request_validate(client, KMIP_OPERATION_CREATE, &later, NULL, &error));
    kmip_attributes_free(as_text);
    kmip_attributes_free(checked);
    kmip_attributes_free(raw);

    /* A value of a later version, anywhere in a request, is refused by the
     * library unless the call says to send the numbers as given. */
    kmip_create_request newer = KMIP_CREATE_REQUEST_INIT;
    newer.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    kmip_attributes *of_3_0 = kmip_attributes_new();
    kmip_attributes_add_enumeration(of_3_0, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_KEM_768);
    newer.attributes = of_3_0;
    kmip_call as_given = KMIP_CALL_INIT;
    CHECK(kmip_request_validate(client, KMIP_OPERATION_CREATE, &newer, &as_given, &error) ==
          KMIP_STATUS_INVALID_REQUEST);
    CHECK(kmip_error_is_not_in_version(error));
    kmip_error_free(error);
    error = NULL;
    as_given.values_as_given = true;
    OK(kmip_request_validate(client, KMIP_OPERATION_CREATE, &newer, &as_given, &error));
    as_given.asynchronous = KMIP_ASYNCHRONOUS_INDICATOR_OPTIONAL;
    OK(kmip_request_preview(client, KMIP_OPERATION_CREATE, &newer, &as_given, &preview, &error));
    CHECK(preview != NULL && strstr(preview, "AsynchronousIndicator") != NULL);
    kmip_string_free(preview);
    preview = NULL;

    /* So in a batch: every request of it. */
    kmip_locate_request found = KMIP_LOCATE_REQUEST_INIT;
    found.attributes = of_3_0;
    for (int given = 0; given < 2; given++) {
        kmip_batch *batch = kmip_batch_new(client);
        kmip_batch_results *results = NULL;
        size_t located = 0;
        as_given.values_as_given = given == 1;
        as_given.asynchronous = 0;
        OK(kmip_batch_set_call(batch, &as_given, &error));
        if (given == 1) {
            OK(kmip_batch_add_locate(batch, &found, &located, &error));
            OK(kmip_batch_send(batch, &results, &error));
            kmip_locate_response answer = KMIP_LOCATE_RESPONSE_INIT;
            OK(kmip_batch_get_locate(results, located, &answer, &error));
            kmip_response_free(&answer);
            kmip_batch_results_free(results);
        } else {
            CHECK(kmip_batch_add_locate(batch, &found, NULL, &error) == KMIP_STATUS_INVALID_REQUEST);
            CHECK(kmip_error_is_not_in_version(error));
            kmip_error_free(error);
            error = NULL;
        }
        kmip_batch_free(batch);
    }
    kmip_attributes_free(of_3_0);

    /* The payload of a response as it arrived, without reading it. */
    kmip_item *payload = NULL;
    OK(kmip_send_raw(client, KMIP_OPERATION_GET, &get, NULL, &payload, &error));
    CHECK(kmip_item_tag(payload) == KMIP_TAG_RESPONSE_PAYLOAD);
    uint32_t type = 0;
    CHECK(kmip_item_get_enumeration(kmip_item_child(payload, KMIP_TAG_OBJECT_TYPE), &type) &&
          type == KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
    CHECK(kmip_item_child(payload, KMIP_TAG_SYMMETRIC_KEY) != NULL);
    kmip_item_free(payload);
    payload = NULL;
    CHECK(kmip_send_raw(client, KMIP_OPERATION_GET, &missing, NULL, &payload, &error) ==
          KMIP_STATUS_SERVER);
    CHECK(payload == NULL);
    kmip_error_free(error);
    error = NULL;
    CHECK(kmip_send_raw(client, KMIP_OPERATION_GET, &get, NULL, NULL, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;

    /* Nothing is set apart from what a raw send gives: the attribute the
     * server of the test writes against KMIP (a Short Unique Identifier as a
     * Text String) is there, whether nobody, the call or the connection says
     * to keep such attributes apart. */
    kmip_get_attributes_request attributes_of = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    attributes_of.unique_identifier.text = id;
    kmip_call keep = KMIP_CALL_INIT;
    keep.unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP;
    for (int told = 0; told < 3; told++) {
        if (told == 2) {
            OK(unreadable(client, KMIP_UNREADABLE_ATTRIBUTES_KEEP, &error));
        }
        OK(kmip_send_raw(client, KMIP_OPERATION_GET_ATTRIBUTES, &attributes_of,
                         told == 1 ? &keep : NULL, &payload, &error));
        const kmip_item *short_id = kmip_item_child(kmip_item_child(payload, KMIP_TAG_ATTRIBUTES),
                                                    KMIP_TAG_SHORT_UNIQUE_IDENTIFIER);
        CHECK(short_id != NULL && kmip_item_type(short_id) == KMIP_ITEM_TYPE_TEXT_STRING);
        kmip_item_free(payload);
        payload = NULL;
    }
    /* A typed answer does set it apart. */
    kmip_get_attributes_response read = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    OK(kmip_get_attributes(client, &attributes_of, &read, &error));
    CHECK(read.unread_attributes.count == 1 &&
          kmip_item_tag(read.unread_attributes.items[0]) == KMIP_TAG_SHORT_UNIQUE_IDENTIFIER);
    kmip_response_free(&read);
    OK(unreadable(client, KMIP_UNREADABLE_ATTRIBUTES_FAIL, &error));

    /* An operation the server does not have. */
    kmip_check_request check = KMIP_CHECK_REQUEST_INIT;
    check.unique_identifier.text = id;
    kmip_check_response checked_key = KMIP_CHECK_RESPONSE_INIT;
    CHECK(kmip_check(client, &check, &checked_key, &error) == KMIP_STATUS_SERVER);
    CHECK(kmip_error_result_reason(error) == KMIP_RESULT_REASON_OPERATION_NOT_SUPPORTED);
    CHECK(kmip_error_hint(error) != NULL);
    kmip_error_free(error);
    error = NULL;

    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier.text = id;
    kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
    OK(kmip_destroy(client, &destroy, &destroyed, &error));
    CHECK(strcmp(destroyed.unique_identifier.text, id) == 0);
    kmip_response_free(&destroyed);

    CHECK(trace.requests >= 5 && trace.responses >= 5 && trace.failed >= 2);
    CHECK(trace.calls >= 5 && trace.refused_calls >= 1);
    free(id);
    kmip_client_free(client);
}

/* --- Structures the library fills, of an older (shorter) header ---------------- */

static void destroy_key(kmip_client *client, const char *id)
{
    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier.text = id;
    kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
    OK(kmip_destroy(client, &destroy, &destroyed, &error));
    kmip_response_free(&destroyed);
}

/* A response, with room after it that the library must not touch. */
#define PAST 64
union spacious_get {
    kmip_get_response response;
    unsigned char bytes[sizeof(kmip_get_response) + PAST];
    max_align_t aligned;
};

/* Whether every byte of `bytes` from `from` to `to` is `value`. */
static int untouched(const unsigned char *bytes, size_t from, size_t to, unsigned char value)
{
    for (size_t i = from; i < to; i++) {
        if (bytes[i] != value) {
            return 0;
        }
    }
    return 1;
}

static void test_sizes(void)
{
    kmip_options opts = options();
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    if (client == NULL) {
        return;
    }
    char *id = create_key(client, "abi-sizes");
    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier.text = id;
    kmip_error *error = NULL;

    /* A response of a header whose kmip_get_response ended before
     * `object`: the library writes the fields that fit, and nothing past
     * them, and kmip_response_free frees what it gave all the same. */
    union spacious_get older;
    memset(older.bytes, 0xAB, sizeof older.bytes);
    older.response.size = offsetof(kmip_get_response, object);
    OK(kmip_get(client, &get, &older.response, &error));
    CHECK(older.response.size == offsetof(kmip_get_response, object));
    CHECK(older.response.owner != NULL);
    CHECK(older.response.object_type == KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
    CHECK(older.response.unique_identifier.text != NULL &&
          strcmp(older.response.unique_identifier.text, id) == 0);
    CHECK(untouched(older.bytes, offsetof(kmip_get_response, object), sizeof older.bytes, 0xAB));
    kmip_response_free(&older.response);
    CHECK(older.response.owner == NULL);

    /* The same with only the size and the owner. */
    memset(older.bytes, 0xAB, sizeof older.bytes);
    older.response.size = offsetof(kmip_get_response, owner) + sizeof(kmip_owner *);
    OK(kmip_get(client, &get, &older.response, &error));
    CHECK(older.response.owner != NULL);
    CHECK(untouched(older.bytes, older.response.size, sizeof older.bytes, 0xAB));
    kmip_response_free(&older.response);

    /* A newer header's longer structure keeps what follows the library's. */
    memset(older.bytes, 0xCD, sizeof older.bytes);
    older.response.size = sizeof older.bytes;
    OK(kmip_get(client, &get, &older.response, &error));
    CHECK(older.response.object != NULL);
    CHECK(older.response.size == sizeof older.bytes);
    CHECK(untouched(older.bytes, sizeof(kmip_get_response), sizeof older.bytes, 0xCD));
    kmip_response_free(&older.response);

    /* No size, or no room for the owner: refused, and nothing written. */
    kmip_get_response zeroed = {0};
    CHECK(kmip_get(client, &get, &zeroed, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(error != NULL && strstr(kmip_error_message(error), "_INIT") != NULL);
    CHECK(zeroed.owner == NULL && zeroed.unique_identifier.text == NULL);
    kmip_error_free(error);
    error = NULL;
    kmip_response_free(&zeroed);
    memset(older.bytes, 0xAB, sizeof older.bytes);
    older.response.size = sizeof(size_t);
    CHECK(kmip_get(client, &get, &older.response, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(error != NULL && strstr(kmip_error_message(error), "too small") != NULL);
    CHECK(untouched(older.bytes, sizeof(size_t), sizeof older.bytes, 0xAB));
    kmip_error_free(error);
    error = NULL;
    kmip_response_free(&older.response); /* too small to have been filled: nothing */

    /* The result of a batch, the same way. */
    kmip_batch *batch = kmip_batch_new(client);
    size_t receipt = 0;
    OK(kmip_batch_add_get(batch, &get, &receipt, &error));
    kmip_batch_results *results = NULL;
    OK(kmip_batch_send(batch, &results, &error));
    memset(older.bytes, 0xAB, sizeof older.bytes);
    older.response.size = offsetof(kmip_get_response, object);
    OK(kmip_batch_get_get(results, receipt, &older.response, &error));
    CHECK(older.response.object_type == KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
    CHECK(untouched(older.bytes, offsetof(kmip_get_response, object), sizeof older.bytes, 0xAB));
    kmip_response_free(&older.response);
    kmip_batch_results_free(results);
    kmip_batch_free(batch);

    /* Settings read back into a shorter kmip_settings. */
    union {
        kmip_settings settings;
        unsigned char bytes[sizeof(kmip_settings) + PAST];
    } settings;
    OK(unreadable(client, KMIP_UNREADABLE_ATTRIBUTES_KEEP, &error));
    memset(settings.bytes, 0xAB, sizeof settings.bytes);
    settings.settings.size = offsetof(kmip_settings, enumeration_names);
    OK(kmip_client_settings(client, &settings.settings, &error));
    CHECK(settings.settings.tag_names == 0);
    CHECK(untouched(settings.bytes, offsetof(kmip_settings, enumeration_names),
                    sizeof settings.bytes, 0xAB));
    OK(unreadable(client, KMIP_UNREADABLE_ATTRIBUTES_FAIL, &error));

    /* A buffer needs room for its pointer and its length. */
    kmip_item *item = kmip_item_text(KMIP_TAG_NAME_VALUE, "x");
    kmip_buffer unset = {0};
    CHECK(kmip_item_encode(item, KMIP_ENCODING_TTLV, NULL, &unset, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(unset.data == NULL);
    kmip_error_free(error);
    error = NULL;
    union {
        kmip_buffer buffer;
        unsigned char bytes[sizeof(kmip_buffer)];
    } short_buffer;
    memset(short_buffer.bytes, 0xAB, sizeof short_buffer.bytes);
    short_buffer.buffer.size = offsetof(kmip_buffer, len);
    CHECK(kmip_item_encode(item, KMIP_ENCODING_TTLV, NULL, &short_buffer.buffer, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(untouched(short_buffer.bytes, sizeof(size_t), sizeof short_buffer.bytes, 0xAB));
    kmip_error_free(error);
    error = NULL;
    kmip_buffer encoded = KMIP_BUFFER_INIT;
    OK(kmip_item_encode(item, KMIP_ENCODING_TTLV, NULL, &encoded, &error));
    CHECK(encoded.size == sizeof(kmip_buffer) && encoded.data != NULL && encoded.len == 16);
    kmip_buffer_free(&encoded);
    CHECK(encoded.data == NULL && encoded.len == 0);
    kmip_buffer_free(&unset); /* never filled: nothing to do */
    kmip_item_free(item);

    destroy_key(client, id);
    free(id);
    kmip_client_free(client);
}

/* A Password credential with the password salted, which only KMIP 3.0 has. */
static kmip_item *salted_password(void)
{
    static const uint8_t salted[] = {1, 2, 3, 4};
    kmip_item *value = kmip_item_structure(KMIP_TAG_CREDENTIAL_VALUE);
    kmip_item_add(value, kmip_item_bytes(KMIP_TAG_SALTED_PASSWORD, salted, sizeof salted));
    kmip_item *credential = kmip_item_structure(KMIP_TAG_CREDENTIAL);
    kmip_item_add(credential,
                  kmip_item_enumeration(KMIP_TAG_CREDENTIAL_TYPE, KMIP_CREDENTIAL_TYPE_PASSWORD));
    kmip_item_add(credential, value);
    return credential;
}

/* KMIP 3.0: identifiers are their own type, and an object is named in more
 * ways than by its identifier. */
static void test_kmip_3_0(void)
{
    /* The server of the test that speaks KMIP 3.0 is the HTTPS one: the
     * newest version both have is agreed, and the messages go in JSON. */
    kmip_options opts = options();
    opts.port = (uint16_t)atoi(env("KMIP_TEST_HTTPS_PORT"));
    opts.https_path = "/kmip"; /* it turns `https` on */
    opts.encoding = KMIP_ENCODING_JSON;

    /* A credential of the options is read before the version is agreed: the
     * same item stops it all the same. */
    kmip_item *salted = salted_password();
    const kmip_item *given[] = {salted};
    opts.credentials.items = given;
    opts.credentials.count = 1;
    kmip_client *knows = NULL;
    OK(kmip_connect(&opts, &knows, &error));
    CHECK(kmip_client_version(knows) == KMIP_VERSION_3_0);
    bool removed = false;
    OK(kmip_client_remove_credential(knows, salted, &removed, &error));
    CHECK(removed);
    OK(kmip_client_remove_credential(knows, salted, &removed, &error));
    CHECK(!removed);
    kmip_client_free(knows);
    kmip_item_free(salted);
    opts.credentials.count = 0;

    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    if (client == NULL) {
        return;
    }
    CHECK(kmip_client_version(client) == KMIP_VERSION_3_0);

    char *id = create_key(client, "abi-3-0-key");
    CHECK(id != NULL);
    if (id != NULL) {
        kmip_get_request get = KMIP_GET_REQUEST_INIT;
        get.unique_identifier.text = id;
        kmip_get_response got = KMIP_GET_RESPONSE_INIT;
        OK(kmip_get(client, &get, &got, &error));
        CHECK(got.unique_identifier.kind == KMIP_ID_TEXT);
        CHECK(got.unique_identifier.text != NULL && strcmp(got.unique_identifier.text, id) == 0);
        kmip_response_free(&got);

        /* A structure built with no version is sent as this one writes it:
         * its identifier is a Reference in 3.0. */
        kmip_key_information with = KMIP_KEY_INFORMATION_INIT;
        with.unique_identifier.text = id;
        kmip_key_wrapping_specification wrapping = KMIP_KEY_WRAPPING_SPECIFICATION_INIT;
        wrapping.wrapping_method = KMIP_WRAPPING_METHOD_ENCRYPT;
        wrapping.encryption_key_information = &with;
        kmip_item *specification = NULL;
        OK(kmip_key_wrapping_specification_to_item(&wrapping, &specification, &error));
        kmip_get_request wrapped = KMIP_GET_REQUEST_INIT;
        wrapped.unique_identifier.text = id;
        wrapped.key_wrapping_specification = specification;
        OK(kmip_request_validate(client, KMIP_OPERATION_GET, &wrapped, NULL, &error));
        kmip_item_free(specification);

        /* By name: what KMIP 2.x cannot say is a valid request here. */
        kmip_get_request by_name = KMIP_GET_REQUEST_INIT;
        by_name.unique_identifier.kind = KMIP_ID_NAME;
        by_name.unique_identifier.text = "abi-3-0-key";
        OK(kmip_request_validate(client, KMIP_OPERATION_GET, &by_name, NULL, &error));
        char *preview = NULL;
        OK(kmip_request_preview(client, KMIP_OPERATION_GET, &by_name, NULL, &preview, &error));
        CHECK(preview != NULL && strstr(preview, "abi-3-0-key") != NULL);
        kmip_string_free(preview);

        /* The payload as it arrived has the identifier as KMIP 3.0 writes it. */
        kmip_item *payload = NULL;
        OK(kmip_send_raw(client, KMIP_OPERATION_GET, &get, NULL, &payload, &error));
        CHECK(kmip_item_type(kmip_item_child(payload, KMIP_TAG_UNIQUE_IDENTIFIER)) ==
              KMIP_ITEM_TYPE_IDENTIFIER);
        kmip_item_free(payload);

        kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
        destroy.unique_identifier.text = id;
        kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
        OK(kmip_destroy(client, &destroy, &destroyed, &error));
        kmip_response_free(&destroyed);
        free(id);
    }
    kmip_client_free(client);
}

/* A batch, and its results, refuse the receipts of another. */
static void test_receipts(void)
{
    kmip_options opts = options();
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    kmip_batch *batches[3];
    size_t receipts[3], written[3];
    kmip_batch_results *results[3] = {NULL, NULL, NULL};
    kmip_discover_versions_request asked = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
    for (int n = 0; n < 3; n++) {
        batches[n] = kmip_batch_new(client);
        OK(kmip_batch_add_discover_versions(batches[n], &asked, &receipts[n], &error));
    }
    for (int n = 0; n < 3; n++) {
        for (int of = 0; of < 3; of++) {
            CHECK(kmip_batch_set_ephemeral(batches[n], receipts[of], NULL) ==
                  (n == of ? KMIP_STATUS_OK : KMIP_STATUS_INVALID_ARGUMENT));
            CHECK(kmip_batch_set_extensions(batches[n], receipts[of], NULL, 0, NULL) ==
                  (n == of ? KMIP_STATUS_OK : KMIP_STATUS_INVALID_ARGUMENT));
        }
        kmip_batch_free(batches[n]);
        batches[n] = kmip_batch_new(client);
        OK(kmip_batch_add_discover_versions(batches[n], &asked, &receipts[n], &error));
        OK(kmip_batch_add_operation(batches[n], KMIP_OPERATION_DISCOVER_VERSIONS, NULL, &written[n], &error));
        OK(kmip_batch_send(batches[n], &results[n], &error));
    }
    for (int n = 0; n < 3; n++) {
        for (int of = 0; of < 3; of++) {
            kmip_discover_versions_response answer = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
            CHECK(kmip_batch_get_discover_versions(results[n], receipts[of], &answer, NULL) ==
                  (n == of ? KMIP_STATUS_OK : KMIP_STATUS_INVALID_ARGUMENT));
            if (n == of) kmip_response_free(&answer);
            /* The payload of every answer, by the same receipts. */
            const size_t both[] = {receipts[of], written[of]};
            for (int which = 0; which < 2; which++) {
                kmip_item *payload = NULL;
                CHECK(kmip_batch_get_payload(results[n], both[which], &payload, NULL) ==
                      (n == of ? KMIP_STATUS_OK : KMIP_STATUS_INVALID_ARGUMENT));
                CHECK((payload != NULL) == (n == of));
                kmip_item_free(payload);
            }
        }
    }
    for (int n = 0; n < 3; n++) {
        kmip_batch_results_free(results[n]);
        kmip_batch_free(batches[n]);
    }
    kmip_client_free(client);
}

/* A pool that is closed closes the clients it lent. */
static void test_closed_pool(void)
{
    kmip_options opts = options();
    kmip_pool *pool = NULL;
    kmip_client *lent = NULL, *none = NULL;
    OK(kmip_pool_new(&opts, 2, &pool, &error));
    OK(kmip_pool_acquire(pool, &lent, &error));
    kmip_discover_versions_request asked = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
    kmip_discover_versions_response answer = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
    OK(kmip_discover_versions(lent, &asked, &answer, &error));
    kmip_response_free(&answer);
    kmip_pool_close_now(pool);
    kmip_pool_close_now(pool);
    kmip_pool_close_now(NULL);
    kmip_error *refused = NULL;
    CHECK(kmip_discover_versions(lent, &asked, &answer, &refused) == KMIP_STATUS_CONFIGURATION);
    CHECK(kmip_error_nothing_was_sent(refused));
    kmip_error_free(refused);
    kmip_buffer unsent = KMIP_BUFFER_INIT;
    CHECK(kmip_client_exchange(lent, (const uint8_t *)"any", 3, NULL, &unsent, NULL) ==
          KMIP_STATUS_CONFIGURATION);
    CHECK(kmip_pool_acquire(pool, &none, NULL) == KMIP_STATUS_CONFIGURATION);
    CHECK(kmip_pool_try_acquire(pool, &none, NULL) == KMIP_STATUS_CONFIGURATION);
    CHECK(none == NULL);
    kmip_client_free(lent);
    CHECK(kmip_pool_in_use(pool) == 0 && kmip_pool_idle(pool) == 0);
    kmip_pool_free(pool);
}

static void test_batch(void)
{
    kmip_options opts = options();
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    if (client == NULL) {
        return;
    }
    char *id = create_key(client, "abi-batch-key");

    kmip_batch *batch = kmip_batch_new(client);
    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier.text = id;
    kmip_get_request missing = KMIP_GET_REQUEST_INIT;
    missing.unique_identifier.text = "no-such-object";
    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier.text = id;
    size_t first = 99, second = 99, third = 99;
    OK(kmip_batch_set_error_continuation(batch, KMIP_BATCH_ERROR_CONTINUATION_OPTION_CONTINUE,
                                         &error));
    OK(kmip_batch_add_get(batch, &get, &first, &error));
    OK(kmip_batch_add_get(batch, &missing, &second, &error));
    OK(kmip_batch_add_destroy(batch, &destroy, &third, &error));
    /* A request the version does not have is refused, and the batch keeps the
     * others; and so is one that cannot be written. */
    kmip_deactivate_request later = KMIP_DEACTIVATE_REQUEST_INIT;
    later.unique_identifier.text = "any";
    kmip_error *refused = NULL;
    CHECK(kmip_batch_add_deactivate(batch, &later, NULL, &refused) == KMIP_STATUS_INVALID_REQUEST);
    CHECK(kmip_error_nothing_was_sent(refused) && kmip_error_is_not_in_version(refused));
    kmip_error_free(refused);
    CHECK(kmip_batch_add_operation(batch, KMIP_OPERATION_DEACTIVATE, NULL, NULL, NULL) ==
          KMIP_STATUS_INVALID_REQUEST);

    kmip_batch_results *results = NULL;
    OK(kmip_batch_send(batch, &results, &error));
    CHECK(kmip_batch_results_count(results) == 3);
    CHECK(kmip_batch_results_raw(results, KMIP_ENCODING_TTLV).data != NULL);
    CHECK(kmip_batch_results_raw(results, KMIP_ENCODING_JSON).data == NULL);

    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    OK(kmip_batch_get_get(results, first, &got, &error));
    CHECK(got.object != NULL);
    kmip_response_free(&got);

    kmip_error *error = NULL;
    CHECK(kmip_batch_get_get(results, second, &got, &error) == KMIP_STATUS_SERVER);
    kmip_error_free(error);
    error = NULL;

    /* A receipt asked with the structure of another operation is refused. */
    kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
    CHECK(kmip_batch_get_destroy(results, first, &destroyed, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    OK(kmip_batch_get_destroy(results, third, &destroyed, &error));
    /* The raw message is shared, not copied, and outlives the results. */
    kmip_bytes raw = kmip_batch_results_raw(results, KMIP_ENCODING_TTLV);
    CHECK(destroyed.raw_ttlv.data == raw.data && destroyed.raw_ttlv.len == raw.len);
    kmip_batch_results_free(results);
    CHECK(destroyed.raw_ttlv.len > 8 && destroyed.raw_ttlv.data[0] == 0x42);
    kmip_response_free(&destroyed);

    /* It is sent once: then it takes nothing more, and is not sent again. */
    refused = NULL;
    CHECK(kmip_batch_send(batch, &results, &refused) == KMIP_STATUS_INVALID_REQUEST);
    CHECK(kmip_error_nothing_was_sent(refused));
    CHECK(strstr(kmip_error_message(refused), "was sent already") != NULL);
    kmip_error_free(refused);
    CHECK(kmip_batch_add_get(batch, &missing, NULL, NULL) == KMIP_STATUS_INVALID_REQUEST);
    CHECK(kmip_batch_set_any_order(batch, true, NULL) == KMIP_STATUS_INVALID_REQUEST);
    kmip_batch_free(batch);

    /* One of which nothing was sent stays as it was: an empty one is refused. */
    batch = kmip_batch_new(client);
    CHECK(kmip_batch_send(batch, &results, NULL) == KMIP_STATUS_INVALID_REQUEST);
    OK(kmip_batch_add_get(batch, &missing, &first, &error));
    kmip_call never = KMIP_CALL_INIT;
    never.exchange_timeout_ms = -1;
    OK(kmip_batch_set_call(batch, &never, &error));
    OK(kmip_batch_send(batch, &results, &error));
    CHECK(kmip_batch_results_count(results) == 1);
    kmip_batch_results_free(results);

    kmip_batch_free(batch);
    free(id);
    kmip_client_free(client);
}

static void *pool_worker(void *argument)
{
    kmip_pool *pool = argument;
    char name[32]; /* of this thread: in KMIP a name is of one object only */
    snprintf(name, sizeof name, "abi-pool-%p", (void *)name);
    for (int i = 0; i < 3; i++) {
        kmip_client *client = NULL;
        OK(kmip_pool_acquire(pool, &client, &error));
        if (client == NULL) {
            return NULL;
        }
        char *id = create_key(client, name);
        kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
        destroy.unique_identifier.text = id;
        kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
        OK(kmip_destroy(client, &destroy, &destroyed, &error));
        kmip_response_free(&destroyed);
        free(id);
        kmip_client_free(client);
    }
    return NULL;
}

static void count_told(void *user)
{
    ++*(_Atomic int *)user;
}

/* The turns of a program with a loop of its own. */
static void test_pool_turn(void)
{
    kmip_options opts = options();
    opts.pool_wait_ms = 200;
    kmip_pool *pool = NULL;
    OK(kmip_pool_new(&opts, 1, &pool, &error));
    _Atomic int told = 0;
    kmip_pool_turn *turns[3];
    for (int i = 0; i < 3; i++) {
        OK(kmip_pool_turn_new(pool, count_told, &told, &turns[i], &error));
    }
    CHECK(kmip_pool_turn_left_ms(turns[0]) == 0);
    const int64_t left = kmip_pool_turn_left_ms(turns[1]);
    CHECK(left > 0 && left <= 200);
    kmip_client *client = NULL;
    OK(kmip_pool_turn_take(turns[0], &client, &error));
    /* One leaves the queue, and the connection is for the next. */
    kmip_pool_turn_free(turns[1]);
    kmip_client_free(client);
    CHECK(told == 1 && kmip_pool_turn_left_ms(turns[2]) == 0);
    OK(kmip_pool_turn_take(turns[2], &client, &error));
    kmip_client *late = NULL;
    kmip_error *error = NULL;
    OK(kmip_pool_turn_new(pool, NULL, NULL, &turns[0], &error));
    CHECK(kmip_pool_turn_take(turns[0], &late, &error) == KMIP_STATUS_POOL_TIMEOUT);
    CHECK(late == NULL && told == 1);
    kmip_error_free(error);
    CHECK(kmip_pool_turn_take(NULL, &late, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_pool_turn_left_ms(NULL) == 0);
    kmip_pool_turn_free(NULL);
    kmip_client_free(client);
    kmip_pool_free(pool);
}

static void test_pool(void)
{
    kmip_options opts = options();
    opts.pool_wait_ms = 10000;
    kmip_pool *pool = NULL;
    OK(kmip_pool_new(&opts, 2, &pool, &error));
    CHECK(kmip_pool_size(pool) == 2);
    pthread_t workers[4];
    for (int i = 0; i < 4; i++) {
        pthread_create(&workers[i], NULL, pool_worker, pool);
    }
    for (int i = 0; i < 4; i++) {
        pthread_join(workers[i], NULL);
    }
    CHECK(kmip_pool_idle(pool) >= 1 && kmip_pool_idle(pool) <= 2);
    CHECK(kmip_pool_in_use(pool) == 0 && kmip_pool_in_use(NULL) == 0);

    kmip_client *one = NULL, *two = NULL, *three = (kmip_client *)1;
    OK(kmip_pool_try_acquire(pool, &one, &error));
    OK(kmip_pool_try_acquire(pool, &two, &error));
    OK(kmip_pool_try_acquire(pool, &three, &error));
    CHECK(one != NULL && two != NULL && three == NULL);
    CHECK(kmip_pool_in_use(pool) == 2);
    kmip_client_free(one);
    kmip_client_free(two);
    kmip_pool_free(pool);
}

/* A pool checks a request as a client of it would, without a connection. */
static void test_pool_request(void)
{
    const uint32_t versions[] = {KMIP_VERSION_2_0, KMIP_VERSION_2_1};
    kmip_options opts = options();
    opts.port = 1; /* Nobody listens there. */
    opts.versions.items = versions;
    opts.versions.count = 2;
    kmip_pool *pool = NULL;
    OK(kmip_pool_new(&opts, 1, &pool, &error));

    kmip_get_request ask = KMIP_GET_REQUEST_INIT;
    ask.unique_identifier.text = "a-key";
    char *message = NULL;
    OK(kmip_pool_request_validate(pool, KMIP_OPERATION_GET, &ask, NULL, &error));
    OK(kmip_pool_request_preview(pool, KMIP_OPERATION_GET, &ask, NULL, &message, &error));
    CHECK(message != NULL && strstr(message, "a-key") != NULL);
    kmip_string_free(message);

    kmip_error *refused = NULL;
    ask.unique_identifier.kind = KMIP_ID_NAME; /* Of KMIP 3.0. */
    CHECK(kmip_pool_request_validate(pool, KMIP_OPERATION_GET, &ask, NULL, &refused) ==
          KMIP_STATUS_INVALID_REQUEST);
    CHECK(kmip_error_is_not_in_version(refused));
    kmip_error_free(refused);
    refused = NULL;
    CHECK(kmip_pool_request_preview(pool, KMIP_OPERATION_GET, &ask, NULL, NULL, &refused) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(refused);
    CHECK(kmip_pool_request_validate(NULL, KMIP_OPERATION_GET, &ask, NULL, NULL) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_pool_idle(pool) == 0 && kmip_pool_in_use(pool) == 0);
    kmip_pool_free(pool);

    /* With a version the list does nothing, whatever it has. */
    const uint32_t none[] = {0x0400};
    opts.versions.items = none;
    opts.versions.count = 1;
    opts.version = KMIP_VERSION_2_1;
    OK(kmip_pool_new(&opts, 1, &pool, &error));
    kmip_pool_free(pool);
}

static void count_retries(void *user, const kmip_event *event)
{
    if (event->kind == KMIP_EVENT_RETRYING) {
        ++*(int *)user;
    }
}

static void test_connection_errors(void)
{
    kmip_error *error = NULL;
    kmip_client *client = NULL;

    /* A structure that did not start from its _INIT macro. */
    kmip_options zeroed;
    memset(&zeroed, 0, sizeof zeroed);
    CHECK(kmip_connect(&zeroed, &client, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "_INIT") != NULL);
    kmip_error_free(error);
    error = NULL;

    kmip_options nowhere = KMIP_OPTIONS_INIT;
    CHECK(kmip_connect(&nowhere, &client, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;

    /* Without the CA the server's certificate is not trusted. */
    kmip_options untrusting = options();
    untrusting.ca_file = NULL;
    CHECK(kmip_connect(&untrusting, &client, &error) == KMIP_STATUS_TLS);
    CHECK(kmip_error_nothing_was_sent(error));
    CHECK(kmip_error_hint(error) != NULL);
    kmip_error_free(error);
    error = NULL;
    /* It may be in any of several files, and none of them is null. */
    const char *authorities[] = {env("KMIP_TEST_CERT"), env("KMIP_TEST_CA"), NULL};
    untrusting.ca_files.items = authorities;
    untrusting.ca_files.count = 2;
    OK(kmip_connect(&untrusting, &client, &error));
    kmip_client_free(client);
    client = NULL;
    untrusting.ca_files.count = 3;
    CHECK(kmip_connect(&untrusting, &client, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "ca_files") != NULL);
    kmip_error_free(error);
    error = NULL;

    /* Nobody listens on port 1: the request never left. */
    kmip_options closed = options();
    closed.port = 1;
    CHECK(kmip_connect(&closed, &client, &error) == KMIP_STATUS_CONNECTION);
    CHECK(kmip_error_is_connection_failure(error));
    CHECK(kmip_error_nothing_was_sent(error));
    /* There was no KMIP answer: the library's error, which says where it
     * could not connect, with what the system said apart. */
    CHECK(kmip_error_origin(error) == KMIP_ORIGIN_LIBRARY);
    CHECK(strcmp(kmip_error_message(error),
                 "KMIPKit: could not connect to localhost:1 (connection refused)") == 0);
    CHECK(kmip_error_detail(error) != NULL &&
          strncmp(kmip_error_detail(error), "localhost:1: ", 13) == 0);
    kmip_error_free(error);
    error = NULL;
    CHECK(client == NULL);

    /* Told to, connecting is tried again: each attempt is in the trace. */
    kmip_retry twice = KMIP_RETRY_INIT;
    twice.attempts = 2;
    twice.delay_ms = 1;
    closed.connect_retry = &twice;
    closed.trace = count_retries;
    int retries = 0;
    closed.trace_user = &retries;
    CHECK(kmip_connect(&closed, &client, &error) == KMIP_STATUS_CONNECTION);
    CHECK(retries == 2);
    kmip_error_free(error);
    error = NULL;
    CHECK(client == NULL);

    /* A newest TLS older than the oldest: an error, before any exchange. */
    kmip_options backwards = options();
    backwards.minimum_tls_version = KMIP_TLS_1_3;
    backwards.maximum_tls_version = KMIP_TLS_1_2;
    CHECK(kmip_connect(&backwards, &client, &error) == KMIP_STATUS_CONFIGURATION);
    CHECK(strstr(kmip_error_message(error), "maximum TLS version") != NULL);
    kmip_error_free(error);
    error = NULL;
    CHECK(client == NULL);
    backwards.maximum_tls_version = 99;
    CHECK(kmip_connect(&backwards, &client, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;

    /* An encrypted key: without its passphrase an error at once, never a
     * question on the terminal; with it, a connection. */
    kmip_options encrypted = options();
    encrypted.key_file = env("KMIP_TEST_ENCRYPTED_KEY");
    CHECK(kmip_connect(&encrypted, &client, &error) == KMIP_STATUS_CONFIGURATION);
    CHECK(strstr(kmip_error_message(error), "encrypted") != NULL);
    CHECK(kmip_error_hint(error) != NULL &&
          strstr(kmip_error_hint(error), "kmip_options.key_passphrase") != NULL);
    kmip_error_free(error);
    error = NULL;
    encrypted.key_passphrase = "wrong";
    CHECK(kmip_connect(&encrypted, &client, &error) == KMIP_STATUS_CONFIGURATION);
    kmip_error_free(error);
    error = NULL;
    encrypted.key_passphrase = env("KMIP_TEST_KEY_PASSPHRASE");
    OK(kmip_connect(&encrypted, &client, &error));
    kmip_client_free(client);
    client = NULL;

    /* An older caller, whose structure ends before the newest fields. */
    kmip_options older = options();
    older.size = offsetof(kmip_options, vendors);
    OK(kmip_connect(&older, &client, &error));
    kmip_client_free(client);

    /* Every null is refused, none crashes. */
    CHECK(kmip_send(NULL, KMIP_OPERATION_GET, NULL, NULL, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_client_version(NULL) == 0);
    kmip_client_free(NULL);
    kmip_response_free(NULL);
    kmip_buffer_free(NULL);
    kmip_error_free(NULL);
}

/* --- The other direction: what a server sends to the client ----------------- */

struct received {
    int puts;
    int notifications;
    int queries;
    char put_id[64];
    uint32_t put_object_tag;
    int messages;
    uint32_t message_version;
};

static void on_message(void *user, uint32_t version)
{
    struct received *received = user;
    received->messages++;
    received->message_version = version;
}

static uint32_t on_put(void *user, const kmip_put_request *put, kmip_refusal *refusal)
{
    struct received *received = user;
    if (put->unique_identifier.text != NULL && strcmp(put->unique_identifier.text, "refuse-me") == 0) {
        kmip_refusal_set_message(refusal, "not this one");
        return KMIP_RESULT_REASON_PERMISSION_DENIED;
    }
    received->puts++;
    snprintf(received->put_id, sizeof received->put_id, "%s", put->unique_identifier.text);
    received->put_object_tag = kmip_item_tag(put->object);
    CHECK(put->put_function == KMIP_PUT_FUNCTION_NEW);
    return 0;
}

static uint32_t on_notify(void *user, const kmip_notify_request *notification,
                          kmip_refusal *refusal)
{
    struct received *received = user;
    (void)refusal;
    CHECK(strcmp(notification->unique_identifier.text, "changed-key") == 0);
    CHECK(kmip_attributes_count(notification->attributes) == 1);
    received->notifications++;
    return 0;
}

static uint32_t on_query(void *user, const kmip_query_request *query, uint32_t version,
                         kmip_query_response *response, kmip_refusal *refusal)
{
    struct received *received = user;
    (void)refusal;
    CHECK(version == KMIP_VERSION_2_1);
    CHECK(query->query_functions.count == 1);
    received->queries++;
    response->vendor_identification = "abi.c";
    return 0;
}

/* A secret key as a server would put it. */
static kmip_item *symmetric_key(void)
{
    static const uint8_t bytes[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    kmip_item *value = kmip_item_structure(KMIP_TAG_KEY_VALUE);
    kmip_item_add(value, kmip_item_bytes(KMIP_TAG_KEY_MATERIAL, bytes, sizeof bytes));
    kmip_item *block = kmip_item_structure(KMIP_TAG_KEY_BLOCK);
    kmip_item_add(block, kmip_item_enumeration(KMIP_TAG_KEY_FORMAT_TYPE, KMIP_KEY_FORMAT_TYPE_RAW));
    kmip_item_add(block, value);
    kmip_item_add(block, kmip_item_enumeration(KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                               KMIP_CRYPTOGRAPHIC_ALGORITHM_AES));
    kmip_item_add(block, kmip_item_integer(KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 128));
    kmip_item *key = kmip_item_structure(KMIP_TAG_SYMMETRIC_KEY);
    kmip_item_add(key, block);
    return key;
}

/* What the "server" of these tests does over a client: Put, Notify, Query. */
static void send_as_server(kmip_client *server, struct received *received)
{
    kmip_item *key = symmetric_key();
    kmip_put_request put = KMIP_PUT_REQUEST_INIT;
    put.unique_identifier.text = "pushed-key";
    put.put_function = KMIP_PUT_FUNCTION_NEW;
    put.object = key;
    kmip_put_response put_response = KMIP_PUT_RESPONSE_INIT;
    OK(kmip_put(server, &put, &put_response, &error));
    kmip_response_free(&put_response);
    CHECK(received->puts == 1 && strcmp(received->put_id, "pushed-key") == 0);
    CHECK(received->put_object_tag == KMIP_TAG_SYMMETRIC_KEY);

    put.unique_identifier.text = "refuse-me";
    kmip_error *error = NULL;
    CHECK(kmip_put(server, &put, &put_response, &error) == KMIP_STATUS_SERVER);
    CHECK(kmip_error_result_reason(error) == KMIP_RESULT_REASON_PERMISSION_DENIED);
    CHECK(strcmp(kmip_error_result_message(error), "not this one") == 0);
    kmip_error_free(error);
    kmip_item_free(key);

    kmip_attributes *changed = kmip_attributes_new();
    kmip_attributes_add_enumeration(changed, KMIP_TAG_STATE, KMIP_STATE_ACTIVE);
    kmip_notify_request notify = KMIP_NOTIFY_REQUEST_INIT;
    notify.unique_identifier.text = "changed-key";
    notify.attributes = changed;
    kmip_notify_response notified = KMIP_NOTIFY_RESPONSE_INIT;
    OK(kmip_notify(server, &notify, &notified, &error));
    kmip_response_free(&notified);
    kmip_attributes_free(changed);
    CHECK(received->notifications == 1);

    const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_SERVER_INFORMATION};
    kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
    query.query_functions.items = functions;
    query.query_functions.count = 1;
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    OK(kmip_query(server, &query, &answer, &error));
    CHECK(answer.vendor_identification != NULL &&
          strcmp(answer.vendor_identification, "abi.c") == 0);
    kmip_response_free(&answer);
    CHECK(received->queries == 1);
    /* Told of each message first, with its version. */
    CHECK(received->messages >= 4 && received->message_version == KMIP_VERSION_2_1);
}

static kmip_handler handler_for(struct received *received)
{
    kmip_handler handler = KMIP_HANDLER_INIT;
    handler.user = received;
    handler.on_put = on_put;
    handler.on_notify = on_notify;
    handler.on_query = on_query;
    handler.on_message = on_message;
    return handler;
}

/* A transport of the caller: here, straight into the handler. */
static void loop_back(void *user, const uint8_t *request, size_t len, kmip_reply *reply)
{
    kmip_handler *handler = user;
    kmip_bytes message = {request, len};
    kmip_buffer response = KMIP_BUFFER_INIT;
    kmip_error *error = NULL;
    uint32_t role = 0;
    if (kmip_respond(handler, message, NULL, &response, &role, &error) == KMIP_STATUS_OK) {
        kmip_reply_set(reply, response.data, response.len);
        kmip_buffer_free(&response);
    } else {
        kmip_reply_fail(reply, kmip_error_message(error));
        kmip_error_free(error);
    }
}

/* An answer over the limit of a message is not read: it says it has far more
 * bytes than there are. */
static const uint8_t one_byte[1] = {0x42};
#define TOO_MANY ((size_t)1 << 30)

static void answer_too_much(void *user, const uint8_t *request, size_t len, kmip_reply *reply)
{
    (void)request;
    (void)len;
    (*(int *)user)++;
    kmip_reply_set(reply, one_byte, TOO_MANY);
}

/* It is refused as one that cannot be read, and the transport goes on. */
static void test_answer_too_large(void)
{
    const uint32_t encodings[] = {KMIP_ENCODING_TTLV, KMIP_ENCODING_JSON, KMIP_ENCODING_XML};
    for (size_t i = 0; i < 3; i++) {
        int asked = 0;
        kmip_transport transport = KMIP_TRANSPORT_INIT;
        transport.user = &asked;
        transport.exchange = answer_too_much;
        transport.encoding = encodings[i];
        kmip_client *client = NULL;
        OK(kmip_client_over(&transport, KMIP_VERSION_2_1, &client, &error));
        for (int call = 1; call <= 2; call++) {
            kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
            kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
            kmip_error *why = NULL;
            CHECK(kmip_query(client, &query, &answer, &why) == KMIP_STATUS_INVALID_RESPONSE);
            CHECK(encodings[i] != KMIP_ENCODING_TTLV ||
                  kmip_error_get_values(why)->ttlv_problem == KMIP_TTLV_PROBLEM_TOO_LARGE);
            kmip_error_free(why);
            CHECK(asked == call);
        }
        kmip_client_free(client);
    }
}

static int closed = 0;

static void count_close(void *user)
{
    (void)user;
    closed++;
}

/*
 * The structures of functions and the retry and vendor of the options start
 * with their size too: 0 is refused, and a shorter one is read no further.
 */
static void test_sizes_of_what_the_library_reads(void)
{
    kmip_error *error = NULL;
    kmip_client *server = NULL;
    struct received received = {0};
    kmip_handler handler = handler_for(&received);

    /* A transport whose size is not set: refused, and close not called. */
    int before = closed;
    kmip_transport unset = {0};
    unset.user = &handler;
    unset.exchange = loop_back;
    unset.close = count_close;
    CHECK(kmip_client_over(&unset, KMIP_VERSION_2_1, &server, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "_INIT") != NULL);
    kmip_error_free(error);
    error = NULL;
    CHECK(closed == before);

    /* A shorter transport: `close` is past its size, so it is not there. */
    kmip_transport shorter = KMIP_TRANSPORT_INIT;
    shorter.size = offsetof(kmip_transport, close);
    shorter.user = &handler;
    shorter.exchange = loop_back;
    shorter.close = count_close;
    OK(kmip_client_over(&shorter, KMIP_VERSION_2_1, &server, &error));

    /* A size that ends inside a pointer is none. */
    kmip_reading cut = KMIP_READING_INIT;
    cut.size = offsetof(kmip_reading, names) + sizeof(void *) / 2;
    kmip_item *none = NULL;
    CHECK(kmip_item_decode(KMIP_ENCODING_TTLV, (const uint8_t *)"", 0, &cut, &none, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "is not a size") != NULL && none == NULL);
    kmip_error_free(error);
    error = NULL;

    /* A credential added is removed once; a second time there is none. */
    kmip_item *value = kmip_item_structure(KMIP_TAG_CREDENTIAL_VALUE);
    kmip_item_add(value, kmip_item_text(KMIP_TAG_USERNAME, "alice"));
    kmip_item *credential = kmip_item_structure(KMIP_TAG_CREDENTIAL);
    kmip_item_add(credential, kmip_item_enumeration(KMIP_TAG_CREDENTIAL_TYPE,
                                                    KMIP_CREDENTIAL_TYPE_USERNAME_AND_PASSWORD));
    kmip_item_add(credential, value);
    bool removed = false;
    OK(kmip_client_remove_credential(server, credential, &removed, &error));
    CHECK(!removed);
    OK(kmip_client_add_credential(server, credential, &error));
    OK(kmip_client_remove_credential(server, credential, &removed, &error));
    CHECK(removed);
    OK(kmip_client_remove_credential(server, credential, &removed, &error));
    CHECK(!removed);
    kmip_item_free(credential);

    /* A longer one, of a newer header: what it sets there is refused, and not
     * left without a word. Set to nothing, it is as if it were not there. */
    CHECK(kmip_handler_size() == sizeof(kmip_handler));
    struct {
        kmip_handler known;
        void (*newer)(void);
    } longer = {.known = KMIP_HANDLER_INIT, .newer = NULL};
    longer.known.size = sizeof longer;
    const kmip_bytes nothing = {(const uint8_t *)"x", 1};
    kmip_buffer answered = KMIP_BUFFER_INIT;
    kmip_error *unknown = NULL;
    CHECK(kmip_respond(&longer.known, nothing, NULL, &answered, NULL, &unknown) == KMIP_STATUS_OK);
    kmip_buffer_free(&answered);
    longer.newer = (void (*)(void))abort;
    CHECK(kmip_respond(&longer.known, nothing, NULL, &answered, NULL, &unknown)
          == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(unknown), "does not know") != NULL);
    kmip_error_free(unknown);
    /* A shorter handler: `on_query` is past its size, so the library answers. */
    kmip_handler short_handler = handler;
    short_handler.size = offsetof(kmip_handler, on_query);
    const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_SERVER_INFORMATION};
    kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
    query.query_functions.items = functions;
    query.query_functions.count = 1;
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    handler = short_handler; /* what loop_back answers with */
    OK(kmip_query(server, &query, &answer, &error));
    CHECK(received.queries == 0);
    kmip_response_free(&answer);
    kmip_client_free(server);
    CHECK(closed == before);

    /* A handler whose size is not set. */
    kmip_handler unset_handler = {0};
    kmip_bytes message = {(const uint8_t *)"x", 1};
    kmip_buffer reply = KMIP_BUFFER_INIT;
    CHECK(kmip_respond(&unset_handler, message, NULL, &reply, NULL, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "_INIT") != NULL);
    kmip_error_free(error);
    error = NULL;

    /* A retry and a vendor whose size is not set: the options are refused
     * before anything is opened. */
    kmip_options opts = options();
    kmip_retry retry = {0};
    retry.attempts = 2;
    opts.retry = &retry;
    kmip_client *client = NULL;
    CHECK(kmip_connect(&opts, &client, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "retry") != NULL);
    kmip_error_free(error);
    error = NULL;

    opts = options();
    kmip_vendor vendors[2] = {KMIP_VENDOR_INIT, KMIP_VENDOR_INIT};
    vendors[0].product = "Cosmian KMS";
    vendors[1].product = "Cosmian KMS";
    vendors[1].size = 0; /* every element has the size of the first */
    opts.vendors.items = vendors;
    opts.vendors.count = 2;
    CHECK(kmip_connect(&opts, &client, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "vendors") != NULL);
    kmip_error_free(error);
    error = NULL;

    /* A first element whose size is not set is refused before anything
     * is reserved, whatever the count says. */
    vendors[0].size = 0;
    opts.vendors.count = SIZE_MAX / 2;
    CHECK(kmip_connect(&opts, &client, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "_INIT") != NULL);
    kmip_error_free(error);
    error = NULL;
    /* So is a count of elements that cannot all be in memory. */
    vendors[0].size = sizeof(kmip_vendor);
    CHECK(kmip_connect(&opts, &client, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "cannot be in memory") != NULL);
    kmip_error_free(error);
    error = NULL;
    opts.vendors.count = 2;

    /* Started from their macros, both are accepted. */
    retry = (kmip_retry)KMIP_RETRY_INIT;
    retry.attempts = 1;
    vendors[1].size = sizeof(kmip_vendor);
    opts.retry = &retry;
    OK(kmip_connect(&opts, &client, &error));
    if (client != NULL) {
        kmip_vendor unsized = {0};
        unsized.product = "Cosmian KMS";
        CHECK(kmip_client_add_vendor(client, &unsized, &error) == KMIP_STATUS_INVALID_ARGUMENT);
        kmip_error_free(error);
        error = NULL;
        kmip_vendor sized = KMIP_VENDOR_INIT;
        sized.product = "Cosmian KMS";
        OK(kmip_client_add_vendor(client, &sized, &error));
        kmip_client_free(client);
    }
}

static void test_transport_and_handler(void)
{
    struct received received = {0};
    kmip_handler handler = handler_for(&received);
    kmip_transport transport = KMIP_TRANSPORT_INIT;
    transport.user = &handler;
    transport.exchange = loop_back;
    transport.close = count_close;
    kmip_client *server = NULL;
    OK(kmip_client_over(&transport, KMIP_VERSION_2_1, &server, &error));
    send_as_server(server, &received);
    kmip_client_free(server);
    CHECK(closed == 1);

    /* A transport that fails says why. */
    kmip_transport broken = KMIP_TRANSPORT_INIT;
    kmip_error *error = NULL;
    CHECK(kmip_client_over(&broken, KMIP_VERSION_2_1, &server, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
}

/* A transport whose messages are JSON or XML, over a handler in memory. */
struct written {
    uint32_t encoding;
    kmip_handler handler;
    /* The last message of the client, and the time its exchange had. */
    kmip_buffer kept;
    int64_t limit;
    bool can_limit;
    /* The requests of the server still to come, and the answers to them. */
    int to_come;
    int replies;
    bool too_much;
};

/* The same message in another encoding. */
static kmip_buffer rewritten(uint32_t from, const uint8_t *data, size_t len, uint32_t to)
{
    kmip_buffer out = KMIP_BUFFER_INIT;
    kmip_item *item = NULL;
    OK(kmip_item_decode(from, data, len, NULL, &item, &error));
    OK(kmip_item_encode(item, to, NULL, &out, &error));
    kmip_item_free(item);
    return out;
}

static void written_exchange(void *user, const uint8_t *request, size_t len, kmip_reply *reply)
{
    struct written *written = user;
    const int first[] = {0x42, '{', '<'};
    CHECK(len > 0 && request[0] == first[written->encoding]);
    kmip_buffer_free(&written->kept);
    written->kept = rewritten(written->encoding, request, len, written->encoding);
    kmip_buffer ttlv = rewritten(written->encoding, request, len, KMIP_ENCODING_TTLV);
    kmip_bytes message = {ttlv.data, ttlv.len};
    kmip_buffer response = KMIP_BUFFER_INIT;
    OK(kmip_respond(&written->handler, message, NULL, &response, NULL, &error));
    kmip_buffer text =
        rewritten(KMIP_ENCODING_TTLV, response.data, response.len, written->encoding);
    kmip_reply_set(reply, text.data, text.len);
    kmip_buffer_free(&text);
    kmip_buffer_free(&response);
    kmip_buffer_free(&ttlv);
}

static bool written_limit(void *user, int64_t timeout_ms)
{
    struct written *written = user;
    written->limit = timeout_ms;
    return written->can_limit;
}

/* What the client sent last, as if the server sent it; then, the end; or
 * more than a message may have. */
static void written_receive(void *user, kmip_reply *reply)
{
    struct written *written = user;
    if (written->too_much) {
        kmip_reply_set(reply, one_byte, TOO_MANY);
        return;
    }
    if (written->to_come-- > 0) {
        kmip_reply_set(reply, written->kept.data, written->kept.len);
    }
}

static void written_reply(void *user, const uint8_t *response, size_t len, kmip_reply *failure)
{
    struct written *written = user;
    kmip_buffer ttlv = rewritten(written->encoding, response, len, KMIP_ENCODING_TTLV);
    CHECK(ttlv.len > 0);
    kmip_buffer_free(&ttlv);
    if (++written->replies == 3) {
        kmip_reply_fail(failure, "the tunnel is down");
    }
}

static void test_message_length(void)
{
    const uint8_t header[8] = {0x42, 0x00, 0x7b, 0x01, 0, 0, 0, 0x90};
    const uint8_t integer[8] = {0x42, 0x00, 0x7b, 0x02, 0, 0, 0, 4};
    size_t length = 0;
    OK(kmip_message_length(header, 8, 0, &length, NULL));
    CHECK(length == 8 + 0x90);
    OK(kmip_message_length(header, 8, length, &length, NULL));
    CHECK(kmip_message_length(header, 8, length - 1, &length, NULL) != KMIP_STATUS_OK);
    CHECK(kmip_message_length(integer, 8, 0, &length, NULL) != KMIP_STATUS_OK);
    CHECK(kmip_message_length(header, 7, 0, &length, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_message_length(header, 8, 0, NULL, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
}

static kmip_item *new_extension(const char *vendor, bool critical)
{
    kmip_item *extension = kmip_item_structure(KMIP_TAG_MESSAGE_EXTENSION);
    kmip_item *inside = kmip_item_structure(KMIP_TAG_VENDOR_EXTENSION);
    CHECK(kmip_item_add(inside, kmip_item_text(KMIP_TAG_COMMENT, "ticket")));
    CHECK(kmip_item_add(extension, kmip_item_text(KMIP_TAG_VENDOR_IDENTIFICATION, vendor)));
    CHECK(kmip_item_add(extension, kmip_item_boolean(KMIP_TAG_CRITICALITY_INDICATOR, critical)));
    CHECK(kmip_item_add(extension, inside));
    return extension;
}

/* Knows the extensions of "acme", each of which it answers with one of its
 * own; the first of a request is one of "acme", and critical. */
static uint32_t on_extensions(void *user, uint32_t operation, const kmip_item *extensions,
                              uint32_t version, kmip_item *answers, kmip_refusal *refusal)
{
    int *asked = user;
    (*asked)++;
    CHECK(operation == KMIP_OPERATION_DISCOVER_VERSIONS && version == KMIP_VERSION_2_1);
    CHECK(kmip_item_count(extensions) == 2 && kmip_item_count(answers) == 0);
    bool unknown = false;
    for (size_t i = 0; i < kmip_item_count(extensions); i++) {
        const kmip_item *extension = kmip_item_at(extensions, i);
        char *vendor =
            kmip_item_copy_text(kmip_item_child(extension, KMIP_TAG_VENDOR_IDENTIFICATION));
        const bool known = vendor != NULL && strcmp(vendor, "acme") == 0;
        const bool forbidden = vendor != NULL && strcmp(vendor, "forbidden") == 0;
        kmip_string_free(vendor);
        if (forbidden) {
            kmip_refusal_set_message(refusal, "not this vendor");
            return KMIP_RESULT_REASON_PERMISSION_DENIED;
        }
        if (known) {
            CHECK(kmip_item_add(answers, new_extension("acme", false)));
        } else {
            bool critical = false;
            CHECK(kmip_item_get_boolean(
                kmip_item_child(extension, KMIP_TAG_CRITICALITY_INDICATOR), &critical));
            unknown = unknown || critical;
        }
    }
    return unknown ? KMIP_RESULT_REASON_UNKNOWN_MESSAGE_EXTENSION : 0;
}

/* Understands none, and says nothing of why. */
static uint32_t on_no_extension(void *user, uint32_t operation, const kmip_item *extensions,
                                uint32_t version, kmip_item *answers, kmip_refusal *refusal)
{
    (void)user, (void)operation, (void)extensions, (void)version, (void)answers, (void)refusal;
    return KMIP_RESULT_REASON_UNKNOWN_MESSAGE_EXTENSION;
}

/* The reason of the answer to a Discover Versions with an extension of
 * "acme" and one of `vendor`, and how many extensions the answer has. */
static uint32_t extended(const kmip_handler *handler, const char *vendor, bool critical,
                         size_t *extensions)
{
    kmip_item *message = kmip_item_structure(KMIP_TAG_REQUEST_MESSAGE);
    kmip_item *header = kmip_item_structure(KMIP_TAG_REQUEST_HEADER);
    kmip_item *version = kmip_item_structure(KMIP_TAG_PROTOCOL_VERSION);
    kmip_item *batch = kmip_item_structure(KMIP_TAG_BATCH_ITEM);
    CHECK(kmip_item_add(version, kmip_item_integer(KMIP_TAG_PROTOCOL_VERSION_MAJOR, 2)));
    CHECK(kmip_item_add(version, kmip_item_integer(KMIP_TAG_PROTOCOL_VERSION_MINOR, 1)));
    CHECK(kmip_item_add(header, version));
    CHECK(kmip_item_add(header, kmip_item_integer(KMIP_TAG_BATCH_COUNT, 1)));
    CHECK(kmip_item_add(batch, kmip_item_enumeration(KMIP_TAG_OPERATION,
                                                     KMIP_OPERATION_DISCOVER_VERSIONS)));
    CHECK(kmip_item_add(batch, kmip_item_structure(KMIP_TAG_REQUEST_PAYLOAD)));
    CHECK(kmip_item_add(batch, new_extension("acme", true)));
    CHECK(kmip_item_add(batch, new_extension(vendor, critical)));
    CHECK(kmip_item_add(message, header));
    CHECK(kmip_item_add(message, batch));

    kmip_buffer request = KMIP_BUFFER_INIT;
    kmip_buffer response = KMIP_BUFFER_INIT;
    kmip_item *decoded = NULL;
    OK(kmip_item_encode(message, KMIP_ENCODING_TTLV, NULL, &request, &error));
    const kmip_bytes sent = {request.data, request.len};
    OK(kmip_respond(handler, sent, NULL, &response, NULL, &error));
    OK(kmip_item_decode(KMIP_ENCODING_TTLV, response.data, response.len, NULL, &decoded, &error));
    const kmip_item *item = kmip_item_child(decoded, KMIP_TAG_BATCH_ITEM);
    uint32_t reason = 0;
    (void)kmip_item_get_enumeration(kmip_item_child(item, KMIP_TAG_RESULT_REASON), &reason);
    *extensions = 0;
    for (size_t i = 0; i < kmip_item_count(item); i++) {
        *extensions += kmip_item_tag(kmip_item_at(item, i)) == KMIP_TAG_MESSAGE_EXTENSION;
    }
    kmip_item_free(decoded);
    kmip_buffer_free(&response);
    kmip_buffer_free(&request);
    kmip_item_free(message);
    return reason;
}

static void test_message_extensions(void)
{
    int asked = 0;
    size_t extensions = 0;
    kmip_handler handler = KMIP_HANDLER_INIT;
    /* Without the function none is understood, and that of "acme" is critical. */
    CHECK(extended(&handler, "other", false, &extensions) ==
          KMIP_RESULT_REASON_UNKNOWN_MESSAGE_EXTENSION);
    CHECK(extensions == 0);
    handler.user = &asked;
    handler.on_message_extensions = on_extensions;
    CHECK(extended(&handler, "acme", false, &extensions) == 0);
    CHECK(extensions == 2 && asked == 1);
    /* One it does not understand is ignored, or, critical, refuses the message. */
    CHECK(extended(&handler, "other", false, &extensions) == 0);
    CHECK(extensions == 1);
    CHECK(extended(&handler, "other", true, &extensions) ==
          KMIP_RESULT_REASON_UNKNOWN_MESSAGE_EXTENSION);
    CHECK(extensions == 0);
    CHECK(extended(&handler, "forbidden", false, &extensions) ==
          KMIP_RESULT_REASON_PERMISSION_DENIED);
    CHECK(extensions == 0 && asked == 4);
    /* The one of "acme" is critical, so understanding none refuses. */
    handler.on_message_extensions = on_no_extension;
    CHECK(extended(&handler, "other", false, &extensions) ==
          KMIP_RESULT_REASON_UNKNOWN_MESSAGE_EXTENSION);
    CHECK(extensions == 0);
}

static void test_transport_in_text(void)
{
    const uint32_t encodings[] = {KMIP_ENCODING_TTLV, KMIP_ENCODING_JSON, KMIP_ENCODING_XML};
    for (size_t i = 0; i < 3; i++) {
        struct received received = {0};
        struct written written = {.encoding = encodings[i], .handler = handler_for(&received)};
        written.kept = (kmip_buffer)KMIP_BUFFER_INIT;
        kmip_transport transport = KMIP_TRANSPORT_INIT;
        transport.user = &written;
        transport.exchange = written_exchange;
        transport.encoding = encodings[i];
        transport.tls_version = "TLSv1.3";
        transport.tls_group = "X25519MLKEM768";
        kmip_client *client = NULL;

        /* Without the functions, neither a limit nor the server's requests. */
        OK(kmip_client_over(&transport, KMIP_VERSION_2_1, &client, &error));
        send_as_server(client, &received);
        const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_SERVER_INFORMATION};
        kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
        query.query_functions.items = functions;
        query.query_functions.count = 1;
        kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
        kmip_call call = KMIP_CALL_INIT;
        call.exchange_timeout_ms = 1500;
        kmip_error *error = NULL;
        CHECK(kmip_send_with(client, KMIP_OPERATION_QUERY, &query, &call, &answer, &error) ==
              KMIP_STATUS_CONFIGURATION);
        kmip_error_free(error);
        error = NULL;
        uint32_t how = 0;
        CHECK(kmip_client_serve(client, &written.handler, &how, &error) ==
              KMIP_STATUS_CONFIGURATION);
        kmip_error_free(error);
        error = NULL;
        char *tls = kmip_client_copy_tls_detail(client, KMIP_TLS_DETAIL_VERSION);
        char *group = kmip_client_copy_tls_detail(client, KMIP_TLS_DETAIL_GROUP);
        CHECK(tls != NULL && strcmp(tls, "TLSv1.3") == 0);
        CHECK(group != NULL && strcmp(group, "X25519MLKEM768") == 0);
        CHECK(kmip_client_copy_tls_detail(client, KMIP_TLS_DETAIL_CIPHER_SUITE) == NULL);
        kmip_string_free(tls);
        kmip_string_free(group);
        kmip_client_free(client);

        /* With them, both; the transport may still refuse a limit. */
        transport.limit_next_exchange = written_limit;
        transport.receive = written_receive;
        transport.reply = written_reply;
        OK(kmip_client_over(&transport, KMIP_VERSION_2_1, &client, &error));
        CHECK(kmip_send_with(client, KMIP_OPERATION_QUERY, &query, &call, &answer, &error) ==
              KMIP_STATUS_CONFIGURATION);
        CHECK(kmip_error_nothing_was_sent(error));
        kmip_error_free(error);
        error = NULL;
        written.can_limit = true;
        CHECK(written.limit == 1500);
        call.exchange_timeout_ms = -1;
        OK(kmip_send_with(client, KMIP_OPERATION_QUERY, &query, &call, &answer, &error));
        CHECK(written.limit == -1);
        kmip_response_free(&answer);

        /* The server sends what the client sent last: Set Endpoint Role. */
        written.to_come = 2;
        OK(kmip_client_serve(client, &written.handler, &how, &error));
        CHECK(how == KMIP_SERVE_END_CLOSED && written.replies == 2);
        kmip_client_free(client);

        /* A reply that does not go out ends it with its reason. */
        OK(kmip_client_over(&transport, KMIP_VERSION_2_1, &client, &error));
        written.to_come = 1;
        CHECK(kmip_client_serve(client, &written.handler, &how, &error) ==
              KMIP_STATUS_CONNECTION);
        CHECK(error != NULL && strstr(kmip_error_detail(error), "the tunnel is down") != NULL);
        kmip_error_free(error);
        error = NULL;
        kmip_client_free(client);

        /* A request over the limit fails as one that comes over TLS. */
        OK(kmip_client_over(&transport, KMIP_VERSION_2_1, &client, &error));
        written.too_much = true;
        CHECK(kmip_client_serve(client, &written.handler, &how, &error) ==
              KMIP_STATUS_INVALID_RESPONSE);
        const kmip_error_values *values = kmip_error_get_values(error);
        CHECK(values->ttlv_problem == KMIP_TTLV_PROBLEM_TOO_LARGE);
        CHECK(values->ttlv_offset == (encodings[i] == KMIP_ENCODING_TTLV ? 4 : 16 << 20));
        kmip_error_free(error);
        kmip_client_free(client);
        kmip_buffer_free(&written.kept);
    }

    /* An encoding there is not is refused, and `close` not called. */
    int before = closed;
    struct received received = {0};
    kmip_handler handler = handler_for(&received);
    kmip_transport unknown = KMIP_TRANSPORT_INIT;
    unknown.user = &handler;
    unknown.exchange = loop_back;
    unknown.close = count_close;
    unknown.encoding = 9;
    kmip_client *client = NULL;
    REFUSED(kmip_client_over(&unknown, KMIP_VERSION_2_1, &client, &error));
    CHECK(closed == before);
}

/* A transport that may find, before it writes, that it cannot send. */
struct careful {
    kmip_handler handler;
    bool unready;
    int details;
};

static void careful_exchange(void *user, const uint8_t *request, size_t len, kmip_reply *reply)
{
    struct careful *careful = user;
    if (careful->unready) {
        kmip_reply_fail_unsent(reply, "no ticket yet");
        return;
    }
    loop_back(&careful->handler, request, len, reply);
}

static void careful_tls(void *user, kmip_tls_details *details)
{
    struct careful *careful = user;
    if (careful->details++ > 0) {
        kmip_tls_details_set(details, "TLSv1.3", "TLS_AES_256_GCM_SHA384", NULL);
    }
}

/* More than the limits of the transport. */
static void careful_receive(void *user, kmip_reply *reply)
{
    static const uint8_t request[200] = {0x42, 0x00, 0x78, 0x01, 0, 0, 0, 192};
    (void)user;
    kmip_reply_set(reply, request, sizeof request);
}

static void careful_reply(void *user, const uint8_t *response, size_t len, kmip_reply *failure)
{
    (void)response;
    (void)len;
    (void)failure;
    CHECK(user == NULL);
}

static void test_transport_nothing_sent(void)
{
    struct received received = {0};
    struct careful careful = {.handler = handler_for(&received), .unready = true};
    const int before = closed;
    kmip_transport transport = KMIP_TRANSPORT_INIT;
    transport.user = &careful;
    transport.exchange = careful_exchange;
    transport.close = count_close;
    /* The function, and not the text, is what is said. */
    transport.tls_version = "TLSv1.2";
    transport.tls_details = careful_tls;
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    OK(kmip_client_over(&transport, KMIP_VERSION_2_1, &client, &error));
    const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_SERVER_INFORMATION};
    kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
    query.query_functions.items = functions;
    query.query_functions.count = 1;
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    CHECK(kmip_query(client, &query, &answer, &error) == KMIP_STATUS_CONFIGURATION);
    CHECK(kmip_error_nothing_was_sent(error));
    CHECK(strstr(kmip_error_message(error), "no ticket yet") != NULL);
    kmip_error_free(error);
    error = NULL;
    /* The same client goes on. */
    CHECK(closed == before);
    careful.unready = false;
    OK(kmip_query(client, &query, &answer, &error));
    kmip_response_free(&answer);

    /* The TLS details are those of now, each time. */
    CHECK(kmip_client_copy_tls_detail(client, KMIP_TLS_DETAIL_VERSION) == NULL);
    char *version = kmip_client_copy_tls_detail(client, KMIP_TLS_DETAIL_VERSION);
    CHECK(version != NULL && strcmp(version, "TLSv1.3") == 0);
    kmip_string_free(version);
    CHECK(kmip_client_copy_tls_detail(client, KMIP_TLS_DETAIL_GROUP) == NULL);
    kmip_client_free(client);
    CHECK(closed == before + 1);

    /* The requests of the server are read within the limits it says. */
    transport.receive = careful_receive;
    transport.reply = careful_reply;
    transport.max_message_size = 100;
    OK(kmip_client_over(&transport, KMIP_VERSION_2_1, &client, &error));
    CHECK(kmip_client_serve(client, &careful.handler, NULL, &error) ==
          KMIP_STATUS_INVALID_RESPONSE);
    const kmip_error_values *values = kmip_error_get_values(error);
    CHECK(values->ttlv_problem == KMIP_TTLV_PROBLEM_TOO_LARGE);
    kmip_error_free(error);
    kmip_client_free(client);
    kmip_reply_fail_unsent(NULL, NULL);
    kmip_tls_details_set(NULL, "TLSv1.3", NULL, NULL);
}

/* A response made by hand, in `user`. */
static void by_hand(void *user, const uint8_t *request, size_t len, kmip_reply *reply)
{
    (void)request;
    (void)len;
    const kmip_buffer *response = user;
    kmip_reply_set(reply, response->data, response->len);
}

/* What `by_hand` answers to a request: `result`, and the item `last`. */
static kmip_client *answered_with(uint32_t operation, uint32_t result, kmip_item *last,
                                  kmip_buffer *response)
{
    kmip_item *version = kmip_item_structure(KMIP_TAG_PROTOCOL_VERSION);
    CHECK(kmip_item_add(version, kmip_item_integer(KMIP_TAG_PROTOCOL_VERSION_MAJOR, 2)));
    CHECK(kmip_item_add(version, kmip_item_integer(KMIP_TAG_PROTOCOL_VERSION_MINOR, 1)));
    kmip_item *header = kmip_item_structure(KMIP_TAG_RESPONSE_HEADER);
    CHECK(kmip_item_add(header, version));
    CHECK(kmip_item_add(header, kmip_item_date_time(KMIP_TAG_TIME_STAMP, 1700000000)));
    CHECK(kmip_item_add(header, kmip_item_integer(KMIP_TAG_BATCH_COUNT, 1)));
    kmip_item *item = kmip_item_structure(KMIP_TAG_BATCH_ITEM);
    CHECK(kmip_item_add(item, kmip_item_enumeration(KMIP_TAG_OPERATION, operation)));
    CHECK(kmip_item_add(item, kmip_item_enumeration(KMIP_TAG_RESULT_STATUS, result)));
    CHECK(kmip_item_add(item, last));
    kmip_item *message = kmip_item_structure(KMIP_TAG_RESPONSE_MESSAGE);
    CHECK(kmip_item_add(message, header));
    CHECK(kmip_item_add(message, item));
    OK(kmip_item_encode(message, KMIP_ENCODING_TTLV, NULL, response, &error));
    kmip_item_free(message);
    kmip_transport transport = KMIP_TRANSPORT_INIT;
    transport.user = response;
    transport.exchange = by_hand;
    kmip_client *client = NULL;
    OK(kmip_client_over(&transport, KMIP_VERSION_2_1, &client, &error));
    return client;
}

/* An identifier with a zero byte, which C text cannot hold, is not changed
 * into another: the answer, or the link, is as one that cannot be read. */
static void test_identifier_with_a_zero_byte(void)
{
    kmip_item *payload = kmip_item_structure(KMIP_TAG_RESPONSE_PAYLOAD);
    CHECK(kmip_item_add(payload, kmip_item_text(KMIP_TAG_UNIQUE_IDENTIFIER, "key-Z-1")));
    kmip_buffer response = KMIP_BUFFER_INIT;
    kmip_client *client =
        answered_with(KMIP_OPERATION_LOCATE, KMIP_RESULT_STATUS_SUCCESS, payload, &response);
    kmip_locate_request locate = KMIP_LOCATE_REQUEST_INIT;
    kmip_locate_response located = KMIP_LOCATE_RESPONSE_INIT;
    OK(kmip_locate(client, &locate, &located, &error));
    CHECK(located.unique_identifiers.count == 1);
    kmip_response_free(&located);
    located = (kmip_locate_response)KMIP_LOCATE_RESPONSE_INIT;
    for (size_t i = 0; i < response.len; i++) {
        if (response.data[i] == 'Z') {
            response.data[i] = 0;
        }
    }
    kmip_error *error = NULL;
    CHECK(kmip_locate(client, &locate, &located, &error) == KMIP_STATUS_INVALID_RESPONSE);
    CHECK(error != NULL && strstr(kmip_error_message(error), "key-\\0-1") != NULL);
    CHECK(located.owner == NULL && located.unique_identifiers.count == 0);
    kmip_error_free(error);
    kmip_client_free(client);
    kmip_buffer_free(&response);

    kmip_item *link =
        kmip_item_link(KMIP_LINK_TYPE_REPLACEMENT_OBJECT_LINK, "key-Z-1", KMIP_VERSION_2_1);
    OK(kmip_item_encode(link, KMIP_ENCODING_TTLV, NULL, &response, &error));
    kmip_item_free(link);
    for (size_t i = 0; i < response.len; i++) {
        if (response.data[i] == 'Z') {
            response.data[i] = 0;
        }
    }
    link = NULL;
    OK(kmip_item_decode(KMIP_ENCODING_TTLV, response.data, response.len, NULL, &link, &error));
    CHECK(kmip_item_link_type(link) == KMIP_LINK_TYPE_REPLACEMENT_OBJECT_LINK);
    CHECK(kmip_item_copy_linked_object(link) == NULL);
    const kmip_item *linked = kmip_item_find(link, KMIP_TAG_LINKED_OBJECT_IDENTIFIER);
    CHECK(kmip_item_get_text(linked).len == strlen("key-Z-1"));
    CHECK(kmip_item_copy_text(linked) == NULL);
    kmip_item_free(link);
    kmip_buffer_free(&response);
}

/* A Result Message with a zero byte, at which C text ends, loses nothing after
 * it: U+FFFD is in its place, alone, in a batch and in the text of the error. */
static void test_result_message_with_a_zero_byte(void)
{
    static const char sent[] = "no object \0before";
    kmip_buffer response = KMIP_BUFFER_INIT;
    kmip_client *client = answered_with(
        KMIP_OPERATION_LOCATE, KMIP_RESULT_STATUS_OPERATION_FAILED,
        kmip_item_text_of(KMIP_TAG_RESULT_MESSAGE, KMIP_ITEM_TYPE_TEXT_STRING, sent, sizeof sent - 1),
        &response);
    kmip_locate_request locate = KMIP_LOCATE_REQUEST_INIT;
    kmip_locate_response located = KMIP_LOCATE_RESPONSE_INIT;
    kmip_batch *batch = kmip_batch_new(client);
    kmip_batch_results *results = NULL;
    size_t receipt = 0;
    OK(kmip_batch_add_locate(batch, &locate, &receipt, &error));
    OK(kmip_batch_send(batch, &results, &error));
    for (int in_batch = 0; in_batch < 2; ++in_batch) {
        kmip_error *error = NULL;
        CHECK((in_batch ? kmip_batch_get_locate(results, receipt, &located, &error)
                        : kmip_locate(client, &locate, &located, &error)) == KMIP_STATUS_SERVER);
        CHECK(strcmp(kmip_error_result_message(error), "no object \xEF\xBF\xBD" "before") == 0);
        CHECK(strstr(kmip_error_message(error), "before") != NULL);
        kmip_error_free(error);
    }
    kmip_batch_results_free(results);
    kmip_batch_free(batch);
    kmip_client_free(client);
    kmip_buffer_free(&response);
}

/* An operation left pending: what to poll with, and that status. */
static void test_pending(void)
{
    static const uint8_t value[] = {1, 2, 3};
    kmip_buffer response = KMIP_BUFFER_INIT;
    kmip_client *client = answered_with(
        KMIP_OPERATION_LOCATE, KMIP_RESULT_STATUS_OPERATION_PENDING,
        kmip_item_bytes(KMIP_TAG_ASYNCHRONOUS_CORRELATION_VALUE, value, sizeof value), &response);
    kmip_locate_request locate = KMIP_LOCATE_REQUEST_INIT;
    kmip_locate_response located = KMIP_LOCATE_RESPONSE_INIT;
    kmip_error *error = NULL;
    CHECK(kmip_locate(client, &locate, &located, &error) == KMIP_STATUS_PENDING);
    CHECK(kmip_error_result_status(error) == KMIP_RESULT_STATUS_OPERATION_PENDING);
    CHECK(kmip_error_correlation_value(error).len == sizeof value);
    kmip_error_free(error);
    kmip_client_free(client);
    kmip_buffer_free(&response);
}

/* The answer of Poll, read as the response of the operation polled. */
static void test_from_poll(void)
{
    kmip_item *id = kmip_item_text(KMIP_TAG_UNIQUE_IDENTIFIER, "made-1");
    kmip_item *of_a_vendor = kmip_item_integer(0x540001, 7);
    kmip_item *unread = kmip_item_integer(KMIP_TAG_STATE, 1);
    kmip_item *of = kmip_item_enumeration(KMIP_TAG_OBJECT_TYPE, KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
    const kmip_item *fields[] = {id, of}, *extensions[] = {of_a_vendor}, *kept[] = {unread};
    static const uint8_t message[] = {1, 2, 3};
    kmip_poll_response polled = KMIP_POLL_RESPONSE_INIT;
    polled.fields.items = fields;
    polled.fields.count = 2;
    polled.extensions.items = extensions;
    polled.extensions.count = 1;
    polled.unread_attributes.items = kept;
    polled.unread_attributes.count = 1;
    polled.raw_ttlv.data = message;
    polled.raw_ttlv.len = sizeof message;

    kmip_error *error = NULL;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    CHECK(kmip_create_from_poll(&polled, KMIP_VERSION_2_1, &created, &error) == KMIP_STATUS_OK);
    CHECK(strcmp(created.unique_identifier.text, "made-1") == 0);
    CHECK(created.extensions.count == 1 && kmip_item_tag(created.extensions.items[0]) == 0x540001);
    CHECK(created.unread_attributes.count == 1);
    CHECK(created.raw_ttlv.len == 3 && memcmp(created.raw_ttlv.data, message, 3) == 0);
    CHECK(created.raw_json.data == NULL);
    kmip_response_free(&created);

    /* The answer of another operation, no operation, and no structures. */
    kmip_destroy_response got = KMIP_DESTROY_RESPONSE_INIT;
    CHECK(kmip_destroy_from_poll(&polled, KMIP_VERSION_2_1, &got, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "Object Type") != NULL);
    kmip_error_free(error);
    CHECK(kmip_from_poll(&polled, 0x7777, KMIP_VERSION_2_1, &got, NULL) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    /* Only as the version of the connection writes it. */
    kmip_create_response again = KMIP_CREATE_RESPONSE_INIT;
    OK(kmip_from_poll(&polled, KMIP_OPERATION_CREATE, KMIP_VERSION_2_1, &again, &error));
    CHECK(strcmp(again.unique_identifier.text, "made-1") == 0 && again.extensions.count == 1);
    kmip_response_free(&again);
    CHECK(kmip_from_poll(&polled, KMIP_OPERATION_CREATE, KMIP_VERSION_3_0, &again, NULL) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_from_poll(&polled, KMIP_OPERATION_CREATE, 7, &again, NULL) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_from_poll(NULL, KMIP_OPERATION_DESTROY, KMIP_VERSION_2_1, &got, NULL) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_from_poll(&polled, KMIP_OPERATION_GET, KMIP_VERSION_2_1, NULL, NULL) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_item_free(id);
    kmip_item_free(of);
    kmip_item_free(of_a_vendor);
    kmip_item_free(unread);
}

struct listening {
    kmip_listener *listener;
    struct received received;
    uint32_t how;
    kmip_status status;
};

/* The connection that serves, for a function of its handler. */
static kmip_connection *serving;
static int asked_while_serving;

static void peer_while_serving(void *user, uint32_t version)
{
    char *peer = kmip_connection_peer(serving);
    CHECK(peer != NULL && strncmp(peer, "127.0.0.1:", 10) == 0);
    kmip_string_free(peer);
    kmip_buffer certificate = KMIP_BUFFER_INIT;
    kmip_connection_peer_certificate(serving, &certificate);
    CHECK(certificate.len > 100);
    kmip_buffer_free(&certificate);
    asked_while_serving++;
    on_message(user, version);
}

static void *accept_and_serve(void *argument)
{
    struct listening *listening = argument;
    kmip_connection *connection = NULL;
    kmip_error *error = NULL;
    /* What kmip_listener_accept does, in its two steps. */
    kmip_incoming *incoming = NULL;
    listening->status = kmip_listener_incoming(listening->listener, &incoming, &error);
    char *before = kmip_incoming_peer(incoming);
    if (listening->status == KMIP_STATUS_OK) {
        listening->status = kmip_incoming_handshake(incoming, &connection, &error);
    }
    if (listening->status == KMIP_STATUS_OK) {
        char *peer = kmip_connection_peer(connection);
        CHECK(before != NULL && strcmp(before, peer) == 0);
        CHECK(peer != NULL && strncmp(peer, "127.0.0.1:", 10) == 0);
        kmip_string_free(peer);
        kmip_buffer certificate = KMIP_BUFFER_INIT;
        kmip_connection_peer_certificate(connection, &certificate);
        CHECK(certificate.len > 100);
        kmip_buffer_free(&certificate);
        kmip_handler handler = handler_for(&listening->received);
        handler.on_message = peer_while_serving;
        serving = connection;
        listening->status = kmip_connection_serve(connection, &handler, &listening->how, &error);
    }
    if (error != NULL) {
        fprintf(stderr, "listener: %s\n", kmip_error_message(error));
    }
    kmip_error_free(error);
    kmip_string_free(before);
    kmip_connection_free(connection);
    return NULL;
}

/* A server that connects and says nothing holds nobody: the next one is
 * accepted before its handshake is made. */
static void test_incoming(void)
{
    kmip_error *error = NULL;
    kmip_listener_options listen_at = KMIP_LISTENER_OPTIONS_INIT;
    listen_at.address = "127.0.0.1:0";
    listen_at.certificate_file = env("KMIP_TEST_SERVER_CERT");
    listen_at.key_file = env("KMIP_TEST_SERVER_KEY");
    listen_at.ca_file = env("KMIP_TEST_CA");
    listen_at.accept_timeout_ms = 10000;
    kmip_listener *listener = NULL;
    OK(kmip_listener_bind(&listen_at, &listener, &error));
    char expected[64];
    snprintf(expected, sizeof expected, "127.0.0.1:%u", (unsigned)kmip_listener_port(listener));
    char *address = kmip_listener_address(listener);
    CHECK(address != NULL && strcmp(address, expected) == 0);
    kmip_string_free(address);
    CHECK(kmip_listener_address(NULL) == NULL && kmip_incoming_peer(NULL) == NULL);

    struct sockaddr_in to = {0};
    to.sin_family = AF_INET;
    to.sin_addr.s_addr = inet_addr("127.0.0.1");
    to.sin_port = htons(kmip_listener_port(listener));
    int silent = socket(AF_INET, SOCK_STREAM, 0);
    int gone = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(connect(silent, (struct sockaddr *)&to, sizeof to) == 0);
    CHECK(connect(gone, (struct sockaddr *)&to, sizeof to) == 0);
    kmip_incoming *first = NULL, *second = NULL;
    OK(kmip_listener_incoming(listener, &first, &error));
    OK(kmip_listener_incoming(listener, &second, &error));
    close(gone);
    /* The listener is not needed for the handshake. */
    kmip_listener_free(listener);
    kmip_connection *connection = NULL;
    CHECK(kmip_incoming_handshake(second, &connection, &error) == KMIP_STATUS_TLS);
    CHECK(connection == NULL && error != NULL);
    kmip_error_free(error);
    error = NULL;
    CHECK(kmip_incoming_handshake(NULL, &connection, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    kmip_incoming_free(first);
    kmip_incoming_free(NULL);
    close(silent);
}

static double seconds_now(void);
static kmip_listener_options listener_options(void);

static void test_listener(void)
{
    struct listening listening = {0};
    kmip_listener_options listen = KMIP_LISTENER_OPTIONS_INIT;
    listen.address = "127.0.0.1:0";
    listen.certificate_file = env("KMIP_TEST_SERVER_CERT");
    listen.key_file = env("KMIP_TEST_SERVER_KEY");
    const char *authorities[] = {env("KMIP_TEST_CA")};
    listen.ca_files.items = authorities;
    listen.ca_files.count = 1;
    listen.timeout_ms = 10000;
    OK(kmip_listener_bind(&listen, &listening.listener, &error));
    uint16_t port = kmip_listener_port(listening.listener);
    CHECK(port != 0);
    pthread_t thread;
    pthread_create(&thread, NULL, accept_and_serve, &listening);

    /* The server's side: it connects to the client's listener. */
    kmip_options opts = options();
    opts.port = port;
    opts.version = KMIP_VERSION_2_1;
    kmip_client *server = NULL;
    OK(kmip_connect(&opts, &server, &error));
    if (server != NULL) {
        send_as_server(server, &listening.received);
        kmip_client_free(server);
    }
    pthread_join(thread, NULL);
    CHECK(listening.status == KMIP_STATUS_OK);
    CHECK(listening.how == KMIP_SERVE_END_CLOSED);
    CHECK(asked_while_serving > 0);
    kmip_listener_free(listening.listener);

    /* Half an identity is refused, as by kmip_connect. */
    kmip_listener_options half = listen;
    half.key_file = NULL;
    kmip_listener *refused = NULL;
    kmip_error *halved = NULL;
    CHECK(kmip_listener_bind(&half, &refused, &halved) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(refused == NULL && strstr(kmip_error_message(halved), "key_file") != NULL);
    kmip_error_free(halved);

    /* An encrypted key needs its passphrase; an accept can give up. */
    kmip_listener_options timed = listen;
    timed.key_file = env("KMIP_TEST_ENCRYPTED_SERVER_KEY");
    kmip_listener *waiting = NULL;
    kmip_error *error = NULL;
    CHECK(kmip_listener_bind(&timed, &waiting, &error) == KMIP_STATUS_CONFIGURATION);
    CHECK(kmip_error_hint(error) != NULL &&
          strstr(kmip_error_hint(error), "kmip_listener_options.key_passphrase") != NULL);
    kmip_error_free(error);
    error = NULL;
    timed.key_passphrase = env("KMIP_TEST_KEY_PASSPHRASE");
    timed.accept_timeout_ms = 100;
    OK(kmip_listener_bind(&timed, &waiting, &error));
    kmip_connection *nobody = NULL;
    CHECK(kmip_listener_accept(waiting, &nobody, &error) == KMIP_STATUS_TIMEOUT);
    CHECK(nobody == NULL);
    CHECK(kmip_error_hint(error) != NULL && strstr(kmip_error_hint(error), "accept again") != NULL);
    CHECK(kmip_error_hint(error) != NULL &&
          strstr(kmip_error_hint(error), "kmip_listener_options.accept_timeout_ms") != NULL);
    kmip_error_free(error);
    error = NULL;
    /* Still usable: it times out again rather than failing otherwise. */
    CHECK(kmip_listener_accept(waiting, &nobody, &error) == KMIP_STATUS_TIMEOUT);
    kmip_error_free(error);
    kmip_listener_free(waiting);

    /* Without waiting: nobody is there, and it says so at once. */
    timed.accept_timeout_ms = KMIP_NO_WAIT;
    OK(kmip_listener_bind(&timed, &waiting, &error));
    double started = seconds_now();
    CHECK(kmip_listener_accept(waiting, &nobody, &error) == KMIP_STATUS_TIMEOUT);
    CHECK(seconds_now() - started < 5);
    kmip_error_free(error);
    kmip_listener_free(waiting);
}

/* A program that answers the requests of a connection one by one. */
static void *answer_one_by_one(void *argument)
{
    struct listening *listening = argument;
    kmip_connection *connection = NULL;
    kmip_error *error = NULL;
    OK(kmip_listener_accept(listening->listener, &connection, &error));
    kmip_handler handler = handler_for(&listening->received);
    const int64_t noon = 1700000000;
    for (;;) {
        kmip_buffer request = KMIP_BUFFER_INIT, response = KMIP_BUFFER_INIT;
        listening->status = kmip_connection_receive(connection, &request, &error);
        if (listening->status != KMIP_STATUS_OK || request.data == NULL) {
            break;
        }
        kmip_bytes message = {request.data, request.len};
        OK(kmip_respond(&handler, message,
                        &(const kmip_responding){.size = sizeof(kmip_responding), .time_stamp = &noon},
                        &response, NULL, &error));
        kmip_item *decoded = NULL;
        OK(kmip_item_decode(KMIP_ENCODING_TTLV, response.data, response.len, NULL, &decoded,
                            &error));
        int64_t said = 0;
        CHECK(kmip_item_get_date_time(
            kmip_item_child(kmip_item_child(decoded, KMIP_TAG_RESPONSE_HEADER),
                            KMIP_TAG_TIME_STAMP),
            &said));
        CHECK(said == noon);
        kmip_item_free(decoded);
        kmip_bytes answer = {response.data, response.len};
        OK(kmip_connection_reply(connection, answer, &error));
        kmip_buffer_free(&request);
        kmip_buffer_free(&response);
        listening->how++;
    }
    CHECK(kmip_connection_receive(connection, NULL, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_connection_reply(connection, (kmip_bytes){0}, NULL) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_connection_close(connection);
    kmip_buffer none = KMIP_BUFFER_INIT;
    CHECK(kmip_connection_receive(connection, &none, &error) == KMIP_STATUS_CONNECTION);
    CHECK(kmip_error_closed_here(error) && !kmip_error_closed_here(NULL));
    kmip_error_free(error);
    kmip_connection_free(connection);
    return NULL;
}

static void test_one_by_one(void)
{
    struct listening listening = {0};
    kmip_listener_options listen = listener_options();
    listen.timeout_ms = 10000;
    OK(kmip_listener_bind(&listen, &listening.listener, &error));
    pthread_t thread;
    pthread_create(&thread, NULL, answer_one_by_one, &listening);
    kmip_options opts = options();
    opts.port = kmip_listener_port(listening.listener);
    opts.version = KMIP_VERSION_2_1;
    kmip_client *server = NULL;
    OK(kmip_connect(&opts, &server, &error));
    if (server != NULL) {
        send_as_server(server, &listening.received);
        kmip_client_free(server);
    }
    pthread_join(thread, NULL);
    CHECK(listening.status == KMIP_STATUS_OK && listening.how >= 3);
    kmip_listener_free(listening.listener);

    /* A request over the limits given is answered as one that is not KMIP. */
    kmip_handler handler = handler_for(&listening.received);
    const uint8_t request[16] = {0x42, 0x00, 0x78, 0x01, 0, 0, 0, 8};
    const kmip_bytes message = {request, sizeof request};
    kmip_buffer response = KMIP_BUFFER_INIT;
    OK(kmip_respond(&handler, message,
                    &(const kmip_responding){.size = sizeof(kmip_responding), .max_message_size = 8},
                    &response, NULL, &error));
    kmip_item *decoded = NULL;
    OK(kmip_item_decode(KMIP_ENCODING_TTLV, response.data, response.len, NULL, &decoded, &error));
    uint32_t reason = 0;
    CHECK(kmip_item_get_enumeration(kmip_item_child(kmip_item_child(decoded, KMIP_TAG_BATCH_ITEM),
                                                    KMIP_TAG_RESULT_REASON),
                                    &reason));
    CHECK(reason == KMIP_RESULT_REASON_INVALID_MESSAGE);
    kmip_item_free(decoded);
    kmip_buffer_free(&response);
}

/* What the listener over HTTPS answers to requests that cannot be read. */
struct posting {
    uint16_t port;
    const char *what;
    char answers[200];
};

static void *post(void *argument)
{
    struct posting *posting = argument;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t)atoi(env("KMIP_TEST_POSTING_PORT")));
    address.sin_addr.s_addr = inet_addr("127.0.0.1");
    CHECK(connect(fd, (struct sockaddr *)&address, sizeof address) == 0);
    char line[64];
    int length = snprintf(line, sizeof line, "%d %s\n", posting->port, posting->what);
    CHECK(write(fd, line, (size_t)length) == length);
    size_t read_so_far = 0;
    ssize_t got;
    while ((got = read(fd, posting->answers + read_so_far,
                       sizeof posting->answers - 1 - read_so_far)) > 0) {
        read_so_far += (size_t)got;
    }
    close(fd);
    return NULL;
}

/* Three requests, and how many connections of the server took up a session then. */
static int resumed_after(kmip_options asks)
{
    asks.port = (uint16_t)atoi(env("KMIP_TEST_SESSIONS_PORT"));
    kmip_client *client = NULL;
    OK(kmip_connect(&asks, &client, &error));
    for (int sent = 0; sent < 3; sent++) {
        kmip_discover_versions_request request = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
        kmip_discover_versions_response response = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
        OK(kmip_discover_versions(client, &request, &response, &error));
        kmip_response_free(&response);
    }
    kmip_client_free(client);
    struct posting asked = {asks.port, "resumed", {0}};
    post(&asked);
    return atoi(asked.answers);
}

static void common_tls_session_reused(void)
{
    kmip_options asks = options();
    asks.connection = KMIP_CONNECTION_PER_REQUEST;
    int reused = resumed_after(asks);
    CHECK(reused > 0);
    asks.disable_tls_session_reuse = true;
    CHECK(resumed_after(asks) == reused);
    asks = options();
    asks.version = KMIP_VERSION_2_1;
    asks.certificate_file = env("KMIP_TEST_OTHER_CERT");
    asks.key_file = env("KMIP_TEST_OTHER_KEY");
    CHECK(resumed_after(asks) == reused);
}

static uint32_t encoding_in_handler;

static uint32_t ask_the_encoding(void *user, const kmip_query_request *request, uint32_t version,
                                 kmip_query_response *response, kmip_refusal *refusal)
{
    (void)request, (void)version, (void)response, (void)refusal;
    encoding_in_handler = kmip_connection_encoding(user);
    return 0;
}

static void common_listener_that_reads_what_it_cannot(void)
{
    static const struct {
        const char *what, *answers;
        bool hand_over;
    } cases[] = {
        {"unreadable", "200:application/json 200:text/xml 200:application/octet-stream", true},
        {"unreadable", "400:text/plain 400:text/plain 200:application/octet-stream", false},
        {"head", "400:text/plain", false},
        {"large", "413:text/plain", false},
    };
    CHECK(kmip_connection_encoding(NULL) == KMIP_ENCODING_TTLV);
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        kmip_error *error = NULL;
        kmip_listener_options listen = listener_options();
        listen.https = true;
        listen.timeout_ms = 10000;
        listen.hand_over_unreadable = cases[i].hand_over;
        kmip_listener *listener = NULL;
        OK(kmip_listener_bind(&listen, &listener, &error));
        struct posting posting = {kmip_listener_port(listener), cases[i].what, {0}};
        pthread_t thread;
        pthread_create(&thread, NULL, post, &posting);
        kmip_connection *connection = NULL;
        OK(kmip_listener_accept(listener, &connection, &error));
        CHECK(kmip_connection_encoding(connection) == KMIP_ENCODING_TTLV);
        kmip_handler handler = KMIP_HANDLER_INIT;
        handler.user = connection;
        handler.on_query = ask_the_encoding;
        /* What cannot be read is answered as what is not KMIP. */
        kmip_buffer failure = KMIP_BUFFER_INIT;
        const uint8_t nothing[1] = {0};
        OK(kmip_respond(&handler, (kmip_bytes){nothing, 1}, NULL, &failure, NULL, &error));
        kmip_buffer request = KMIP_BUFFER_INIT;
        if (cases[i].hand_over) {
            const uint32_t encodings[] = {KMIP_ENCODING_JSON, KMIP_ENCODING_XML};
            for (size_t j = 0; j < 2; j++) {
                CHECK(kmip_connection_receive(connection, &request, &error) ==
                      KMIP_STATUS_INVALID_RESPONSE);
                CHECK(strstr(kmip_error_message(error), "secret") == NULL);
                kmip_error_free(error);
                error = NULL;
                CHECK(kmip_connection_encoding(connection) == encodings[j]);
                OK(kmip_connection_reply(connection, (kmip_bytes){failure.data, failure.len},
                                         &error));
            }
        }
        if (strcmp(cases[i].what, "unreadable") == 0) {
            encoding_in_handler = KMIP_ENCODING_XML;
            OK(kmip_connection_serve(connection, &handler, NULL, &error));
            CHECK(encoding_in_handler == KMIP_ENCODING_TTLV);
        } else {
            CHECK(kmip_connection_receive(connection, &request, &error) == KMIP_STATUS_HTTP);
            kmip_error_free(error);
            error = NULL;
            /* It was the last: nothing is read after it. */
            OK(kmip_connection_receive(connection, &request, &error));
            CHECK(request.data == NULL);
        }
        pthread_join(thread, NULL);
        CHECK(strcmp(posting.answers, cases[i].answers) == 0);
        kmip_buffer_free(&failure);
        kmip_connection_free(connection);
        kmip_listener_free(listener);
    }
}

/* The header of a balancer, before the TLS handshake. */
static void common_listener_behind_a_balancer(void)
{
    static const struct {
        const char *what, *answers;
        kmip_status status;
    } cases[] = {
        {"balanced", "200:application/octet-stream", KMIP_STATUS_OK},
        {"cut", "closed", KMIP_STATUS_CONNECTION},
        {"slow", "closed", KMIP_STATUS_TIMEOUT},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        kmip_error *error = NULL;
        kmip_listener_options listen = listener_options();
        listen.https = true;
        listen.timeout_ms = 10000;
        if (strcmp(cases[i].what, "slow") == 0) {
            listen.handshake_timeout_ms = 300;
        }
        kmip_listener *listener = NULL;
        OK(kmip_listener_bind(&listen, &listener, &error));
        struct posting posting = {kmip_listener_port(listener), cases[i].what, {0}};
        pthread_t thread;
        pthread_create(&thread, NULL, post, &posting);
        kmip_incoming *incoming = NULL;
        OK(kmip_listener_incoming(listener, &incoming, &error));
        struct sockaddr_in local;
        socklen_t local_size = sizeof local;
        CHECK(getsockname((int)kmip_incoming_socket(incoming), (struct sockaddr *)&local,
                          &local_size) == 0);
        CHECK(ntohs(local.sin_port) == posting.port && kmip_incoming_socket(NULL) == -1);
        uint8_t header[28];
        OK(kmip_incoming_read_exactly(incoming, NULL, 0, &error));
        CHECK(kmip_incoming_read_exactly(NULL, header, 16, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
        CHECK(kmip_incoming_read_exactly(incoming, NULL, 16, NULL) ==
              KMIP_STATUS_INVALID_ARGUMENT);
        CHECK(kmip_incoming_read_exactly(incoming, header, 16, &error) == cases[i].status);
        if (cases[i].status == KMIP_STATUS_OK) {
            CHECK(memcmp(header, "\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c", 16) == 0);
            OK(kmip_incoming_read_exactly(incoming, header + 16, header[15], &error));
            CHECK(memcmp(header + 16, "\xc0\0\x02\x07", 4) == 0);
            kmip_connection *connection = NULL;
            OK(kmip_incoming_handshake(incoming, &connection, &error));
            kmip_handler handler = KMIP_HANDLER_INIT;
            OK(kmip_connection_serve(connection, &handler, NULL, &error));
            kmip_connection_free(connection);
        } else {
            CHECK(error != NULL);
            kmip_error_free(error);
            kmip_incoming_free(incoming);
        }
        pthread_join(thread, NULL);
        CHECK(strcmp(posting.answers, cases[i].answers) == 0);
        kmip_listener_free(listener);
    }
}

/* What a client that posts to the listener is answered, in `answers`: the listener accepts it or,
 * if `refused` is not null, refuses it with a message that has that text. */
static void posted(const kmip_listener *listener, const char *what, const char *answers,
                   const char *refused)
{
    struct posting posting = {kmip_listener_port(listener), what, {0}};
    pthread_t thread;
    pthread_create(&thread, NULL, post, &posting);
    kmip_connection *connection = NULL;
    kmip_error *failure = NULL;
    kmip_status status = kmip_listener_accept(listener, &connection, &failure);
    if (refused == NULL) {
        CHECK(status == KMIP_STATUS_OK);
        kmip_handler handler = KMIP_HANDLER_INIT;
        OK(kmip_connection_serve(connection, &handler, NULL, &error));
        kmip_connection_free(connection);
    } else {
        CHECK(status == KMIP_STATUS_TLS && connection == NULL);
        CHECK(strstr(kmip_error_message(failure), refused) != NULL);
    }
    kmip_error_free(failure);
    pthread_join(thread, NULL);
    CHECK(strcmp(posting.answers, answers) == 0);
}

static const char good_post[] = "200:application/octet-stream";

/* The client of the tests has the Common Name `client`, and no host name. */
static void common_listener_that_knows_its_servers(void)
{
    static const char *const names[] = {"client", "kms.example.com", "client"};
    for (size_t i = 0; i < 4; i++) {
        kmip_listener_options listen = listener_options();
        listen.https = true;
        listen.server_names.items = &names[i];
        listen.server_names.count = i == 1 ? 2 : 1;
        if (i == 2) {
            listen.server_names.items = &names[1];
        } else if (i == 3) {
            listen.server_names.items = &names[2];
        }
        listen.allow_common_name = i < 3;
        kmip_listener *listener = NULL;
        OK(kmip_listener_bind(&listen, &listener, &error));
        posted(listener, "once", i >= 2 ? "closed" : good_post,
               i == 2 ? "ostname mismatch" : i == 3 ? "Subject Alternative Name" : NULL);
        kmip_listener_free(listener);
    }
    static const char *const wrong[] = {NULL, ""};
    for (size_t i = 0; i < 2; i++) {
        kmip_listener_options listen = listener_options();
        listen.server_names.items = &wrong[i];
        listen.server_names.count = 1;
        kmip_listener *listener = NULL;
        kmip_error *failure = NULL;
        CHECK(kmip_listener_bind(&listen, &listener, &failure) ==
              (i == 0 ? KMIP_STATUS_INVALID_ARGUMENT : KMIP_STATUS_CONFIGURATION));
        CHECK(listener == NULL);
        kmip_error_free(failure);
    }
}

/* The bytes of a file, to free. */
static uint8_t *file_bytes(const char *path, size_t *length)
{
    FILE *file = fopen(path, "rb");
    CHECK(file != NULL);
    uint8_t *bytes = malloc(1 << 16);
    *length = fread(bytes, 1, 1 << 16, file);
    fclose(file);
    return bytes;
}

static void write_bytes(const char *path, const uint8_t *bytes, size_t length)
{
    FILE *file = fopen(path, "wb");
    CHECK(file != NULL && fwrite(bytes, 1, length, file) == length);
    fclose(file);
}

/* The file of the lists is read again for each connection. */
static void common_listener_that_looks_for_what_was_revoked(void)
{
    size_t none_length, revoked_length, ca_length;
    uint8_t *none = file_bytes(env("KMIP_TEST_CRL"), &none_length);
    uint8_t *revoked = file_bytes(env("KMIP_TEST_REVOKED_CRL"), &revoked_length);
    uint8_t *ca = file_bytes(env("KMIP_TEST_CA"), &ca_length);
    char lists[1024];
    snprintf(lists, sizeof lists, "%s.listener", env("KMIP_TEST_CRL"));
    write_bytes(lists, none, none_length);

    kmip_listener_options listen = listener_options();
    listen.https = true;
    listen.crl_file = lists;
    kmip_listener *listener = NULL;
    OK(kmip_listener_bind(&listen, &listener, &error));
    posted(listener, "once", good_post, NULL);
    write_bytes(lists, revoked, revoked_length);
    posted(listener, "once", "closed", "certificate revoked");
    write_bytes(lists, none, none_length);
    posted(listener, "once", good_post, NULL);
    kmip_listener_free(listener);
    remove(lists);

    listen.crl_file = NULL;
    listen.crl_pem.data = none;
    listen.crl_pem.len = none_length;
    OK(kmip_listener_bind(&listen, &listener, &error));
    posted(listener, "once", good_post, NULL);
    kmip_listener_free(listener);
    listen.crl_pem.data = revoked;
    listen.crl_pem.len = revoked_length;
    OK(kmip_listener_bind(&listen, &listener, &error));
    posted(listener, "once", "closed", "certificate revoked");
    kmip_listener_free(listener);

    listen.crl_pem = (kmip_bytes){NULL, 0};
    const char *files[] = {env("KMIP_TEST_CRL")};
    listen.crl_files.items = files;
    listen.crl_files.count = 1;
    OK(kmip_listener_bind(&listen, &listener, &error));
    posted(listener, "once", good_post, NULL);
    kmip_listener_free(listener);
    files[0] = env("KMIP_TEST_REVOKED_CRL");
    OK(kmip_listener_bind(&listen, &listener, &error));
    posted(listener, "once", "closed", "certificate revoked");
    kmip_listener_free(listener);

    /* A list among the authorities, where nobody would look at it. */
    memcpy(ca + ca_length, none, none_length);
    listen = listener_options();
    listen.ca_file = NULL;
    listen.ca_pem.data = ca;
    listen.ca_pem.len = ca_length + none_length;
    listener = NULL;
    kmip_error *failure = NULL;
    CHECK(kmip_listener_bind(&listen, &listener, &failure) == KMIP_STATUS_CONFIGURATION);
    CHECK(strcmp(kmip_error_get_values(failure)->setting, "ca_pem") == 0);
    kmip_error_free(failure);
    free(none);
    free(revoked);
    free(ca);
}

struct posting_apart {
    struct posting posting;
    atomic_bool done;
};

static void *post_apart(void *argument)
{
    struct posting_apart *apart = argument;
    post(&apart->posting);
    atomic_store(&apart->done, true);
    return NULL;
}

/* A connection that says nothing, and one that posts beside it. */
static void common_listener_that_nobody_holds(void)
{
    kmip_listener_options listen = listener_options();
    listen.https = true;
    kmip_listener *listener = NULL;
    OK(kmip_listener_bind(&listen, &listener, &error));
    posted(listener, "silent", good_post, NULL);
    kmip_listener_free(listener);

    listen.max_handshakes = 1;
    listen.max_handshakes_per_address = 1;
    listen.accept_timeout_ms = 300;
    OK(kmip_listener_bind(&listen, &listener, &error));
    struct posting_apart apart = {{kmip_listener_port(listener), "silent", {0}}, false};
    pthread_t thread;
    pthread_create(&thread, NULL, post_apart, &apart);
    while (!atomic_load(&apart.done)) {
        /* Its time ends, or the handshake of the one that says nothing. */
        kmip_connection *connection = NULL;
        kmip_error *ended = NULL;
        kmip_status status = kmip_listener_accept(listener, &connection, &ended);
        CHECK(status == KMIP_STATUS_TIMEOUT || status == KMIP_STATUS_TLS);
        kmip_error_free(ended);
    }
    pthread_join(thread, NULL);
    CHECK(strcmp(apart.posting.answers, "closed") == 0);
    kmip_listener_free(listener);
}

static void told(void *user, uint32_t version)
{
    (void)version;
    *(bool *)user = true;
}

/* A request of more items than the listener takes, and the same with no such limit. */
static void common_listener_that_takes_so_many_items(void)
{
    for (size_t most = 0; most <= 2; most += 2) {
        kmip_listener_options listen = listener_options();
        listen.https = true;
        listen.max_message_items = most;
        kmip_listener *listener = NULL;
        OK(kmip_listener_bind(&listen, &listener, &error));
        struct posting posting = {kmip_listener_port(listener), "once", {0}};
        pthread_t thread;
        pthread_create(&thread, NULL, post, &posting);
        kmip_connection *connection = NULL;
        OK(kmip_listener_accept(listener, &connection, &error));
        bool heard = false;
        kmip_handler handler = KMIP_HANDLER_INIT;
        handler.user = &heard;
        handler.on_message = told;
        OK(kmip_connection_serve(connection, &handler, NULL, &error));
        kmip_connection_free(connection);
        pthread_join(thread, NULL);
        CHECK(strcmp(posting.answers, good_post) == 0);
        CHECK(heard == (most == 0));
        kmip_listener_free(listener);
    }
}

/* A client that comes back, with a TLS session of another server to offer. */
static void common_listener_whose_client_comes_back(void)
{
    static const char *const sessions[] = {"ticket-1.3", "ticket-1.2", "id-1.2"};
    kmip_listener_options listen = listener_options();
    listen.https = true;
    listen.timeout_ms = 10000;
    kmip_listener *listener = NULL;
    OK(kmip_listener_bind(&listen, &listener, &error));
    for (size_t i = 0; i < sizeof sessions / sizeof sessions[0]; i++) {
        struct posting posting = {kmip_listener_port(listener), sessions[i], {0}};
        pthread_t thread;
        pthread_create(&thread, NULL, post, &posting);
        kmip_buffer certificates[2] = {KMIP_BUFFER_INIT, KMIP_BUFFER_INIT};
        for (size_t j = 0; j < 2; j++) {
            kmip_connection *connection = NULL;
            OK(kmip_listener_accept(listener, &connection, &error));
            kmip_connection_peer_certificate(connection, &certificates[j]);
            kmip_handler handler = KMIP_HANDLER_INIT;
            OK(kmip_connection_serve(connection, &handler, NULL, &error));
            kmip_connection_free(connection);
        }
        pthread_join(thread, NULL);
        CHECK(strcmp(posting.answers, "200:application/octet-stream "
                                      "200:application/octet-stream") == 0);
        CHECK(certificates[0].len > 0 && certificates[0].len == certificates[1].len &&
              memcmp(certificates[0].data, certificates[1].data, certificates[0].len) == 0);
        kmip_buffer_free(&certificates[0]);
        kmip_buffer_free(&certificates[1]);
    }
    kmip_listener_free(listener);
}

/* --- Closing a listener -------------------------------------------------------- */

static double seconds_now(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)now.tv_sec + (double)now.tv_nsec / 1e9;
}

static void pause_ms(long milliseconds)
{
    struct timespec wait = {milliseconds / 1000, (milliseconds % 1000) * 1000000L};
    nanosleep(&wait, NULL);
}

/* Waits for `changed` under `lock`, as a test does for an answer. One that
 * never comes ends the program: the objects of the test are still in use. */
static void wait_for(pthread_cond_t *changed, pthread_mutex_t *lock)
{
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += 60;
    if (pthread_cond_timedwait(changed, lock, &until) == ETIMEDOUT) {
        fprintf(stderr, "nothing came in a minute, after %d failed check(s)\n", failures);
        exit(1);
    }
}

struct waiting_accept {
    kmip_listener *listener;
    kmip_status status;
    double returned;
    char hint[256];
    /* Set, under the lock, just before the thread calls accept: the test
     * closes or frees the listener only once the call is under way (a
     * listener freed before the call starts would be used after free). */
    pthread_mutex_t lock;
    int calling;
};

static void wait_until_calling(struct waiting_accept *waiting)
{
    for (;;) {
        pthread_mutex_lock(&waiting->lock);
        int calling = waiting->calling;
        pthread_mutex_unlock(&waiting->lock);
        if (calling) {
            break;
        }
        pause_ms(1);
    }
    /* The call itself starts a moment later: give it time to block. */
    pause_ms(100);
}

static void *accept_once(void *argument)
{
    struct waiting_accept *waiting = argument;
    kmip_connection *connection = NULL;
    kmip_error *error = NULL;
    pthread_mutex_lock(&waiting->lock);
    waiting->calling = 1;
    pthread_mutex_unlock(&waiting->lock);
    waiting->status = kmip_listener_accept(waiting->listener, &connection, &error);
    waiting->returned = seconds_now();
    if (error != NULL && kmip_error_hint(error) != NULL) {
        snprintf(waiting->hint, sizeof waiting->hint, "%s", kmip_error_hint(error));
    }
    kmip_error_free(error);
    kmip_connection_free(connection);
    return NULL;
}

/* A loop that serves, as a program would: a timeout is "accept again", a
 * closed listener the end. */
struct serving_loop {
    kmip_listener *listener;
    struct received received;
    pthread_mutex_t lock;
    int timeouts;
    int served;
    kmip_status end;
};

static void *serve_until_closed(void *argument)
{
    struct serving_loop *loop = argument;
    for (;;) {
        kmip_connection *connection = NULL;
        kmip_error *error = NULL;
        kmip_status status = kmip_listener_accept(loop->listener, &connection, &error);
        kmip_error_free(error);
        error = NULL;
        if (status == KMIP_STATUS_TIMEOUT) {
            pthread_mutex_lock(&loop->lock);
            loop->timeouts++;
            pthread_mutex_unlock(&loop->lock);
            continue;
        }
        if (status != KMIP_STATUS_OK) {
            loop->end = status;
            return NULL;
        }
        kmip_handler handler = handler_for(&loop->received);
        uint32_t how = 0;
        CHECK(kmip_connection_serve(connection, &handler, &how, &error) == KMIP_STATUS_OK);
        kmip_error_free(error);
        kmip_connection_free(connection);
        pthread_mutex_lock(&loop->lock);
        loop->served++;
        pthread_mutex_unlock(&loop->lock);
    }
}

static int timeouts_of(struct serving_loop *loop)
{
    pthread_mutex_lock(&loop->lock);
    int timeouts = loop->timeouts;
    pthread_mutex_unlock(&loop->lock);
    return timeouts;
}

/* handshake_timeout_ms bounds the whole TLS handshake: a server that
 * connects and says nothing is dropped then, not after timeout_ms. */
static void test_listener_handshake_timeout(void)
{
    kmip_listener_options listen = KMIP_LISTENER_OPTIONS_INIT;
    listen.address = "127.0.0.1:0";
    listen.certificate_file = env("KMIP_TEST_SERVER_CERT");
    listen.key_file = env("KMIP_TEST_SERVER_KEY");
    listen.ca_file = env("KMIP_TEST_CA");
    listen.timeout_ms = 20000;
    listen.handshake_timeout_ms = 300;
    struct waiting_accept waiting = {0};
    pthread_mutex_init(&waiting.lock, NULL);
    OK(kmip_listener_bind(&listen, &waiting.listener, &error));
    if (waiting.listener == NULL) {
        return;
    }
    pthread_t thread;
    pthread_create(&thread, NULL, accept_once, &waiting);
    wait_until_calling(&waiting);
    int silent = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in to = {0};
    to.sin_family = AF_INET;
    to.sin_port = htons(kmip_listener_port(waiting.listener));
    to.sin_addr.s_addr = inet_addr("127.0.0.1");
    double started = seconds_now();
    CHECK(connect(silent, (struct sockaddr *)&to, sizeof to) == 0);
    pthread_join(thread, NULL);
    CHECK(waiting.status != KMIP_STATUS_OK && waiting.returned - started < 5.0);
    close(silent);
    kmip_listener_free(waiting.listener);
}

/* One connection from a client with `opts` to a listener with `listen`:
 * the status of the accept, and in `connected` that of the client. */
static kmip_status accept_from(kmip_listener_options listen, kmip_options opts,
                               kmip_status *connected)
{
    struct waiting_accept waiting = {0};
    pthread_mutex_init(&waiting.lock, NULL);
    *connected = KMIP_STATUS_INTERNAL;
    OK(kmip_listener_bind(&listen, &waiting.listener, &error));
    if (waiting.listener == NULL) {
        return KMIP_STATUS_INTERNAL;
    }
    pthread_t thread;
    pthread_create(&thread, NULL, accept_once, &waiting);
    opts.port = kmip_listener_port(waiting.listener);
    kmip_client *client = NULL;
    kmip_error *refused = NULL;
    *connected = kmip_connect(&opts, &client, &refused);
    pthread_join(thread, NULL);
    kmip_error_free(refused);
    kmip_client_free(client);
    kmip_listener_free(waiting.listener);
    return waiting.status;
}

/* minimum_tls_version, cipher_list and cipher_suites of a listener: a
 * client that offers less, or shares no cipher suite, fails the handshake
 * on both sides; one that offers enough connects. */
static void test_listener_tls_settings(void)
{
    kmip_listener_options listen = KMIP_LISTENER_OPTIONS_INIT;
    listen.address = "127.0.0.1:0";
    listen.certificate_file = env("KMIP_TEST_SERVER_CERT");
    listen.key_file = env("KMIP_TEST_SERVER_KEY");
    listen.ca_file = env("KMIP_TEST_CA");
    listen.timeout_ms = 10000;
    /* One version of KMIP: connecting is the TLS handshake and no more. */
    kmip_options opts = options();
    opts.version = KMIP_VERSION_2_1;
    kmip_status connected;

    kmip_listener_options only_1_3 = listen;
    only_1_3.minimum_tls_version = KMIP_TLS_1_3;
    kmip_options at_most_1_2 = opts;
    at_most_1_2.maximum_tls_version = KMIP_TLS_1_2;
    CHECK(accept_from(listen, at_most_1_2, &connected) == KMIP_STATUS_OK);
    CHECK(connected == KMIP_STATUS_OK);
    CHECK(accept_from(only_1_3, at_most_1_2, &connected) == KMIP_STATUS_TLS);
    CHECK(connected == KMIP_STATUS_TLS);
    CHECK(accept_from(only_1_3, opts, &connected) == KMIP_STATUS_OK);
    CHECK(connected == KMIP_STATUS_OK);

    /* The certificates of the tests have elliptic curve keys. */
    kmip_listener_options one_cipher = listen;
    one_cipher.cipher_list = "ECDHE-ECDSA-AES256-GCM-SHA384";
    at_most_1_2.cipher_list = "ECDHE-ECDSA-AES128-GCM-SHA256";
    CHECK(accept_from(one_cipher, at_most_1_2, &connected) == KMIP_STATUS_TLS);
    CHECK(connected == KMIP_STATUS_TLS);
    at_most_1_2.cipher_list = "ECDHE-ECDSA-AES256-GCM-SHA384";
    CHECK(accept_from(one_cipher, at_most_1_2, &connected) == KMIP_STATUS_OK);
    CHECK(connected == KMIP_STATUS_OK);

    kmip_listener_options one_suite = listen;
    one_suite.cipher_suites = "TLS_AES_256_GCM_SHA384";
    kmip_options only_1_3_client = opts;
    only_1_3_client.minimum_tls_version = KMIP_TLS_1_3;
    only_1_3_client.cipher_suites = "TLS_AES_128_GCM_SHA256";
    CHECK(accept_from(one_suite, only_1_3_client, &connected) == KMIP_STATUS_TLS);
    CHECK(connected == KMIP_STATUS_TLS);
    only_1_3_client.cipher_suites = "TLS_AES_256_GCM_SHA384";
    CHECK(accept_from(one_suite, only_1_3_client, &connected) == KMIP_STATUS_OK);
    CHECK(connected == KMIP_STATUS_OK);

    /* What OpenSSL does not have, and a version that is none, are said
     * when binding. */
    kmip_listener *none = NULL;
    kmip_error *error = NULL;
    one_cipher.cipher_list = "NO-SUCH-CIPHER";
    CHECK(kmip_listener_bind(&one_cipher, &none, &error) == KMIP_STATUS_CONFIGURATION);
    CHECK(none == NULL && strstr(kmip_error_message(error), "cipher list") != NULL);
    kmip_error_free(error);
    error = NULL;
    only_1_3.minimum_tls_version = 99;
    CHECK(kmip_listener_bind(&only_1_3, &none, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(none == NULL && strstr(kmip_error_message(error), "minimum_tls_version") != NULL);
    kmip_error_free(error);
}

/* What a listener of this program needs, from the environment. */
static kmip_listener_options listener_options(void)
{
    kmip_listener_options listen = KMIP_LISTENER_OPTIONS_INIT;
    listen.address = "127.0.0.1:0";
    listen.certificate_file = env("KMIP_TEST_SERVER_CERT");
    listen.key_file = env("KMIP_TEST_SERVER_KEY");
    listen.ca_file = env("KMIP_TEST_CA");
    return listen;
}

/* One connection served on a thread of its own, which another ends. */
struct served {
    bool closed_here;
    void (*on_message)(void *, uint32_t);
    kmip_connection *connection;
    kmip_listener *listener;
    kmip_status status;
    double returned;
    char message[128];
    char hint[256];
    struct received received;
};

static void *serve_connection(void *argument)
{
    struct served *served = argument;
    kmip_handler handler = handler_for(&served->received);
    if (served->on_message != NULL) {
        handler.on_message = served->on_message;
    }
    kmip_error *error = NULL;
    served->status = kmip_connection_serve(served->connection, &handler, NULL, &error);
    served->returned = seconds_now();
    served->closed_here = kmip_error_closed_here(error);
    if (error != NULL) {
        snprintf(served->message, sizeof served->message, "%s", kmip_error_message(error));
        snprintf(served->hint, sizeof served->hint, "%s",
                 kmip_error_hint(error) != NULL ? kmip_error_hint(error) : "");
    }
    kmip_error_free(error);
    return NULL;
}

static void *accept_connection(void *argument)
{
    struct served *served = argument;
    OK(kmip_listener_accept(served->listener, &served->connection, &error));
    return NULL;
}

/* The connection of the handler that closes it. */
static void close_own(void *user, uint32_t version)
{
    (void)user;
    (void)version;
    kmip_connection_close(serving);
}

/* A client and the connection of a listener with `listen` it made, through
 * `relay`. */
static kmip_client *connect_through(kmip_listener_options listen, struct relay *relay,
                                    struct served *served)
{
    memset(served, 0, sizeof *served);
    OK(kmip_listener_bind(&listen, &served->listener, &error));
    CHECK(relay_start(relay, kmip_listener_port(served->listener)));
    pthread_t accepting;
    pthread_create(&accepting, NULL, accept_connection, served);
    kmip_options opts = options();
    opts.port = relay->port;
    opts.version = KMIP_VERSION_2_1;
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    pthread_join(accepting, NULL);
    return client;
}

/* message_timeout_ms: a client whose bytes trickle, each well within
 * timeout_ms, is cut then; one that is only slow is served. */
static void test_listener_message_timeout(void)
{
    for (int slow_only = 0; slow_only < 2; slow_only++) {
        kmip_listener_options listen = listener_options();
        listen.timeout_ms = 60000;
        listen.message_timeout_ms = slow_only ? 60000 : 1000;
        struct relay relay;
        struct served served;
        kmip_client *client = connect_through(listen, &relay, &served);
        relay_trickle(&relay, slow_only ? 1 : 100);
        double started = seconds_now();
        pthread_t serving;
        pthread_create(&serving, NULL, serve_connection, &served);
        kmip_notify_request notify = KMIP_NOTIFY_REQUEST_INIT;
        notify.unique_identifier.text = "changed-key";
        kmip_attributes *changed = kmip_attributes_new();
        kmip_attributes_add_enumeration(changed, KMIP_TAG_STATE, KMIP_STATE_ACTIVE);
        notify.attributes = changed;
        kmip_notify_response notified = KMIP_NOTIFY_RESPONSE_INIT;
        kmip_status status = kmip_notify(client, &notify, &notified, NULL);
        kmip_attributes_free(changed);
        kmip_response_free(&notified);
        kmip_client_free(client);
        pthread_join(serving, NULL);
        relay_end(&relay);
        if (slow_only) {
            CHECK(status == KMIP_STATUS_OK);
            CHECK(served.status == KMIP_STATUS_OK);
            CHECK(served.received.notifications == 1);
        } else {
            CHECK(status != KMIP_STATUS_OK);
            CHECK(served.status == KMIP_STATUS_TIMEOUT);
            CHECK(strstr(served.message, "a message did not pass whole in time") != NULL);
            CHECK(strstr(served.hint, "`kmip_listener_options.message_timeout_ms`") != NULL);
            CHECK(served.returned - started < 15);
            CHECK(served.received.notifications == 0);
        }
        kmip_connection_free(served.connection);
        kmip_listener_free(served.listener);
    }
}

/* kmip_connection_close ends, from another thread, a serve with no limit of
 * its own. */
static void test_connection_close(void)
{
    kmip_listener_options listen = listener_options();
    listen.timeout_ms = -1;
    listen.message_timeout_ms = -1;
    struct relay relay;
    struct served served;
    kmip_client *client = connect_through(listen, &relay, &served);
    pthread_t thread;
    pthread_create(&thread, NULL, serve_connection, &served);
    pause_ms(200);
    double closed_at = seconds_now();
    kmip_connection_close(served.connection);
    pthread_join(thread, NULL);
    CHECK(served.returned - closed_at < 5);
    CHECK(served.status == KMIP_STATUS_CONNECTION && served.closed_here);
    CHECK(strstr(served.message, "the connection was closed by this program") != NULL);
    CHECK(strstr(served.hint, "`kmip_connection_close`") != NULL);

    /* So does every one after it; closing twice, or nothing, does nothing. */
    kmip_connection_close(served.connection);
    kmip_connection_close(NULL);
    serve_connection(&served);
    CHECK(served.status == KMIP_STATUS_CONNECTION);
    kmip_connection_free(served.connection);
    kmip_listener_free(served.listener);
    kmip_client_free(client);
    relay_end(&relay);

    /* A function of its handler closes it too: the answer is not sent. */
    client = connect_through(listen, &relay, &served);
    served.on_message = close_own;
    serving = served.connection;
    pthread_create(&thread, NULL, serve_connection, &served);
    const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_SERVER_INFORMATION};
    kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
    query.query_functions.items = functions;
    query.query_functions.count = 1;
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    CHECK(kmip_query(client, &query, &answer, NULL) != KMIP_STATUS_OK);
    pthread_join(thread, NULL);
    CHECK(served.status == KMIP_STATUS_CONNECTION && served.closed_here);
    kmip_connection_free(served.connection);
    kmip_listener_free(served.listener);
    kmip_client_free(client);
    relay_end(&relay);
}

/* The client_correlation_value of a kmip_call is in the header that
 * arrives, of a request and of a batch; without it there is none. */
static void test_client_correlation_value(void)
{
    kmip_client *client = echo_client(options(), KMIP_ENCODING_XML);
    kmip_call call = KMIP_CALL_INIT;
    char *sent = echoed_create(client, &call);
    CHECK(strstr(sent, "ClientCorrelationValue") == NULL);
    free(sent);
    call.client_correlation_value = "order-1234";
    sent = echoed_create(client, &call);
    CHECK(strstr(sent, "ClientCorrelationValue") != NULL && strstr(sent, "order-1234") != NULL);
    free(sent);

    kmip_batch *batch = kmip_batch_new(client);
    /* A call that is refused leaves the batch as it was. */
    kmip_call wrong = KMIP_CALL_INIT;
    wrong.asynchronous = KMIP_ASYNCHRONOUS_INDICATOR_MANDATORY;
    wrong.client_correlation_value = "\xff";
    CHECK(kmip_batch_set_call(batch, &wrong, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    OK(kmip_batch_set_call(batch, &call, &error));
    kmip_ping_request ping = KMIP_PING_REQUEST_INIT;
    size_t receipt = 0;
    OK(kmip_batch_add_ping(batch, &ping, &receipt, &error));
    kmip_batch_results *results = NULL;
    OK(kmip_batch_send(batch, &results, &error));
    kmip_ping_response pong = KMIP_PING_RESPONSE_INIT;
    kmip_error *error = NULL;
    CHECK(kmip_batch_get_ping(results, receipt, &pong, &error) == KMIP_STATUS_SERVER);
    CHECK(strstr(kmip_error_result_message(error), "order-1234") != NULL);
    CHECK(strstr(kmip_error_result_message(error), "AsynchronousIndicator") == NULL);
    kmip_error_free(error);
    kmip_batch_results_free(results);
    kmip_batch_free(batch);
    kmip_client_free(client);
}

/* The kmip_header_fields of a kmip_call are in the header that arrives. */
static void test_header_fields(void)
{
    kmip_client *client = echo_client(options(), KMIP_ENCODING_XML);
    const uint32_t types[] = {KMIP_ATTESTATION_TYPE_TPM_QUOTE};
    const bool capable = false;
    kmip_header_fields fields = KMIP_HEADER_FIELDS_INIT;
    fields.maximum_response_size = 4096;
    fields.attestation_capable = &capable;
    fields.attestation_types.items = types;
    fields.attestation_types.count = 1;
    fields.server_correlation_value = "answer-1";
    fields.time_stamp = KMIP_TIME_STAMP_AT;
    fields.time_stamp_at = 7;
    kmip_call call = KMIP_CALL_INIT;
    char *sent = echoed_create(client, &call);
    CHECK(strstr(sent, "MaximumResponseSize") == NULL && strstr(sent, "TimeStamp") == NULL);
    free(sent);
    call.header_fields = &fields;
    sent = echoed_create(client, &call);
    CHECK(strstr(sent, "MaximumResponseSize") != NULL && strstr(sent, "4096") != NULL);
    CHECK(strstr(sent, "AttestationCapableIndicator") != NULL);
    CHECK(strstr(sent, "AttestationType") != NULL);
    CHECK(strstr(sent, "answer-1") != NULL);
    CHECK(strstr(sent, "1970-01-01T00:00:07") != NULL);
    free(sent);

    /* A size no response has, and a time stamp that is none, are refused. */
    kmip_item *payload = NULL;
    kmip_error *error = NULL;
    fields.maximum_response_size = -1;
    CHECK(kmip_send_operation(client, 0x80000001u, NULL, &call, &payload, &error) ==
          KMIP_STATUS_INVALID_REQUEST);
    kmip_error_free(error);
    error = NULL;
    fields.maximum_response_size = 0;
    fields.time_stamp = 9;
    CHECK(kmip_send_operation(client, 0x80000001u, NULL, &call, &payload, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    CHECK(payload == NULL);
    kmip_client_free(client);
}

/* The operation of a vendor the test server has: it answers its payload. */
#define VENDOR_OPERATION 0x80000001u

static bool says_hello(const kmip_item *payload)
{
    kmip_bytes said = kmip_item_get_text(kmip_item_child(payload, KMIP_TAG_COMMENT));
    return kmip_item_tag(payload) == KMIP_TAG_RESPONSE_PAYLOAD && said.len == 5 &&
           memcmp(said.data, "hello", 5) == 0;
}

static void on_vendor(void *user, kmip_status status, const void *response,
                      const kmip_error *error)
{
    /* Read once the pool is freed, which waits for this. */
    *(bool *)user = status == KMIP_STATUS_OK && error == NULL && says_hello(response);
}

static void test_vendor_operation(void)
{
    kmip_options opts = options();
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    kmip_item *payload = kmip_item_structure(KMIP_TAG_REQUEST_PAYLOAD);
    CHECK(kmip_item_add(payload, kmip_item_text(KMIP_TAG_COMMENT, "hello")));

    kmip_item *answer = NULL;
    OK(kmip_send_operation(client, VENDOR_OPERATION, payload, NULL, &answer, &error));
    CHECK(says_hello(answer));
    kmip_item_free(answer);
    answer = NULL;
    OK(kmip_send_operation(client, VENDOR_OPERATION, NULL, NULL, &answer, &error));
    CHECK(kmip_item_count(answer) == 0);
    kmip_item_free(answer);
    answer = NULL;

    /* A number of no operation is not sent, nor one with another item. */
    kmip_error *error = NULL;
    CHECK(kmip_send_operation(client, 0x7FFFFFFFu, payload, NULL, &answer, &error) ==
          KMIP_STATUS_INVALID_REQUEST);
    kmip_error_free(error);
    error = NULL;
    kmip_item *loose = kmip_item_text(KMIP_TAG_COMMENT, "hello");
    CHECK(kmip_send_operation(client, VENDOR_OPERATION, loose, NULL, &answer, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;
    kmip_item_free(loose);

    /* The server refuses an answer larger than the program can receive: of a
     * call, and of every request of a connection. */
    kmip_header_fields small = KMIP_HEADER_FIELDS_INIT;
    small.maximum_response_size = 64;
    kmip_call call = KMIP_CALL_INIT;
    call.header_fields = &small;
    CHECK(kmip_send_operation(client, VENDOR_OPERATION, payload, &call, &answer, &error) ==
          KMIP_STATUS_SERVER);
    CHECK(kmip_error_result_reason(error) == KMIP_RESULT_REASON_RESPONSE_TOO_LARGE);
    kmip_error_free(error);
    error = NULL;
    CHECK(answer == NULL);
    kmip_options careful = options();
    careful.header_fields = &small;
    kmip_client *other = NULL;
    OK(kmip_connect(&careful, &other, &error));
    CHECK(kmip_send_operation(other, VENDOR_OPERATION, payload, NULL, &answer, &error) ==
          KMIP_STATUS_SERVER);
    kmip_error_free(error);
    error = NULL;
    kmip_client_free(other);

    /* In a batch, whose order may be the server's. */
    kmip_batch *batch = kmip_batch_new(client);
    OK(kmip_batch_set_any_order(batch, true, &error));
    size_t asked = 0;
    size_t queried = 0;
    const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_OPERATIONS};
    kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
    query.query_functions.items = functions;
    query.query_functions.count = 1;
    /* A number of no operation is refused as kmip_send_operation refuses it. */
    CHECK(kmip_batch_add_operation(batch, 0x7FFFFFFFu, NULL, NULL, &error) ==
          KMIP_STATUS_INVALID_REQUEST);
    kmip_error_free(error);
    error = NULL;
    OK(kmip_batch_add_operation(batch, VENDOR_OPERATION, payload, &asked, &error));
    OK(kmip_batch_add_query(batch, &query, &queried, &error));
    kmip_batch_results *results = NULL;
    OK(kmip_batch_send(batch, &results, &error));
    OK(kmip_batch_get_payload(results, asked, &answer, &error));
    CHECK(says_hello(answer));
    kmip_item_free(answer);
    answer = NULL;
    /* The payload of an operation of KMIP is given as it came too. */
    OK(kmip_batch_get_payload(results, queried, &answer, &error));
    CHECK(kmip_item_tag(answer) == KMIP_TAG_RESPONSE_PAYLOAD);
    kmip_item_free(answer);
    kmip_batch_results_free(results);
    kmip_batch_free(batch);
    kmip_client_free(client);

    bool answered = false;
    kmip_async_pool *pool = NULL;
    OK(kmip_async_pool_new(&opts, 1, NULL, &pool, &error));
    OK(kmip_async_send_operation(pool, VENDOR_OPERATION, payload, NULL, on_vendor, &answered,
                                 &error));
    kmip_item_free(payload);
    kmip_async_pool_free(pool);
    CHECK(answered);
}

/* An operation of KMIP with a payload the program writes: its answer is an
 * item, alone, in a batch and through a pool. */
static void test_numbered_operation(void)
{
    kmip_options opts = options();
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    char *id = create_key(client, "numbered");
    kmip_item *payload = kmip_item_structure(KMIP_TAG_REQUEST_PAYLOAD);
    CHECK(kmip_item_add(payload, kmip_item_text(KMIP_TAG_UNIQUE_IDENTIFIER, id)));
    kmip_item *answer = NULL;
    OK(kmip_send_operation(client, KMIP_OPERATION_GET, payload, NULL, &answer, &error));
    CHECK(kmip_item_child(answer, KMIP_TAG_SYMMETRIC_KEY) != NULL);
    kmip_item_free(answer);
    answer = NULL;

    /* One the version of the connection does not have is not sent. */
    kmip_error *error = NULL;
    CHECK(kmip_send_operation(client, KMIP_OPERATION_DEACTIVATE, payload, NULL, &answer, &error) ==
          KMIP_STATUS_INVALID_REQUEST);
    CHECK(answer == NULL && kmip_error_nothing_was_sent(error));
    kmip_error_free(error);
    error = NULL;

    kmip_batch *batch = kmip_batch_new(client);
    size_t got = 0;
    OK(kmip_batch_add_operation(batch, KMIP_OPERATION_GET, payload, &got, &error));
    kmip_batch_results *results = NULL;
    OK(kmip_batch_send(batch, &results, &error));
    OK(kmip_batch_get_payload(results, got, &answer, &error));
    CHECK(kmip_item_child(answer, KMIP_TAG_SYMMETRIC_KEY) != NULL);
    kmip_item_free(answer);
    kmip_get_response typed = KMIP_GET_RESPONSE_INIT;
    CHECK(kmip_batch_get_get(results, got, &typed, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "kmip_batch_get_payload") != NULL);
    kmip_error_free(error);
    kmip_batch_results_free(results);
    kmip_batch_free(batch);
    kmip_item_free(payload);
    destroy_key(client, id);
    free(id);
    kmip_client_free(client);
}

/* A Query of KMIP 2.1, encoded, without credentials. */
static kmip_buffer encoded_query(void)
{
    kmip_item *version = kmip_item_structure(KMIP_TAG_PROTOCOL_VERSION);
    kmip_item_add(version, kmip_item_integer(KMIP_TAG_PROTOCOL_VERSION_MAJOR, 2));
    kmip_item_add(version, kmip_item_integer(KMIP_TAG_PROTOCOL_VERSION_MINOR, 1));
    kmip_item *header = kmip_item_structure(KMIP_TAG_REQUEST_HEADER);
    kmip_item_add(header, version);
    kmip_item_add(header, kmip_item_integer(KMIP_TAG_BATCH_COUNT, 1));
    kmip_item *one = kmip_item_structure(KMIP_TAG_BATCH_ITEM);
    kmip_item_add(one, kmip_item_enumeration(KMIP_TAG_OPERATION, KMIP_OPERATION_QUERY));
    kmip_item_add(one, kmip_item_structure(KMIP_TAG_REQUEST_PAYLOAD));
    kmip_item *message = kmip_item_structure(KMIP_TAG_REQUEST_MESSAGE);
    kmip_item_add(message, header);
    kmip_item_add(message, one);
    kmip_buffer encoded = KMIP_BUFFER_INIT;
    OK(kmip_item_encode(message, KMIP_ENCODING_TTLV, NULL, &encoded, &error));
    kmip_item_free(message);
    return encoded;
}

static bool is_a_response(const uint8_t *data, size_t len)
{
    kmip_item *message = NULL;
    bool is = kmip_item_decode(KMIP_ENCODING_TTLV, data, len, NULL, &message, NULL) == KMIP_STATUS_OK &&
              kmip_item_tag(message) == KMIP_TAG_RESPONSE_MESSAGE;
    kmip_item_free(message);
    return is;
}

static void on_exchanged(void *user, kmip_status status, const void *response,
                         const kmip_error *error)
{
    const kmip_bytes *answer = response;
    *(bool *)user = status == KMIP_STATUS_OK && error == NULL &&
                    is_a_response(answer->data, answer->len);
}

static void refuse_all(void *user, const uint8_t *data, size_t len, kmip_verdict *verdict)
{
    (void)user;
    (void)data;
    (void)len;
    CHECK(kmip_verdict_refuse(verdict, "nothing leaves", NULL) == KMIP_STATUS_OK);
}

/* A hook for `kmip_request_hook_answered`, which is first in what it needs. */
struct answering {
    kmip_request_hook hook;
    int asked;
    bool sends;
};

static void on_answering(void *user, const uint8_t *data, size_t len, kmip_verdict *verdict)
{
    struct answering *answering = user;
    CHECK(data != NULL && len > 0);
    answering->asked++;
    if (answering->sends) {
        OK(kmip_verdict_send(verdict, &error));
    }
}

/* A hook that has to answer: a request it says nothing of is refused. */
static void test_hook_that_has_to_answer(void)
{
    struct answering answering = {.hook = on_answering, .sends = true};
    kmip_options opts = options();
    opts.request_hook = kmip_request_hook_answered;
    opts.request_hook_user = &answering;
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    kmip_buffer query = encoded_query();
    kmip_buffer answer = KMIP_BUFFER_INIT;
    OK(kmip_client_exchange(client, query.data, query.len, NULL, &answer, &error));
    CHECK(answering.asked == 1 && is_a_response(answer.data, answer.len));
    kmip_buffer_free(&answer);
    answering.sends = false;
    kmip_error *silent = NULL;
    CHECK(kmip_client_exchange(client, query.data, query.len, NULL, &answer, &silent) ==
          KMIP_STATUS_REFUSED);
    CHECK(answering.asked == 2 && answer.data == NULL);
    CHECK(strstr(kmip_error_message(silent), "without saying what to do") != NULL);
    kmip_error_free(silent);
    kmip_error *nowhere = NULL;
    CHECK(kmip_verdict_send(NULL, &nowhere) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(nowhere);
    kmip_buffer_free(&query);
    kmip_client_free(client);
}

/* A message the program encoded itself, through the connection of a client
 * and through a pool. */
static void test_exchange(void)
{
    kmip_options opts = options();
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    kmip_buffer query = encoded_query();
    kmip_buffer answer = KMIP_BUFFER_INIT;
    kmip_call call = KMIP_CALL_INIT;
    call.exchange_timeout_ms = 10000;
    OK(kmip_client_exchange(client, query.data, query.len, &call, &answer, &error));
    CHECK(is_a_response(answer.data, answer.len));
    kmip_buffer_free(&answer);

    /* What would change the message, and a place that cannot take the answer. */
    kmip_error *error = NULL;
    call.client_correlation_value = "order-1";
    CHECK(kmip_client_exchange(client, query.data, query.len, &call, &answer, &error) ==
          KMIP_STATUS_INVALID_REQUEST);
    kmip_error_free(error);
    call.client_correlation_value = NULL;
    call.values_as_given = true;
    REFUSED(kmip_client_exchange(client, query.data, query.len, &call, &answer, &error));
    kmip_buffer unset = {0};
    REFUSED(kmip_client_exchange(client, query.data, query.len, NULL, &unset, &error));
    REFUSED(kmip_client_exchange(client, query.data, query.len, NULL, NULL, &error));
    REFUSED(kmip_client_exchange(client, NULL, 0, NULL, &answer, &error));
    REFUSED(kmip_client_exchange(NULL, query.data, query.len, NULL, &answer, &error));
    OK(kmip_client_set_request_hook(client, refuse_all, NULL, &error));
    CHECK(kmip_client_exchange(client, query.data, query.len, NULL, &answer, NULL) ==
          KMIP_STATUS_REFUSED);
    CHECK(answer.data == NULL);
    kmip_client_free(client);

    bool answered = false;
    kmip_async_pool *pool = NULL;
    OK(kmip_async_pool_new(&opts, 1, NULL, &pool, &error));
    REFUSED(kmip_async_exchange(pool, NULL, 0, NULL, on_exchanged, &answered, &error));
    REFUSED(kmip_async_exchange(pool, query.data, query.len, NULL, NULL, NULL, &error));
    OK(kmip_async_exchange(pool, query.data, query.len, NULL, on_exchanged, &answered, &error));
    /* It was copied. */
    kmip_buffer_free(&query);
    kmip_async_pool_free(pool);
    CHECK(answered);
}

#define VENDOR_FIELD 0x54FFFFu

/* Three requests: the fields of a vendor go in the second, where the test
 * server refuses them by their tag, and in the third, whose payload it
 * answers. */
/* Those of the batch filled last. */
static size_t field_receipts[4];

static void fill_with_fields(kmip_batch *batch)
{
    kmip_error *error = NULL;
    kmip_item *payload = kmip_item_structure(KMIP_TAG_REQUEST_PAYLOAD);
    CHECK(kmip_item_add(payload, kmip_item_text(KMIP_TAG_COMMENT, "hello")));
    kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
    const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_OPERATIONS};
    query.query_functions.items = functions;
    query.query_functions.count = 1;
    OK(kmip_batch_set_error_continuation(batch, KMIP_BATCH_ERROR_CONTINUATION_OPTION_CONTINUE,
                                         &error));
    OK(kmip_batch_add_query(batch, &query, &field_receipts[0], &error));
    OK(kmip_batch_add_query(batch, &query, &field_receipts[1], &error));
    OK(kmip_batch_add_operation(batch, VENDOR_OPERATION, payload, &field_receipts[2], &error));
    kmip_item_free(payload);

    kmip_item *field = kmip_item_integer(VENDOR_FIELD, 7);
    const kmip_item *twice[] = {field, field};
    OK(kmip_batch_set_extensions(batch, field_receipts[1], twice, 1, &error));
    OK(kmip_batch_set_extensions(batch, field_receipts[2], twice, 2, &error));
    /* Again: added after those of before. */
    OK(kmip_batch_set_extensions(batch, field_receipts[2], twice, 1, &error));
    OK(kmip_batch_set_extensions(batch, field_receipts[0], NULL, 0, &error));

    /* What is refused leaves the batch as it was. */
    const kmip_item *missing[] = {field, NULL};
    CHECK(kmip_batch_set_extensions(batch, field_receipts[0], missing, 2, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "extensions") != NULL);
    kmip_error_free(error);
    CHECK(kmip_batch_set_extensions(batch, field_receipts[0], NULL, 1, NULL) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_batch_set_extensions(batch, 3, twice, 1, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_batch_set_extensions(NULL, 0, twice, 1, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_item_free(field);

    /* And one with a value of KMIP 3.0, sent as given. */
    kmip_call as_given = KMIP_CALL_INIT;
    as_given.values_as_given = true;
    OK(kmip_batch_set_call(batch, &as_given, &error));
    kmip_locate_request later = KMIP_LOCATE_REQUEST_INIT;
    kmip_attributes *of_3_0 = kmip_attributes_new();
    kmip_attributes_add_enumeration(of_3_0, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_KEM_768);
    later.attributes = of_3_0;
    OK(kmip_batch_add_locate(batch, &later, &field_receipts[3], &error));
    kmip_attributes_free(of_3_0);
}

static void check_fields(const kmip_batch_results *results)
{
    kmip_error *error = NULL;
    kmip_query_response queried = KMIP_QUERY_RESPONSE_INIT;
    OK(kmip_batch_get_query(results, field_receipts[0], &queried, &error));
    kmip_response_free(&queried);
    CHECK(kmip_batch_get_query(results, field_receipts[1], &queried, &error) == KMIP_STATUS_SERVER);
    CHECK(strstr(kmip_error_result_message(error), "0x54FFFF") != NULL);
    kmip_error_free(error);
    error = NULL;
    kmip_item *answer = NULL;
    OK(kmip_batch_get_payload(results, field_receipts[2], &answer, &error));
    CHECK(says_hello(answer) && kmip_item_count(answer) == 4);
    CHECK(kmip_item_tag(kmip_item_at(answer, 3)) == VENDOR_FIELD);
    kmip_item_free(answer);
    kmip_locate_response located = KMIP_LOCATE_RESPONSE_INIT;
    OK(kmip_batch_get_locate(results, field_receipts[3], &located, &error));
    kmip_response_free(&located);
}

static void on_fields(void *user, kmip_status status, const kmip_batch_results *results,
                      const kmip_error *error)
{
    CHECK(status == KMIP_STATUS_OK && error == NULL);
    check_fields(results);
    *(bool *)user = true;
}

/* The fields of a vendor of one request of a batch. */
static void test_batch_extensions(void)
{
    kmip_options opts = options();
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    kmip_batch *batch = kmip_batch_new(client);
    fill_with_fields(batch);
    kmip_batch_results *results = NULL;
    OK(kmip_batch_send(batch, &results, &error));
    check_fields(results);
    kmip_batch_results_free(results);
    kmip_batch_free(batch);
    kmip_client_free(client);

    bool answered = false;
    kmip_async_pool *pool = NULL;
    OK(kmip_async_pool_new(&opts, 1, NULL, &pool, &error));
    batch = kmip_async_batch_new(pool);
    fill_with_fields(batch);
    OK(kmip_async_batch_send(pool, batch, on_fields, &answered, &error));
    kmip_batch_free(batch);
    kmip_async_pool_free(pool);
    CHECK(answered);
}

static void test_listener_close(void)
{
    kmip_listener_options listen = KMIP_LISTENER_OPTIONS_INIT;
    listen.address = "127.0.0.1:0";
    listen.certificate_file = env("KMIP_TEST_SERVER_CERT");
    listen.key_file = env("KMIP_TEST_SERVER_KEY");
    listen.ca_file = env("KMIP_TEST_CA");
    listen.timeout_ms = 10000;
    kmip_error *error = NULL;

    /* kmip_listener_close interrupts an accept that waits for as long as it
     * takes (negative) and one with the default timeout (0, 5 minutes). */
    const int64_t timeouts[] = {-1, 0};
    for (size_t i = 0; i < 2; i++) {
        listen.accept_timeout_ms = timeouts[i];
        struct waiting_accept waiting = {0};
        pthread_mutex_init(&waiting.lock, NULL);
        OK(kmip_listener_bind(&listen, &waiting.listener, &error));
        if (waiting.listener == NULL) {
            return;
        }
        pthread_t thread;
        pthread_create(&thread, NULL, accept_once, &waiting);
        wait_until_calling(&waiting);
        CHECK(!kmip_listener_is_closed(waiting.listener));
        double closed = seconds_now();
        kmip_listener_close(waiting.listener);
        CHECK(kmip_listener_is_closed(waiting.listener));
        pthread_join(thread, NULL);
        CHECK(waiting.status == KMIP_STATUS_LISTENER_CLOSED);
        CHECK(waiting.returned - closed < 1.0);
        CHECK(strstr(waiting.hint, "stop accepting") != NULL);
        CHECK(strstr(waiting.hint, "kmip_listener_close") != NULL);
        /* Every accept after it returns that at once; closing again is nothing. */
        kmip_listener_close(waiting.listener);
        kmip_connection *nobody = NULL;
        double started = seconds_now();
        CHECK(kmip_listener_accept(waiting.listener, &nobody, &error) ==
              KMIP_STATUS_LISTENER_CLOSED);
        CHECK(nobody == NULL && seconds_now() - started < 0.5);
        CHECK(strcmp(kmip_status_name(KMIP_STATUS_LISTENER_CLOSED), "LISTENER_CLOSED") == 0);
        kmip_error_free(error);
        error = NULL;
        kmip_listener_free(waiting.listener);
    }
    kmip_listener_close(NULL);
    CHECK(kmip_listener_is_closed(NULL));

    /* A revocation list with a length and no bytes is not one left out. */
    kmip_listener_options no_list = listen;
    no_list.crl_pem = (kmip_bytes){NULL, 4096};
    kmip_listener *none = NULL;
    CHECK(kmip_listener_bind(&no_list, &none, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(none == NULL && error != NULL &&
          strstr(kmip_error_message(error), "crl_pem: it says it has 4096 bytes") != NULL);
    kmip_error_free(error);
    error = NULL;
    kmip_options no_client_list = options();
    no_client_list.crl_pem = no_list.crl_pem;
    CHECK(kmip_options_check_tls(&no_client_list, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;

    /* Whether the options ask who connects for a certificate. */
    CHECK(kmip_listener_options_verifies_clients(&listen));
    CHECK(kmip_listener_options_verifies_clients(NULL));
    kmip_listener_options anyone = KMIP_LISTENER_OPTIONS_INIT;
    anyone.insecure_accept_anyone = true;
    CHECK(!kmip_listener_options_verifies_clients(&anyone));

    /* kmip_listener_free from another thread interrupts it too, and waits
     * for it to return before freeing. */
    listen.accept_timeout_ms = -1;
    struct waiting_accept freed = {0};
    pthread_mutex_init(&freed.lock, NULL);
    OK(kmip_listener_bind(&listen, &freed.listener, &error));
    if (freed.listener != NULL) {
        pthread_t thread;
        pthread_create(&thread, NULL, accept_once, &freed);
        wait_until_calling(&freed);
        double started = seconds_now();
        kmip_listener_free(freed.listener);
        CHECK(seconds_now() - started < 1.0);
        /* The accept has returned when the free does, but the thread stores
         * what it returned after that: read it once the thread is joined. */
        pthread_join(thread, NULL);
        CHECK(freed.status == KMIP_STATUS_LISTENER_CLOSED);
    }

    /* A loop that serves goes on after timeouts and ends when closed. */
    listen.accept_timeout_ms = 50;
    struct serving_loop loop = {0};
    pthread_mutex_init(&loop.lock, NULL);
    OK(kmip_listener_bind(&listen, &loop.listener, &error));
    if (loop.listener == NULL) {
        return;
    }
    pthread_t thread;
    pthread_create(&thread, NULL, serve_until_closed, &loop);
    for (int waited = 0; timeouts_of(&loop) < 3 && waited < 10000; waited += 10) {
        pause_ms(10);
    }
    CHECK(timeouts_of(&loop) >= 3);
    kmip_options opts = options();
    opts.port = kmip_listener_port(loop.listener);
    opts.version = KMIP_VERSION_2_1;
    kmip_client *server = NULL;
    OK(kmip_connect(&opts, &server, &error));
    if (server != NULL) {
        send_as_server(server, &loop.received);
        kmip_client_free(server);
    }
    int before = timeouts_of(&loop);
    for (int waited = 0; timeouts_of(&loop) <= before && waited < 10000; waited += 10) {
        pause_ms(10);
    }
    kmip_listener_close(loop.listener);
    pthread_join(thread, NULL);
    CHECK(loop.served == 1);
    CHECK(loop.timeouts > before);
    CHECK(loop.end == KMIP_STATUS_LISTENER_CLOSED);
    kmip_listener_free(loop.listener);
    pthread_mutex_destroy(&loop.lock);
}

/* --- Without waiting ---------------------------------------------------------- */

#define ASYNC_KEYS 6

struct async_state {
    pthread_mutex_t lock;
    const kmip_async_pool *pool;
    int created;
    int destroyed;
    int refused;
    int batches;
    size_t receipts[2];
    int raw;
    int retired;
    char raw_created[128];
};

/* The payload of a Create, as the server sent it. */
static void on_raw_created(void *user, kmip_status status, const void *response,
                           const kmip_error *error)
{
    struct async_state *state = user;
    const kmip_item *payload = response;
    CHECK(status == KMIP_STATUS_OK && error == NULL);
    CHECK(kmip_item_tag(payload) == KMIP_TAG_RESPONSE_PAYLOAD);
    CHECK(kmip_item_child(payload, KMIP_TAG_UNIQUE_IDENTIFIER) != NULL);
    /* Kept beyond the call: a copy. */
    kmip_item *kept = kmip_item_clone(payload);
    CHECK(kmip_item_count(kept) == kmip_item_count(payload));
    kmip_bytes id = kmip_item_get_text(kmip_item_child(kept, KMIP_TAG_UNIQUE_IDENTIFIER));
    pthread_mutex_lock(&state->lock);
    if (id.data != NULL && id.len < sizeof state->raw_created) {
        memcpy(state->raw_created, id.data, id.len);
        state->raw_created[id.len] = 0;
    }
    kmip_item_free(kept);
    state->raw++;
    pthread_mutex_unlock(&state->lock);
}

/* The payload of a Get Attributes, whatever says to set attributes apart. */
static void on_raw_attributes(void *user, kmip_status status, const void *response,
                              const kmip_error *error)
{
    struct async_state *state = user;
    const kmip_item *payload = response;
    CHECK(status == KMIP_STATUS_OK && error == NULL);
    const kmip_item *short_id = kmip_item_child(kmip_item_child(payload, KMIP_TAG_ATTRIBUTES),
                                                KMIP_TAG_SHORT_UNIQUE_IDENTIFIER);
    CHECK(short_id != NULL && kmip_item_type(short_id) == KMIP_ITEM_TYPE_TEXT_STRING);
    pthread_mutex_lock(&state->lock);
    state->raw++;
    pthread_mutex_unlock(&state->lock);
}

static void on_destroyed(void *user, kmip_status status, const void *response,
                         const kmip_error *error)
{
    struct async_state *state = user;
    const kmip_destroy_response *destroyed = response;
    CHECK(status == KMIP_STATUS_OK && error == NULL);
    CHECK(destroyed != NULL && destroyed->unique_identifier.text != NULL);
    pthread_mutex_lock(&state->lock);
    state->destroyed++;
    pthread_mutex_unlock(&state->lock);
}

/* A completion function may give the pool more to do. */
static void on_created(void *user, kmip_status status, const void *response,
                       const kmip_error *error)
{
    struct async_state *state = user;
    const kmip_create_response *created = response;
    CHECK(status == KMIP_STATUS_OK && error == NULL);
    if (created == NULL) {
        return;
    }
    /* A response the library lends has its size set. */
    CHECK(created->size == sizeof(kmip_create_response));
    pthread_mutex_lock(&state->lock);
    state->created++;
    pthread_mutex_unlock(&state->lock);
    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier = created->unique_identifier;
    OK(kmip_async_destroy(state->pool, &destroy, on_destroyed, state, &error));
}

static void on_retired(void *user, kmip_status status, const void *response,
                       const kmip_error *error)
{
    struct async_state *state = user;
    const kmip_destroy_response *destroyed = response;
    CHECK(status == KMIP_STATUS_OK && error == NULL);
    CHECK(destroyed != NULL && destroyed->size == sizeof(kmip_destroy_response));
    CHECK(destroyed != NULL && destroyed->unique_identifier.text != NULL);
    pthread_mutex_lock(&state->lock);
    state->retired++;
    pthread_mutex_unlock(&state->lock);
}

static void on_refused(void *user, kmip_status status, const void *response,
                       const kmip_error *error)
{
    struct async_state *state = user;
    CHECK(status == KMIP_STATUS_SERVER && response == NULL);
    CHECK(error != NULL && kmip_error_result_reason(error) != 0);
    pthread_mutex_lock(&state->lock);
    state->refused++;
    pthread_mutex_unlock(&state->lock);
}

static void on_located(void *user, kmip_status status, const void *response,
                       const kmip_error *error)
{
    (void)user;
    CHECK(status == KMIP_STATUS_OK && response != NULL && error == NULL);
}

/* The hook refused the batch: nothing was sent, and it can be sent again. */
static void on_nothing_sent(void *user, kmip_status status, const kmip_batch_results *results,
                     const kmip_error *error)
{
    CHECK(status == KMIP_STATUS_REFUSED && results == NULL);
    CHECK(kmip_error_nothing_was_sent(error));
    /* It has its requests again by now. */
    CHECK(kmip_batch_set_any_order(user, false, NULL) == KMIP_STATUS_OK);
}

static void on_batch(void *user, kmip_status status, const kmip_batch_results *results,
                     const kmip_error *error)
{
    struct async_state *state = user;
    CHECK(status == KMIP_STATUS_OK && error == NULL);
    CHECK(kmip_batch_results_count(results) == 2);
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    OK(kmip_batch_get_create(results, state->receipts[0], &created, &error));
    kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
    OK(kmip_batch_get_destroy(results, state->receipts[1], &destroyed, &error));
    CHECK(strcmp(created.unique_identifier.text, destroyed.unique_identifier.text) == 0);
    kmip_response_free(&created);
    kmip_response_free(&destroyed);
    pthread_mutex_lock(&state->lock);
    state->batches++;
    pthread_mutex_unlock(&state->lock);
}

/* What a completion that checks a request records. */
struct inside {
    const kmip_async_pool *pool;
    pthread_mutex_t lock;
    pthread_cond_t done;
    bool called;
    kmip_status validated;
    kmip_status previewed;
};

/* Checks and previews a request from the thread of the pool: that needs
 * no connection, so it neither waits for one nor is refused. */
static void check_inside(void *user, kmip_status status, const void *response,
                         const kmip_error *error)
{
    (void)status;
    (void)response;
    (void)error;
    struct inside *inside = user;
    kmip_get_request ask = KMIP_GET_REQUEST_INIT;
    ask.unique_identifier.text = "a-key";
    kmip_error *failure = NULL;
    char *message = NULL;
    kmip_status validated =
        kmip_async_request_validate(inside->pool, KMIP_OPERATION_GET, &ask, NULL, &failure);
    kmip_error_free(failure);
    failure = NULL;
    kmip_status previewed = kmip_async_request_preview(inside->pool, KMIP_OPERATION_GET, &ask,
                                                       NULL, &message, &failure);
    kmip_error_free(failure);
    kmip_string_free(message);
    pthread_mutex_lock(&inside->lock);
    inside->validated = validated;
    inside->previewed = previewed;
    inside->called = true;
    pthread_cond_signal(&inside->done);
    pthread_mutex_unlock(&inside->lock);
}

/* A pool of one connection checks a request from a completion function,
 * while that connection is the completion's. */
static void test_async_check_inside(void)
{
    kmip_options opts = options();
    kmip_async_pool *pool = NULL;
    OK(kmip_async_pool_new(&opts, 1, NULL, &pool, &error));
    if (pool == NULL) {
        return;
    }
    struct inside inside = {.pool = pool, .called = false};
    pthread_mutex_init(&inside.lock, NULL);
    pthread_cond_init(&inside.done, NULL);
    kmip_discover_versions_request request = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
    OK(kmip_async_send(pool, KMIP_OPERATION_DISCOVER_VERSIONS, &request, check_inside, &inside,
                       &error));
    pthread_mutex_lock(&inside.lock);
    while (!inside.called) {
        wait_for(&inside.done, &inside.lock);
    }
    pthread_mutex_unlock(&inside.lock);
    CHECK(inside.validated == KMIP_STATUS_OK);
    CHECK(inside.previewed == KMIP_STATUS_OK);
    kmip_async_pool_free(pool);
    pthread_cond_destroy(&inside.done);
    pthread_mutex_destroy(&inside.lock);
}

static void test_async(void)
{
    kmip_options opts = options();
    kmip_async_pool *pool = NULL;
    OK(kmip_async_pool_new(&opts, 3, NULL, &pool, &error));
    if (pool == NULL) {
        return;
    }
    CHECK(kmip_async_pool_version(pool) == KMIP_VERSION_2_1);
    CHECK(kmip_async_pool_size(pool) == 3);
    CHECK(kmip_async_pool_idle(pool) == 1);
    CHECK(kmip_async_pool_size(NULL) == 0 && kmip_async_pool_idle(NULL) == 0);
    CHECK(kmip_async_pool_in_use(pool) == 0 && kmip_async_pool_in_use(NULL) == 0);

    /* A request is checked and read before it goes through the pool, too. */
    kmip_get_request ask = KMIP_GET_REQUEST_INIT;
    ask.unique_identifier.text = "a-key";
    kmip_error *asked = NULL;
    char *message = NULL;
    CHECK(kmip_async_request_validate(pool, KMIP_OPERATION_GET, &ask, NULL, &asked) ==
          KMIP_STATUS_OK);
    CHECK(kmip_async_request_preview(pool, KMIP_OPERATION_GET, &ask, NULL, &message, &asked) ==
          KMIP_STATUS_OK);
    CHECK(message != NULL && strstr(message, "a-key") != NULL);
    kmip_string_free(message);
    ask.unique_identifier.kind = KMIP_ID_NAME;
    CHECK(kmip_async_request_validate(pool, KMIP_OPERATION_GET, &ask, NULL, &asked) ==
          KMIP_STATUS_INVALID_REQUEST);
    CHECK(kmip_error_is_not_in_version(asked));
    kmip_error_free(asked);
    CHECK(kmip_async_pool_idle(pool) == 1);
    struct async_state state = {.pool = pool};
    pthread_mutex_init(&state.lock, NULL);

    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
    create.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    create.attributes = attributes;
    for (int i = 0; i < ASYNC_KEYS; i++) {
        OK(kmip_async_create(pool, &create, on_created, &state, &error));
    }

    kmip_get_request missing = KMIP_GET_REQUEST_INIT;
    missing.unique_identifier.text = "no-such-object";
    OK(kmip_async_get(pool, &missing, on_refused, &state, &error));

    /* The payload as the server sent it, without waiting; a refusal is one. */
    OK(kmip_async_send_raw(pool, KMIP_OPERATION_CREATE, &create, NULL, on_raw_created, &state,
                           &error));
    OK(kmip_async_send_raw(pool, KMIP_OPERATION_GET, &missing, NULL, on_refused, &state,
                           &error));
    kmip_client *direct = NULL;
    OK(kmip_connect(&opts, &direct, &error));
    char *raw_id = direct != NULL ? create_key(direct, "abi-async-raw") : NULL;
    if (raw_id != NULL) {
        kmip_get_attributes_request attributes_of = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
        attributes_of.unique_identifier.text = raw_id;
        kmip_call keep = KMIP_CALL_INIT;
        keep.unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP;
        OK(kmip_async_send_raw(pool, KMIP_OPERATION_GET_ATTRIBUTES, &attributes_of, NULL,
                               on_raw_attributes, &state, &error));
        OK(kmip_async_send_raw(pool, KMIP_OPERATION_GET_ATTRIBUTES, &attributes_of, &keep,
                               on_raw_attributes, &state, &error));
    }
    kmip_error *raw_error = NULL;
    CHECK(kmip_async_send_raw(pool, KMIP_OPERATION_GET, &missing, NULL, NULL, &state,
                              &raw_error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(raw_error);

    /* Retiring without waiting: a Pre-Active key is destroyed; one that
     * does not exist is the server's refusal; no reason, nothing sent. */
    char *retire_id = direct != NULL ? create_key(direct, "abi-async-retire") : NULL;
    kmip_item *reason =
        kmip_item_revocation_reason(KMIP_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION, NULL);
    if (retire_id != NULL) {
        OK(kmip_async_retire(pool, &(kmip_id){.text = retire_id}, reason, 0, on_retired, &state,
                             &error));
    }
    OK(kmip_async_retire(pool, &(kmip_id){.text = "no-such-object"}, reason, KMIP_STATE_DEACTIVATED,
                         on_refused, &state, &error));
    kmip_error *retire_error = NULL;
    CHECK(kmip_async_retire(pool, &(kmip_id){.text = "no-such-object"}, NULL, 0, on_refused, &state,
                            &retire_error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(retire_error);
    /* The reason was read: it can go before the answers arrive. */
    kmip_item_free(reason);

    /* A value of KMIP 3.0 is refused in 2.1, and sent if the call says so. */
    kmip_locate_request newer = KMIP_LOCATE_REQUEST_INIT;
    kmip_attributes *of_3_0 = kmip_attributes_new();
    kmip_attributes_add_enumeration(of_3_0, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_KEM_768);
    newer.attributes = of_3_0;
    kmip_error *in_no_version = NULL;
    CHECK(kmip_async_request_validate(pool, KMIP_OPERATION_LOCATE, &newer, NULL, &in_no_version) ==
          KMIP_STATUS_INVALID_REQUEST);
    kmip_error_free(in_no_version);
    kmip_call as_given = KMIP_CALL_INIT;
    as_given.values_as_given = true;
    OK(kmip_async_send_with(pool, KMIP_OPERATION_LOCATE, &newer, &as_given, on_located, &state,
                            &error));
    kmip_attributes_free(of_3_0);

    /* A request the library cannot read fails here, and no function is called. */
    kmip_get_request wrong = KMIP_GET_REQUEST_INIT;
    wrong.unique_identifier.kind = 77;
    kmip_error *error = NULL;
    CHECK(kmip_async_get(pool, &wrong, on_refused, &state, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);

    /* A batch: create a key and destroy it, the second naming the first. */
    kmip_batch *batch = kmip_async_batch_new(pool);
    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier.kind = KMIP_ID_PLACEHOLDER;
    destroy.unique_identifier.number = KMIP_UNIQUE_IDENTIFIER_ID_PLACEHOLDER;
    CHECK(kmip_async_batch_send(pool, batch, on_batch, &state, NULL) ==
          KMIP_STATUS_INVALID_REQUEST);
    OK(kmip_batch_add_create(batch, &create, &state.receipts[0], &error));
    OK(kmip_batch_add_destroy(batch, &destroy, &state.receipts[1], &error));
    /* The requests of before are not for the hook. */
    while (kmip_async_pool_in_flight(pool) > 0) {
        nanosleep(&(struct timespec){0, 1000000}, NULL);
    }
    OK(kmip_async_pool_set_request_hook(pool, refuse_all, NULL, &error));
    OK(kmip_async_batch_send(pool, batch, on_nothing_sent, batch, &error));
    while (kmip_async_pool_in_flight(pool) > 0) {
        nanosleep(&(struct timespec){0, 1000000}, NULL);
    }
    OK(kmip_async_pool_set_request_hook(pool, NULL, NULL, &error));
    OK(kmip_async_batch_send(pool, batch, on_batch, &state, &error));
    CHECK(kmip_batch_set_any_order(batch, true, NULL) != KMIP_STATUS_OK);
    kmip_batch_free(batch);
    /* What was given was read: it can go before the answers arrive. */
    kmip_attributes_free(attributes);

    /* Freeing the pool waits for everything in flight. */
    kmip_async_pool_free(pool);
    CHECK(state.created == ASYNC_KEYS && state.destroyed == ASYNC_KEYS);
    CHECK(state.refused == 3 && state.batches == 1);
    CHECK(state.retired == (retire_id != NULL ? 1 : 0));
    free(retire_id);
    CHECK(state.raw == (raw_id != NULL ? 3 : 1));
    if (direct != NULL) {
        CHECK(state.raw_created[0] != 0);
        if (state.raw_created[0] != 0) {
            destroy_key(direct, state.raw_created);
        }
        if (raw_id != NULL) {
            destroy_key(direct, raw_id);
        }
    }
    free(raw_id);
    kmip_client_free(direct);
    pthread_mutex_destroy(&state.lock);
}

/* --- Changing an asynchronous pool, and a pool over a transport --------------- */

/* A Credential of user name and password. */
static kmip_item *password_of(const char *name)
{
    kmip_item *value = kmip_item_structure(KMIP_TAG_CREDENTIAL_VALUE);
    kmip_item_add(value, kmip_item_text(KMIP_TAG_USERNAME, name));
    kmip_item_add(value, kmip_item_text(KMIP_TAG_PASSWORD, "hunter2"));
    kmip_item *credential = kmip_item_structure(KMIP_TAG_CREDENTIAL);
    kmip_item_add(credential, kmip_item_enumeration(KMIP_TAG_CREDENTIAL_TYPE,
                                                    KMIP_CREDENTIAL_TYPE_USERNAME_AND_PASSWORD));
    kmip_item_add(credential, value);
    return credential;
}

/* How the requests given with it ended. */
struct outcomes {
    pthread_mutex_t lock;
    pthread_cond_t changed;
    int arrived;
    kmip_status last;
    bool nothing_was_sent;
    char sent[8192];
};

static void outcomes_start(struct outcomes *outcomes)
{
    memset(outcomes, 0, sizeof *outcomes);
    pthread_mutex_init(&outcomes->lock, NULL);
    pthread_cond_init(&outcomes->changed, NULL);
}

static void outcomes_end(struct outcomes *outcomes)
{
    pthread_cond_destroy(&outcomes->changed);
    pthread_mutex_destroy(&outcomes->lock);
}

static void on_outcome(void *user, kmip_status status, const void *response,
                       const kmip_error *error)
{
    struct outcomes *outcomes = user;
    CHECK((status == KMIP_STATUS_OK) == (response != NULL));
    pthread_mutex_lock(&outcomes->lock);
    outcomes->arrived++;
    outcomes->last = status;
    outcomes->nothing_was_sent = kmip_error_nothing_was_sent(error);
    /* What the echo server says it received. */
    const char *message = error != NULL ? kmip_error_result_message(error) : NULL;
    snprintf(outcomes->sent, sizeof outcomes->sent, "%s", message != NULL ? message : "");
    pthread_cond_signal(&outcomes->changed);
    pthread_mutex_unlock(&outcomes->lock);
}

/* Waits until `count` requests have ended; returns how the last did. */
static kmip_status outcome(struct outcomes *outcomes, int count)
{
    pthread_mutex_lock(&outcomes->lock);
    while (outcomes->arrived < count) {
        wait_for(&outcomes->changed, &outcomes->lock);
    }
    kmip_status last = outcomes->last;
    pthread_mutex_unlock(&outcomes->lock);
    return last;
}

/* A small request, with the limit of `call` (may be NULL). */
static void ask_versions(const kmip_async_pool *pool, const kmip_call *call,
                         struct outcomes *outcomes)
{
    kmip_discover_versions_request request = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
    OK(kmip_async_send_with(pool, KMIP_OPERATION_DISCOVER_VERSIONS, &request, call, on_outcome,
                            outcomes, &error));
}

/* Whether the pool says it would send `text`. */
static bool would_send(const kmip_async_pool *pool, const char *text)
{
    kmip_discover_versions_request request = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
    char *message = NULL;
    OK(kmip_async_request_preview(pool, KMIP_OPERATION_DISCOVER_VERSIONS, &request, NULL, &message,
                                  &error));
    bool found = message != NULL && strstr(message, text) != NULL;
    kmip_string_free(message);
    return found;
}

/* What a trace of a pool was told; read once its requests have ended. */
struct told {
    int requests;
    int responses;
    int with_eva;
};

static void on_told(void *user, const kmip_event *event)
{
    struct told *told = user;
    told->requests += event->kind == KMIP_EVENT_REQUEST;
    told->responses += event->kind == KMIP_EVENT_RESPONSE;
    told->with_eva += event->kind == KMIP_EVENT_REQUEST && strstr(event->message, "eva") != NULL;
}

/* A request hook of a pool: counts what it is asked, and says `reason`. */
struct judge {
    pthread_mutex_t lock;
    int asked;
    const char *reason;
};

static void on_judged(void *user, const uint8_t *message, size_t len, kmip_verdict *verdict)
{
    struct judge *judge = user;
    CHECK(message != NULL && len > 0);
    pthread_mutex_lock(&judge->lock);
    judge->asked++;
    pthread_mutex_unlock(&judge->lock);
    if (judge->reason != NULL) {
        OK(kmip_verdict_refuse(verdict, judge->reason, NULL));
    }
}

static struct judge *new_judge(const char *reason)
{
    struct judge *judge = calloc(1, sizeof *judge);
    CHECK(judge != NULL);
    pthread_mutex_init(&judge->lock, NULL);
    judge->reason = reason;
    return judge;
}

static void free_judge(struct judge *judge)
{
    pthread_mutex_destroy(&judge->lock);
    free(judge);
}

/* A request hook that adds an identifier, `user`, to the payload. */
static void on_filled(void *user, const uint8_t *message, size_t len, kmip_verdict *verdict)
{
    kmip_item *request = NULL;
    OK(kmip_item_decode(KMIP_ENCODING_TTLV, message, len, NULL, &request, &error));
    CHECK(kmip_item_add(kmip_item_find_mut(request, KMIP_TAG_REQUEST_PAYLOAD),
                        kmip_item_text(KMIP_TAG_UNIQUE_IDENTIFIER, user)));
    kmip_buffer filled = KMIP_BUFFER_INIT;
    OK(kmip_item_encode(request, KMIP_ENCODING_TTLV, NULL, &filled, &error));
    OK(kmip_verdict_fill(verdict, filled.data, filled.len, &error));
    kmip_buffer_free(&filled);
    kmip_item_free(request);
}

/* Each change of a pool is in the next request, over a connection that was
 * open and idle. */
static void test_async_pool_changes(void)
{
    struct outcomes outcomes;
    outcomes_start(&outcomes);
    kmip_options opts = options();
    kmip_async_pool *pool = NULL;
    OK(kmip_async_pool_new(&opts, 1, NULL, &pool, &error));
    struct told told = {0};
    OK(kmip_async_pool_set_trace(pool, on_told, &told, &error));
    CHECK(kmip_async_pool_idle(pool) == 1);
    /* What TLS agreed on is known before the first request. */
    char *tls = NULL, *suite = NULL, *group = NULL;
    CHECK(kmip_async_pool_copy_tls_details(pool, &tls, &suite, &group));
    CHECK(tls != NULL && strcmp(tls, "TLSv1.3") == 0);
    CHECK(suite != NULL && strncmp(suite, "TLS_", 4) == 0);
    CHECK(group != NULL);
    kmip_string_free(tls);
    kmip_string_free(suite);
    kmip_string_free(group);
    /* Only what is asked for, and nothing without a pool. */
    CHECK(kmip_async_pool_copy_tls_details(pool, NULL, NULL, NULL));
    CHECK(!kmip_async_pool_copy_tls_details(NULL, &tls, &suite, &group));
    CHECK(tls == NULL && suite == NULL && group == NULL);
    ask_versions(pool, NULL, &outcomes);
    CHECK(outcome(&outcomes, 1) == KMIP_STATUS_OK);
    CHECK(told.requests == 1 && told.responses == 1 && told.with_eva == 0);

    kmip_item *eva = password_of("eva");
    bool removed = true;
    OK(kmip_async_pool_remove_credential(pool, eva, &removed, &error));
    CHECK(!removed);
    OK(kmip_async_pool_add_credential(pool, eva, &error));
    CHECK(would_send(pool, "eva"));
    ask_versions(pool, NULL, &outcomes);
    CHECK(outcome(&outcomes, 2) == KMIP_STATUS_OK);
    CHECK(told.requests == 2 && told.with_eva == 1);
    OK(kmip_async_pool_remove_credential(pool, eva, &removed, &error));
    CHECK(removed);
    CHECK(!would_send(pool, "eva"));
    /* One of the options is in a pool from its first request, and in every
     * client a synchronous pool lends, one after another. */
    const kmip_item *given[] = {eva};
    kmip_options with = opts;
    with.credentials.items = given;
    with.credentials.count = 1;
    kmip_async_pool *knows = NULL;
    OK(kmip_async_pool_new(&with, 1, NULL, &knows, &error));
    CHECK(would_send(knows, "eva"));
    kmip_async_pool_free(knows);
    /* Read before the version is agreed, and stopped by the same item. */
    kmip_item *salted = salted_password();
    given[0] = salted;
    kmip_options newest = with;
    newest.port = (uint16_t)atoi(env("KMIP_TEST_HTTPS_PORT"));
    newest.https_path = "/kmip";
    newest.encoding = KMIP_ENCODING_JSON;
    OK(kmip_async_pool_new(&newest, 1, NULL, &knows, &error));
    CHECK(would_send(knows, "SaltedPassword"));
    OK(kmip_async_pool_remove_credential(knows, salted, &removed, &error));
    CHECK(removed);
    CHECK(!would_send(knows, "SaltedPassword"));
    kmip_async_pool_free(knows);
    kmip_item_free(salted);
    given[0] = eva;
    kmip_pool *lends = NULL;
    OK(kmip_pool_new(&with, 2, &lends, &error));
    for (int i = 0; i < 2; i++) {
        kmip_client *lent = NULL;
        OK(kmip_pool_acquire(lends, &lent, &error));
        OK(kmip_client_remove_credential(lent, eva, &removed, &error));
        CHECK(removed);
        kmip_client_free(lent);
    }
    kmip_pool_free(lends);
    /* What is not a credential is refused before anything is opened. */
    kmip_item *other = kmip_item_text(KMIP_TAG_USERNAME, "eva");
    given[0] = other;
    kmip_error *not_one = NULL;
    CHECK(kmip_pool_new(&with, 2, &lends, &not_one) == KMIP_STATUS_INVALID_ARGUMENT);
    /* With the tag it has and the one it should have, as values. */
    const kmip_error_values *wrong = kmip_error_get_values(not_one);
    CHECK(wrong != NULL && wrong->expected_tag == KMIP_TAG_CREDENTIAL);
    CHECK(wrong != NULL && wrong->tag == KMIP_TAG_USERNAME);
    kmip_error_free(not_one);
    given[0] = NULL;
    REFUSED(kmip_pool_new(&with, 2, &lends, &error));
    kmip_item_free(other);
    /* A list that counts one and points to none is not an empty list. */
    with.credentials.items = NULL;
    REFUSED(kmip_pool_new(&with, 2, &lends, &error));

    /* No function: nobody is told. */
    OK(kmip_async_pool_set_trace(pool, NULL, NULL, &error));
    ask_versions(pool, NULL, &outcomes);
    CHECK(outcome(&outcomes, 3) == KMIP_STATUS_OK);
    CHECK(told.requests == 2);

    kmip_vendor vendor = KMIP_VENDOR_INIT;
    vendor.product = "Cosmian KMS";
    OK(kmip_async_pool_add_vendor(pool, &vendor, &error));
    kmip_settings settings = KMIP_SETTINGS_INIT;
    settings.unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP;
    OK(kmip_async_pool_set_settings(pool, &settings, &error));
    settings.unreadable_attributes = 0;
    OK(kmip_async_pool_settings(pool, &settings, &error));
    CHECK(settings.unreadable_attributes == KMIP_UNREADABLE_ATTRIBUTES_KEEP);

    /* What is wrong is refused, and changes nothing. */
    REFUSED(kmip_async_pool_add_credential(pool, NULL, &error));
    REFUSED(kmip_async_pool_add_credential(NULL, eva, &error));
    REFUSED(kmip_async_pool_remove_credential(NULL, eva, NULL, &error));
    REFUSED(kmip_async_pool_add_vendor(pool, NULL, &error));
    settings.unreadable_attributes = 7;
    REFUSED(kmip_async_pool_set_settings(pool, &settings, &error));
    REFUSED(kmip_async_pool_set_settings(pool, NULL, &error));
    REFUSED(kmip_async_pool_settings(NULL, &settings, &error));
    REFUSED(kmip_async_pool_set_trace(NULL, on_told, &told, &error));
    kmip_item_free(eva);
    kmip_async_pool_free(pool);
    CHECK(told.requests == 2);

    /* The settings change how JSON is written over the open connection. */
    opts.port = (uint16_t)atoi(env("KMIP_TEST_ECHO_PORT"));
    opts.encoding = KMIP_ENCODING_JSON;
    opts.version = KMIP_VERSION_2_1;
    pool = NULL;
    OK(kmip_async_pool_new(&opts, 1, NULL, &pool, &error));
    ask_versions(pool, NULL, &outcomes);
    CHECK(outcome(&outcomes, 4) == KMIP_STATUS_SERVER);
    CHECK(strstr(outcomes.sent, "DiscoverVersions") != NULL);
    settings = (kmip_settings)KMIP_SETTINGS_INIT;
    settings.enumeration_names = KMIP_ENUMERATION_NAMES_HEXADECIMAL;
    OK(kmip_async_pool_set_settings(pool, &settings, &error));
    ask_versions(pool, NULL, &outcomes);
    CHECK(outcome(&outcomes, 5) == KMIP_STATUS_SERVER);
    CHECK(outcomes.sent[0] != 0 && strstr(outcomes.sent, "DiscoverVersions") == NULL);
    kmip_async_pool_free(pool);
    outcomes_end(&outcomes);
}

/* A pool, and the hook its threads set again and again. */
struct shared_pool {
    const kmip_async_pool *pool;
    struct judge *judge;
};

static void *change_and_ask(void *argument)
{
    const struct shared_pool *shared = argument;
    const kmip_async_pool *pool = shared->pool;
    struct outcomes outcomes;
    outcomes_start(&outcomes);
    kmip_item *credential = password_of("eva");
    kmip_settings settings = KMIP_SETTINGS_INIT;
    settings.mask_names = KMIP_MASK_NAMES_NUMBER;
    for (int i = 0; i < 20; i++) {
        bool removed = false;
        OK(kmip_async_pool_add_credential(pool, credential, &error));
        OK(kmip_async_pool_set_settings(pool, &settings, &error));
        OK(kmip_async_pool_set_trace(pool, NULL, NULL, &error));
        OK(kmip_async_pool_set_request_hook(pool, on_judged, shared->judge, &error));
        ask_versions(pool, NULL, &outcomes);
        /* Equal credentials go together: another thread may have removed it. */
        OK(kmip_async_pool_remove_credential(pool, credential, &removed, &error));
    }
    CHECK(outcome(&outcomes, 20) == KMIP_STATUS_OK);
    kmip_item_free(credential);
    outcomes_end(&outcomes);
    return NULL;
}

static void test_async_pool_changed_by_threads(void)
{
    kmip_options opts = options();
    kmip_async_pool *pool = NULL;
    OK(kmip_async_pool_new(&opts, 2, NULL, &pool, &error));
    struct shared_pool shared = {pool, new_judge(NULL)};
    pthread_t threads[4];
    for (int i = 0; i < 4; i++) {
        pthread_create(&threads[i], NULL, change_and_ask, &shared);
    }
    for (int i = 0; i < 4; i++) {
        pthread_join(threads[i], NULL);
    }
    /* Not one request went unjudged while the hook was replaced. */
    CHECK(shared.judge->asked == 80);
    CHECK(!would_send(pool, "eva"));
    kmip_async_pool_free(pool);
    free_judge(shared.judge);
}

enum answers { AT_ONCE, LATER, FAILING, NOT_READY, HELD };

/* A transport of the test, over a handler in memory. */
struct tunnel {
    pthread_mutex_t lock;
    pthread_cond_t changed;
    enum answers how;
    uint32_t encoding;
    int asked;
    int closed;
    bool eva;
    int64_t limit;
    int details;
    /* The reply of HELD, and the response that goes in it. */
    kmip_async_reply *reply;
    kmip_buffer response;
    pthread_t thread;
};

static void tunnel_start(struct tunnel *tunnel, enum answers how)
{
    memset(tunnel, 0, sizeof *tunnel);
    pthread_mutex_init(&tunnel->lock, NULL);
    pthread_cond_init(&tunnel->changed, NULL);
    tunnel->how = how;
}

static void tunnel_end(struct tunnel *tunnel)
{
    pthread_cond_destroy(&tunnel->changed);
    pthread_mutex_destroy(&tunnel->lock);
}

/* Gives the answer kept, from whichever thread calls it. */
static void answer_kept(struct tunnel *tunnel)
{
    /* Taken first: once it is answered, the next exchange writes them. */
    kmip_async_reply *reply = tunnel->reply;
    kmip_buffer response = tunnel->response;
    tunnel->reply = NULL;
    tunnel->response = (kmip_buffer)KMIP_BUFFER_INIT;
    kmip_async_reply_set(reply, response.data, response.len);
    kmip_buffer_free(&response);
}

static void *answer_later(void *argument)
{
    pause_ms(20);
    answer_kept(argument);
    return NULL;
}

static void tunnel_exchange(void *user, const uint8_t *request, size_t len,
                            kmip_async_reply *reply)
{
    struct tunnel *tunnel = user;
    struct received received = {0};
    kmip_handler handler = handler_for(&received);
    kmip_buffer ttlv = rewritten(tunnel->encoding, request, len, KMIP_ENCODING_TTLV);
    kmip_bytes message = {ttlv.data, ttlv.len};
    uint32_t role = 0;
    kmip_buffer answer = KMIP_BUFFER_INIT;
    OK(kmip_respond(&handler, message, NULL, &answer, &role, &error));
    tunnel->response = rewritten(KMIP_ENCODING_TTLV, answer.data, answer.len, tunnel->encoding);
    kmip_buffer_free(&answer);
    kmip_buffer_free(&ttlv);
    bool eva = false;
    for (size_t i = 0; i + 3 <= len; i++) {
        eva = eva || memcmp(request + i, "eva", 3) == 0;
    }
    tunnel->reply = reply;
    switch (tunnel->how) {
    case AT_ONCE:
        answer_kept(tunnel);
        break;
    case LATER:
        pthread_create(&tunnel->thread, NULL, answer_later, tunnel);
        break;
    case NOT_READY:
        kmip_async_reply_fail_unsent(reply, "no ticket yet");
        kmip_buffer_free(&tunnel->response);
        break;
    case FAILING:
        kmip_async_reply_fail(reply, "the tunnel is down");
        kmip_buffer_free(&tunnel->response);
        break;
    case HELD:
        break;
    }
    pthread_mutex_lock(&tunnel->lock);
    tunnel->asked++;
    tunnel->eva = eva;
    pthread_cond_signal(&tunnel->changed);
    pthread_mutex_unlock(&tunnel->lock);
}

static void tunnel_close(void *user)
{
    struct tunnel *tunnel = user;
    pthread_mutex_lock(&tunnel->lock);
    tunnel->closed++;
    pthread_mutex_unlock(&tunnel->lock);
}

static void wait_asked(struct tunnel *tunnel, int asked)
{
    pthread_mutex_lock(&tunnel->lock);
    while (tunnel->asked < asked) {
        wait_for(&tunnel->changed, &tunnel->lock);
    }
    pthread_mutex_unlock(&tunnel->lock);
}

static void tunnel_limit(void *user, int64_t timeout_ms)
{
    struct tunnel *tunnel = user;
    pthread_mutex_lock(&tunnel->lock);
    tunnel->limit = timeout_ms;
    pthread_mutex_unlock(&tunnel->lock);
}

/* Another version each time it is asked. */
static void tunnel_tls(void *user, kmip_tls_details *details)
{
    struct tunnel *tunnel = user;
    pthread_mutex_lock(&tunnel->lock);
    const bool first = tunnel->details++ == 0;
    pthread_mutex_unlock(&tunnel->lock);
    kmip_tls_details_set(details, first ? "TLSv1.2" : "TLSv1.3", NULL, NULL);
}

static kmip_async_transport tunnel_transport(struct tunnel *tunnel)
{
    kmip_async_transport transport = KMIP_ASYNC_TRANSPORT_INIT;
    transport.user = tunnel;
    transport.exchange = tunnel_exchange;
    transport.close = tunnel_close;
    return transport;
}

static kmip_async_pool *pool_over(struct tunnel *tunnel, uint32_t version)
{
    kmip_async_transport transport = tunnel_transport(tunnel);
    kmip_async_pool *pool = NULL;
    OK(kmip_async_pool_over(&transport, version, &pool, &error));
    return pool;
}

/* The hook of a pool is set, replaced and taken away; the old one and its
 * user are free once the requests sent before have ended. */
static void test_async_pool_request_hook(void)
{
    struct outcomes outcomes;
    struct tunnel tunnel;
    outcomes_start(&outcomes);
    tunnel_start(&tunnel, HELD);
    kmip_async_pool *pool = pool_over(&tunnel, KMIP_VERSION_2_1);
    struct judge *first = new_judge(NULL);
    OK(kmip_async_pool_set_request_hook(pool, on_judged, first, &error));
    ask_versions(pool, NULL, &outcomes);
    wait_asked(&tunnel, 1);
    CHECK(first->asked == 1);
    /* Replaced while its request is in flight. */
    struct judge *second = new_judge("this program never asks");
    OK(kmip_async_pool_set_request_hook(pool, on_judged, second, &error));
    ask_versions(pool, NULL, &outcomes);
    answer_kept(&tunnel);
    CHECK(outcome(&outcomes, 2) == KMIP_STATUS_REFUSED);
    while (kmip_async_pool_in_flight(pool) != 0) {
        pause_ms(1);
    }
    CHECK(first->asked == 1);
    free_judge(first);
    CHECK(tunnel.asked == 1 && second->asked == 1);

    /* Checking a request asks it too, on this thread. */
    kmip_discover_versions_request request = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
    CHECK(kmip_async_request_validate(pool, KMIP_OPERATION_DISCOVER_VERSIONS, &request, NULL,
                                      NULL) == KMIP_STATUS_REFUSED);
    CHECK(second->asked == 2);

    tunnel.how = AT_ONCE;
    OK(kmip_async_pool_set_request_hook(pool, on_filled, "eva", &error));
    free_judge(second);
    ask_versions(pool, NULL, &outcomes);
    outcome(&outcomes, 3);
    CHECK(tunnel.asked == 2 && tunnel.eva);
    OK(kmip_async_pool_set_request_hook(pool, NULL, NULL, &error));
    ask_versions(pool, NULL, &outcomes);
    CHECK(outcome(&outcomes, 4) == KMIP_STATUS_OK);
    CHECK(tunnel.asked == 3 && !tunnel.eva);
    REFUSED(kmip_async_pool_set_request_hook(NULL, NULL, NULL, &error));
    kmip_async_pool_free(pool);
    tunnel_end(&tunnel);
    outcomes_end(&outcomes);
}

/* A request that the server does not answer is cancelled by its `user`, and
 * so is one that waits for the connection, of which nothing was sent. */
static void test_async_cancel(void)
{
    struct outcomes under_way, waiting, other;
    struct tunnel tunnel;
    outcomes_start(&under_way);
    outcomes_start(&waiting);
    outcomes_start(&other);
    tunnel_start(&tunnel, HELD);
    kmip_async_pool *pool = pool_over(&tunnel, KMIP_VERSION_2_1);
    CHECK(kmip_async_pool_cancel(pool, &under_way) == 0);
    CHECK(kmip_async_pool_cancel(NULL, &under_way) == 0);
    ask_versions(pool, NULL, &under_way);
    wait_asked(&tunnel, 1);
    ask_versions(pool, NULL, &waiting);
    ask_versions(pool, NULL, &other);
    CHECK(kmip_async_pool_in_flight(pool) == 3);

    CHECK(kmip_async_pool_cancel(pool, &waiting) == 1);
    CHECK(outcome(&waiting, 1) == KMIP_STATUS_CANCELLED);
    CHECK(waiting.nothing_was_sent);
    CHECK(tunnel.closed == 0);

    CHECK(kmip_async_pool_cancel(pool, &under_way) == 1);
    CHECK(outcome(&under_way, 1) == KMIP_STATUS_CANCELLED);
    CHECK(!under_way.nothing_was_sent);
    CHECK(tunnel.closed == 1);
    /* Its transport is gone, and the one that nobody cancelled says so. */
    CHECK(outcome(&other, 1) == KMIP_STATUS_CONNECTION);

    /* Its answer comes late, and is dropped. */
    answer_kept(&tunnel);
    kmip_async_pool_free(pool);
    CHECK(under_way.arrived == 1 && waiting.arrived == 1);
    tunnel_end(&tunnel);
    outcomes_end(&other);
    outcomes_end(&waiting);
    outcomes_end(&under_way);
}

/* What kmip_async_pool_acquire gave. */
struct taken {
    pthread_mutex_t lock;
    pthread_cond_t done;
    int arrived;
    kmip_status status;
    bool nothing_was_sent;
    kmip_async_client *client;
};

static void on_taken(void *user, kmip_status status, kmip_async_client *client,
                     const kmip_error *error)
{
    struct taken *taken = user;
    pthread_mutex_lock(&taken->lock);
    taken->arrived++;
    taken->status = status;
    taken->client = client;
    taken->nothing_was_sent = error != NULL && kmip_error_nothing_was_sent(error);
    pthread_cond_signal(&taken->done);
    pthread_mutex_unlock(&taken->lock);
}

static void taken_wait(struct taken *taken, int arrived)
{
    pthread_mutex_lock(&taken->lock);
    while (taken->arrived < arrived) {
        wait_for(&taken->done, &taken->lock);
    }
    pthread_mutex_unlock(&taken->lock);
}

static kmip_async_client *take(const kmip_async_pool *pool, struct taken *taken)
{
    int before = taken->arrived;
    OK(kmip_async_pool_acquire(pool, on_taken, taken, &error));
    taken_wait(taken, before + 1);
    CHECK(taken->status == KMIP_STATUS_OK && taken->client != NULL);
    return taken->client;
}

/* Until every connection is back: the last call of a client gives it back
 * before its function is called, but the client may be freed after. */
static void wait_back(const kmip_async_pool *pool)
{
    while (kmip_async_pool_in_use(pool) != 0) {
        pause_ms(1);
    }
}

static void free_inside(void *user, kmip_status status, const void *response,
                        const kmip_error *error)
{
    (void)response;
    struct taken *taken = user;
    kmip_async_client_free(taken->client);
    on_taken(taken, status, NULL, error);
}

/* A client kept from an asynchronous pool: several calls over one connection,
 * given back at the end. */
static void test_async_client(void)
{
    struct taken taken = {.arrived = 0}, waiting = {.arrived = 0};
    pthread_mutex_init(&taken.lock, NULL);
    pthread_cond_init(&taken.done, NULL);
    pthread_mutex_init(&waiting.lock, NULL);
    pthread_cond_init(&waiting.done, NULL);
    struct outcomes first, second;
    outcomes_start(&first);
    outcomes_start(&second);
    struct tunnel tunnel;
    tunnel_start(&tunnel, HELD);
    kmip_async_pool *pool = pool_over(&tunnel, KMIP_VERSION_2_1);
    kmip_async_client *client = take(pool, &taken);
    const kmip_async_pool *kept = kmip_async_client_pool(client);
    CHECK(kmip_async_pool_in_use(pool) == 1 && kmip_async_pool_idle(pool) == 0);
    CHECK(kmip_async_pool_size(kept) == 1 && kmip_async_pool_idle(kept) == 1);
    CHECK(kmip_async_pool_version(kept) == KMIP_VERSION_2_1);

    /* Its only connection is taken; and its pool is not freed. */
    REFUSED(kmip_async_pool_acquire(kept, on_taken, &waiting, &error));
    REFUSED(kmip_async_pool_acquire(pool, NULL, NULL, &error));
    REFUSED(kmip_async_pool_acquire(NULL, on_taken, &waiting, &error));
    kmip_async_pool_free((kmip_async_pool *)kept);
    CHECK(kmip_async_client_pool(NULL) == NULL);
    kmip_async_client_free(NULL);

    /* Two calls at once go one after the other. */
    ask_versions(kept, NULL, &first);
    wait_asked(&tunnel, 1);
    ask_versions(kept, NULL, &second);
    pause_ms(20);
    CHECK(tunnel.asked == 1 && kmip_async_pool_in_use(kept) == 1);
    /* Another waits for the connection, and is cancelled. */
    OK(kmip_async_pool_acquire(pool, on_taken, &waiting, &error));
    CHECK(kmip_async_pool_in_flight(pool) == 3);
    CHECK(kmip_async_pool_cancel(pool, &waiting) == 1);
    taken_wait(&waiting, 1);
    CHECK(waiting.status == KMIP_STATUS_CANCELLED && waiting.client == NULL);
    CHECK(waiting.nothing_was_sent);
    answer_kept(&tunnel);
    CHECK(outcome(&first, 1) == KMIP_STATUS_OK);
    wait_asked(&tunnel, 2);

    /* Given back with a call under way: it ends, and then the pool has it. */
    kmip_item *eva = password_of("eva");
    OK(kmip_async_pool_add_credential(kept, eva, &error));
    kmip_item_free(eva);
    ask_versions(kept, NULL, &first);
    kmip_async_client_free(client);
    CHECK(kmip_async_pool_in_use(pool) == 1);
    answer_kept(&tunnel);
    wait_asked(&tunnel, 3);
    CHECK(tunnel.eva);
    answer_kept(&tunnel);
    CHECK(outcome(&second, 1) == KMIP_STATUS_OK && outcome(&first, 2) == KMIP_STATUS_OK);
    wait_back(pool);
    CHECK(kmip_async_pool_idle(pool) == 1);
    tunnel.how = AT_ONCE;
    ask_versions(pool, NULL, &first);
    CHECK(outcome(&first, 3) == KMIP_STATUS_OK && !tunnel.eva);
    kmip_async_pool_free(pool);
    CHECK(tunnel.closed == 1);
    tunnel_end(&tunnel);

    /* A cancel of a client that is on its way: the function is called once,
     * with the client or without it, and nothing is lost. */
    kmip_options opts = options();
    OK(kmip_async_pool_new(&opts, 2, NULL, &pool, &error));
    for (int i = 0; i < 200; i++) {
        OK(kmip_async_pool_acquire(pool, on_taken, &waiting, &error));
        if (i % 2 == 0) {
            pause_ms(i % 10 == 0 ? 1 : 0);
        }
        kmip_async_pool_cancel(pool, &waiting);
        taken_wait(&waiting, i + 2);
        CHECK((waiting.status == KMIP_STATUS_OK) == (waiting.client != NULL));
        kmip_async_client_free(waiting.client);
    }
    wait_back(pool);
    CHECK(kmip_async_pool_idle(pool) >= 1);

    /* Closing the pool closes its clients: their calls fail, and the last of
     * them, which frees it on the thread of the pool, ends that thread. */
    client = take(pool, &taken);
    kmip_async_client *other = take(pool, &taken);
    /* It waits for a connection, which only this thread can give back. */
    ask_versions(pool, NULL, &second);
    kmip_async_pool_free(pool);
    CHECK(outcome(&second, 2) == KMIP_STATUS_CONFIGURATION);
    kept = kmip_async_client_pool(client);
    ask_versions(kept, NULL, &first);
    CHECK(outcome(&first, 4) == KMIP_STATUS_CONFIGURATION);
    kmip_async_client_free(client);
    taken.client = other;
    kmip_discover_versions_request request = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
    int before = taken.arrived;
    OK(kmip_async_send(kmip_async_client_pool(other), KMIP_OPERATION_DISCOVER_VERSIONS, &request,
                       free_inside, &taken, &error));
    taken_wait(&taken, before + 1);
    CHECK(taken.status == KMIP_STATUS_CONFIGURATION);

    outcomes_end(&second);
    outcomes_end(&first);
    pthread_cond_destroy(&waiting.done);
    pthread_mutex_destroy(&waiting.lock);
    pthread_cond_destroy(&taken.done);
    pthread_mutex_destroy(&taken.lock);
}

/* One item of a response of KMIP 2.1 that went well, with no identifier. It
 * takes the payload. */
static kmip_item *went_well(uint32_t operation, kmip_item *payload)
{
    kmip_item *one = kmip_item_structure(KMIP_TAG_BATCH_ITEM);
    kmip_item_add(one, kmip_item_enumeration(KMIP_TAG_OPERATION, operation));
    kmip_item_add(one, kmip_item_enumeration(KMIP_TAG_RESULT_STATUS, KMIP_RESULT_STATUS_SUCCESS));
    kmip_item_add(one, payload);
    return one;
}

/* The message of a response of KMIP 2.1 with these items, which it takes. */
static kmip_buffer response_of(kmip_item *const *items, int count)
{
    kmip_item *version = kmip_item_structure(KMIP_TAG_PROTOCOL_VERSION);
    kmip_item_add(version, kmip_item_integer(KMIP_TAG_PROTOCOL_VERSION_MAJOR, 2));
    kmip_item_add(version, kmip_item_integer(KMIP_TAG_PROTOCOL_VERSION_MINOR, 1));
    kmip_item *header = kmip_item_structure(KMIP_TAG_RESPONSE_HEADER);
    kmip_item_add(header, version);
    kmip_item_add(header, kmip_item_date_time(KMIP_TAG_TIME_STAMP, 1000000000));
    kmip_item_add(header, kmip_item_integer(KMIP_TAG_BATCH_COUNT, count));
    kmip_item *message = kmip_item_structure(KMIP_TAG_RESPONSE_MESSAGE);
    kmip_item_add(message, header);
    for (int i = 0; i < count; i++) {
        kmip_item_add(message, items[i]);
    }
    kmip_buffer response = KMIP_BUFFER_INIT;
    OK(kmip_item_encode(message, 0, NULL, &response, &error));
    kmip_item_free(message);
    return response;
}

/* A program that cancels its request while a transport carries it, or while
 * its hook is asked, and what the transport was given. */
struct canceller {
    kmip_async_pool *pool;
    struct outcomes *of;
    int asked;
    /* How many requests its hook was asked about, and which cancels: the
     * first, or none. */
    int judged;
    bool hook_cancels;
    int closed;
};

static void count_cancelled_close(void *user)
{
    struct canceller *canceller = user;
    canceller->closed++;
}

static void cancel_and_answer(void *user, const uint8_t *request, size_t len,
                              kmip_async_reply *reply)
{
    struct canceller *canceller = user;
    (void)request;
    (void)len;
    canceller->asked++;
    if (!canceller->hook_cancels) {
        CHECK(kmip_async_pool_cancel(canceller->pool, canceller->of) == 1);
    }
    kmip_item *payload = kmip_item_structure(KMIP_TAG_RESPONSE_PAYLOAD);
    kmip_item_add(payload, kmip_item_text(KMIP_TAG_UNIQUE_IDENTIFIER, "k"));
    kmip_item *revoked = went_well(KMIP_OPERATION_REVOKE, payload);
    kmip_buffer response = response_of(&revoked, 1);
    kmip_async_reply_set(reply, response.data, response.len);
    kmip_buffer_free(&response);
}

static void cancel_when_asked(void *user, const uint8_t *message, size_t len,
                              kmip_verdict *verdict)
{
    struct canceller *canceller = user;
    (void)message;
    (void)len;
    canceller->judged++;
    if (canceller->hook_cancels) {
        CHECK(kmip_async_pool_cancel(canceller->pool, canceller->of) == 1);
    }
    if (canceller->hook_cancels || canceller->judged > 1) {
        OK(kmip_verdict_refuse(verdict, "not this one", &error));
    }
}

/* Once it is cancelled, no other request of a retirement leaves, though the
 * answer to the first is there at once; nor one its hook cancelled. It ends as
 * cancelled, whatever its hook says, nobody is told of a request that did not
 * leave, and the transport, which had nothing under way, is not closed. */
static void test_async_cancel_between_requests(void)
{
    for (int hooked = 0; hooked < 2; hooked++) {
        struct outcomes outcomes;
        outcomes_start(&outcomes);
        struct canceller canceller = {.of = &outcomes, .hook_cancels = hooked != 0};
        struct told told = {0};
        kmip_async_transport transport = KMIP_ASYNC_TRANSPORT_INIT;
        transport.user = &canceller;
        transport.exchange = cancel_and_answer;
        transport.close = count_cancelled_close;
        OK(kmip_async_pool_over(&transport, KMIP_VERSION_2_1, &canceller.pool, &error));
        OK(kmip_async_pool_set_request_hook(canceller.pool, cancel_when_asked, &canceller,
                                            &error));
        OK(kmip_async_pool_set_trace(canceller.pool, on_told, &told, &error));
        kmip_item *reason = kmip_item_revocation_reason(
            KMIP_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION, NULL);
        OK(kmip_async_retire(canceller.pool, &(kmip_id){.text = "k"}, reason, KMIP_STATE_ACTIVE,
                             on_outcome, &outcomes, &error));
        kmip_item_free(reason);
        CHECK(outcome(&outcomes, 1) == KMIP_STATUS_CANCELLED);
        CHECK(outcomes.nothing_was_sent == (hooked != 0));
        CHECK(canceller.closed == 0 && kmip_async_pool_idle(canceller.pool) == 1);
        kmip_async_pool_free(canceller.pool);
        CHECK(canceller.asked == (hooked ? 0 : 1) && canceller.judged == 1);
        CHECK(told.requests == canceller.asked && told.responses == canceller.asked);
        CHECK(canceller.closed == 1);
        outcomes_end(&outcomes);
    }
}

/* `test_answer_too_large`, without waiting. */
static void answer_too_much_async(void *user, const uint8_t *request, size_t len,
                                  kmip_async_reply *reply)
{
    (void)user;
    (void)request;
    (void)len;
    kmip_async_reply_set(reply, one_byte, TOO_MANY);
}

static void test_async_answer_too_large(void)
{
    struct outcomes outcomes;
    outcomes_start(&outcomes);
    kmip_async_transport transport = KMIP_ASYNC_TRANSPORT_INIT;
    transport.exchange = answer_too_much_async;
    kmip_async_pool *pool = NULL;
    OK(kmip_async_pool_over(&transport, KMIP_VERSION_2_1, &pool, &error));
    for (int call = 1; call <= 2; call++) {
        ask_versions(pool, NULL, &outcomes);
        CHECK(outcome(&outcomes, call) == KMIP_STATUS_INVALID_RESPONSE);
    }
    kmip_async_pool_free(pool);
    outcomes_end(&outcomes);
}

static void common_async_pool_closed_at_once(void)
{
    CHECK(kmip_async_pool_is_closed(NULL));
    kmip_async_pool_close_now(NULL);
    for (int waits = 0; waits < 2; waits++) {
        struct outcomes first, second, late;
        struct tunnel tunnel;
        outcomes_start(&first);
        outcomes_start(&second);
        outcomes_start(&late);
        tunnel_start(&tunnel, HELD);
        kmip_async_pool *pool = pool_over(&tunnel, KMIP_VERSION_2_1);
        CHECK(!kmip_async_pool_is_closed(pool));
        ask_versions(pool, NULL, &first);
        wait_asked(&tunnel, 1);
        ask_versions(pool, NULL, &second);
        if (!waits) {
            kmip_async_pool_close_now(pool);
            CHECK(kmip_async_pool_is_closed(pool));
            CHECK(outcome(&second, 1) == KMIP_STATUS_CONFIGURATION && second.nothing_was_sent);
            ask_versions(pool, NULL, &late);
            CHECK(outcome(&late, 1) == KMIP_STATUS_CONFIGURATION && first.arrived == 0);
            answer_kept(&tunnel);
        } else {
            /* The next is answered at once: to close it is to free it. */
            tunnel.how = AT_ONCE;
            pthread_create(&tunnel.thread, NULL, answer_later, &tunnel);
        }
        kmip_async_pool_free(pool);
        if (waits) {
            pthread_join(tunnel.thread, NULL);
            CHECK(outcome(&second, 1) == KMIP_STATUS_OK);
        }
        CHECK(outcome(&first, 1) == KMIP_STATUS_OK);
        CHECK(tunnel.asked == 1 + waits && tunnel.closed == 1);
        tunnel_end(&tunnel);
        outcomes_end(&late);
        outcomes_end(&second);
        outcomes_end(&first);
    }

    struct taken taken = {.arrived = 0};
    pthread_mutex_init(&taken.lock, NULL);
    pthread_cond_init(&taken.done, NULL);
    struct outcomes late;
    outcomes_start(&late);
    struct tunnel tunnel;
    tunnel_start(&tunnel, HELD);
    kmip_async_pool *pool = pool_over(&tunnel, KMIP_VERSION_2_1);
    kmip_async_client *client = take(pool, &taken);
    kmip_async_pool_close_now(pool);
    ask_versions(kmip_async_client_pool(client), NULL, &late);
    CHECK(outcome(&late, 1) == KMIP_STATUS_CONFIGURATION && tunnel.asked == 0);
    kmip_async_client_free(client);
    kmip_async_pool_free(pool);
    tunnel_end(&tunnel);
    outcomes_end(&late);
    pthread_cond_destroy(&taken.done);
    pthread_mutex_destroy(&taken.lock);
}

static void *cancel_later(void *opening)
{
    pause_ms(200);
    kmip_async_opening_cancel(opening);
    return NULL;
}

/* What a request hook closes, and what it waits for before it answers. */
struct closing_hook {
    kmip_async_pool *closes;
    pthread_barrier_t *asked, *told;
};

static void on_closing(void *user, const uint8_t *message, size_t len, kmip_verdict *verdict)
{
    const struct closing_hook *hook = user;
    (void)message, (void)len, (void)verdict;
    kmip_async_pool_close_now(hook->closes);
    if (hook->asked != NULL) {
        pthread_barrier_wait(hook->asked);
        pthread_barrier_wait(hook->told);
    }
}

static void *check_a_request(void *pool)
{
    kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
    kmip_error *why = NULL;
    CHECK(kmip_async_request_validate(pool, KMIP_OPERATION_QUERY, &query, NULL, &why) == KMIP_STATUS_OK);
    kmip_error_free(why);
    return NULL;
}

static void common_async_pool_closed_by_its_hook(void)
{
    pthread_barrier_t asked, told;
    pthread_barrier_init(&asked, NULL, 2);
    pthread_barrier_init(&told, NULL, 2);
    for (int waits = 0; waits < 2; waits++) {
        struct tunnel tunnel;
        tunnel_start(&tunnel, AT_ONCE);
        kmip_async_pool *pool = pool_over(&tunnel, KMIP_VERSION_2_1);
        struct closing_hook hook = {waits ? NULL : pool, waits ? &asked : NULL, &told};
        OK(kmip_async_pool_set_request_hook(pool, on_closing, &hook, &error));
        pthread_t thread;
        pthread_create(&thread, NULL, check_a_request, pool);
        if (waits) {
            pthread_barrier_wait(&asked);
            kmip_async_pool_close_now(pool);
            CHECK(kmip_async_pool_is_closed(pool));
            pthread_barrier_wait(&told);
        }
        pthread_join(thread, NULL);
        CHECK(kmip_async_pool_is_closed(pool));
        kmip_async_pool_free(pool);
        tunnel_end(&tunnel);
    }
    pthread_barrier_destroy(&asked);
    pthread_barrier_destroy(&told);
}

static void common_async_pool_opening_that_is_ended(void)
{
    /* Nobody accepts what connects to it. */
    struct sockaddr_in address = relay_address(0);
    socklen_t size = sizeof address;
    const int silent = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(bind(silent, (struct sockaddr *)&address, sizeof address) == 0);
    CHECK(listen(silent, 4) == 0);
    CHECK(getsockname(silent, (struct sockaddr *)&address, &size) == 0);
    kmip_options opts = KMIP_OPTIONS_INIT;
    opts.host = "127.0.0.1";
    opts.port = ntohs(address.sin_port);
    opts.connect_timeout_ms = opts.timeout_ms = 60000;
    kmip_async_opening *opening = kmip_async_opening_new();
    pthread_t thread;
    pthread_create(&thread, NULL, cancel_later, opening);
    kmip_async_pool *pool = NULL;
    const time_t started = time(NULL);
    kmip_error *error = NULL;
    CHECK(kmip_async_pool_new(&opts, 1, opening, &pool, &error) == KMIP_STATUS_CANCELLED);
    CHECK(pool == NULL && difftime(time(NULL), started) < 20);
    kmip_error_free(error);
    error = NULL;
    pthread_join(thread, NULL);
    /* One given after it was cancelled ends too. */
    CHECK(kmip_async_pool_new(&opts, 1, opening, &pool, &error) == KMIP_STATUS_CANCELLED);
    kmip_error_free(error);
    kmip_async_opening_free(opening);
    kmip_async_opening_cancel(NULL);
    kmip_async_opening_free(NULL);
    close(silent);
}

static void common_async_transport_with_a_time_of_its_own(void)
{
    struct outcomes outcomes;
    struct tunnel tunnel;
    outcomes_start(&outcomes);
    tunnel_start(&tunnel, HELD);
    kmip_async_transport transport = tunnel_transport(&tunnel);
    transport.exchange_timeout_ms = 50;
    kmip_async_pool *pool = NULL;
    OK(kmip_async_pool_over(&transport, KMIP_VERSION_2_1, &pool, &error));
    const time_t started = time(NULL);
    ask_versions(pool, NULL, &outcomes);
    CHECK(outcome(&outcomes, 1) == KMIP_STATUS_TIMEOUT);
    CHECK(difftime(time(NULL), started) < 20);
    answer_kept(&tunnel);
    kmip_async_pool_free(pool);
    tunnel_end(&tunnel);
    outcomes_end(&outcomes);
}

static void common_async_transport_with_a_wait_of_its_own(void)
{
    struct outcomes outcomes;
    struct tunnel tunnel;
    outcomes_start(&outcomes);
    tunnel_start(&tunnel, HELD);
    kmip_async_transport transport = tunnel_transport(&tunnel);
    transport.pool_wait_ms = 50;
    kmip_async_pool *pool = NULL;
    OK(kmip_async_pool_over(&transport, KMIP_VERSION_2_1, &pool, &error));
    const time_t started = time(NULL);
    ask_versions(pool, NULL, &outcomes);
    ask_versions(pool, NULL, &outcomes);
    CHECK(outcome(&outcomes, 1) == KMIP_STATUS_POOL_TIMEOUT);
    CHECK(difftime(time(NULL), started) < 20);
    answer_kept(&tunnel);
    CHECK(outcome(&outcomes, 2) == KMIP_STATUS_OK);
    kmip_async_pool_free(pool);
    tunnel_end(&tunnel);
    outcomes_end(&outcomes);
}

/* What a trace is told of the calls that were cancelled. */
struct cancelled {
    _Atomic int unsent, sent;
};

static void on_cancelled(void *user, const kmip_event *event)
{
    struct cancelled *cancelled = user;
    if (event->kind == KMIP_EVENT_CALL && event->error_kind == KMIP_STATUS_CANCELLED) {
        ++*(event->nothing_was_sent ? &cancelled->unsent : &cancelled->sent);
    } else {
        CHECK(!event->nothing_was_sent);
    }
}

static void common_trace_of_a_cancelled_call(void)
{
    struct outcomes outcomes;
    struct tunnel tunnel;
    struct cancelled cancelled = {0};
    outcomes_start(&outcomes);
    tunnel_start(&tunnel, HELD);
    kmip_async_pool *pool = pool_over(&tunnel, KMIP_VERSION_2_1);
    struct canceller canceller = {.pool = pool, .of = &outcomes, .hook_cancels = true};
    OK(kmip_async_pool_set_trace(pool, on_cancelled, &cancelled, &error));
    OK(kmip_async_pool_set_request_hook(pool, cancel_when_asked, &canceller, &error));
    ask_versions(pool, NULL, &outcomes);
    CHECK(outcome(&outcomes, 1) == KMIP_STATUS_CANCELLED);
    CHECK(cancelled.unsent == 1 && cancelled.sent == 0);
    OK(kmip_async_pool_set_request_hook(pool, NULL, NULL, &error));
    ask_versions(pool, NULL, &outcomes);
    wait_asked(&tunnel, 1);
    CHECK(kmip_async_pool_cancel(pool, &outcomes) == 1);
    CHECK(outcome(&outcomes, 2) == KMIP_STATUS_CANCELLED);
    CHECK(cancelled.unsent == 1 && cancelled.sent == 1);
    answer_kept(&tunnel);
    kmip_async_pool_free(pool);
    tunnel_end(&tunnel);
    outcomes_end(&outcomes);
}

/* What the trace of an asynchronous pool was told, and of which request. */
struct whose {
    pthread_mutex_t lock;
    int calls;
    const void *of_call[4];
    uint32_t failed_with[4];
    bool says_cancelled;
    const void *of_request;
};

static void on_whose(void *user, const kmip_event *event)
{
    struct whose *whose = user;
    pthread_mutex_lock(&whose->lock);
    if (event->kind == KMIP_EVENT_REQUEST) {
        whose->of_request = event->call_user;
    } else if (event->kind == KMIP_EVENT_CALL && whose->calls < 4) {
        whose->of_call[whose->calls] = event->call_user;
        whose->failed_with[whose->calls] = event->error_kind;
        whose->says_cancelled = strstr(event->text, ": CANCELLED") != NULL;
        whose->calls++;
    }
    pthread_mutex_unlock(&whose->lock);
}

/* Every event of an asynchronous pool says which request it is of: the `user`
 * of its completion. A request cancelled under way ends as a call that was
 * cancelled; one cancelled while it waited for the connection made none. */
static void test_async_events_say_their_request(void)
{
    struct outcomes first, under_way, waiting;
    struct tunnel tunnel;
    struct whose whose = {0};
    pthread_mutex_init(&whose.lock, NULL);
    outcomes_start(&first);
    outcomes_start(&under_way);
    outcomes_start(&waiting);
    tunnel_start(&tunnel, HELD);
    kmip_async_pool *pool = pool_over(&tunnel, KMIP_VERSION_2_1);
    OK(kmip_async_pool_set_trace(pool, on_whose, &whose, &error));

    ask_versions(pool, NULL, &first);
    wait_asked(&tunnel, 1);
    pthread_mutex_lock(&whose.lock);
    CHECK(whose.of_request == &first && whose.calls == 0);
    pthread_mutex_unlock(&whose.lock);
    answer_kept(&tunnel);
    CHECK(outcome(&first, 1) == KMIP_STATUS_OK);
    /* The call is told before the completion function is called. */
    pthread_mutex_lock(&whose.lock);
    CHECK(whose.calls == 1 && whose.of_call[0] == &first && whose.failed_with[0] == 0);
    pthread_mutex_unlock(&whose.lock);

    ask_versions(pool, NULL, &under_way);
    wait_asked(&tunnel, 2);
    ask_versions(pool, NULL, &waiting);
    CHECK(kmip_async_pool_cancel(pool, &waiting) == 1);
    CHECK(outcome(&waiting, 1) == KMIP_STATUS_CANCELLED);
    pthread_mutex_lock(&whose.lock);
    CHECK(whose.calls == 1 && whose.of_request == &under_way);
    pthread_mutex_unlock(&whose.lock);
    CHECK(kmip_async_pool_cancel(pool, &under_way) == 1);
    CHECK(outcome(&under_way, 1) == KMIP_STATUS_CANCELLED);
    pthread_mutex_lock(&whose.lock);
    CHECK(whose.calls == 2 && whose.of_call[1] == &under_way);
    CHECK(whose.failed_with[1] == KMIP_STATUS_CANCELLED && whose.says_cancelled);
    pthread_mutex_unlock(&whose.lock);

    answer_kept(&tunnel);
    kmip_async_pool_free(pool);
    tunnel_end(&tunnel);
    outcomes_end(&waiting);
    outcomes_end(&under_way);
    outcomes_end(&first);
    pthread_mutex_destroy(&whose.lock);
}

static void test_async_transport(void)
{
    struct outcomes outcomes;
    struct tunnel tunnel;
    kmip_error *error = NULL;
    kmip_async_pool *pool = NULL;

    /* Answered inside `exchange`, and later from another thread; with the
     * version asked, the first exchange is the agreement on it. */
    static const enum answers ways[] = {AT_ONCE, LATER};
    for (int i = 0; i < 2; i++) {
        outcomes_start(&outcomes);
        tunnel_start(&tunnel, ways[i]);
        pool = pool_over(&tunnel, 0);
        CHECK(kmip_async_pool_version(pool) != 0);
        CHECK(kmip_async_pool_size(pool) == 1);
        CHECK(tunnel.asked == 1);
        if (ways[i] == LATER) {
            pthread_join(tunnel.thread, NULL);
        }
        ask_versions(pool, NULL, &outcomes);
        CHECK(outcome(&outcomes, 1) == KMIP_STATUS_OK);
        if (ways[i] == LATER) {
            pthread_join(tunnel.thread, NULL);
        }
        CHECK(tunnel.closed == 0);
        kmip_async_pool_free(pool);
        CHECK(tunnel.closed == 1);
        tunnel_end(&tunnel);
        outcomes_end(&outcomes);
    }

    /* A failure closes the transport, and nothing is sent after it. */
    outcomes_start(&outcomes);
    tunnel_start(&tunnel, FAILING);
    pool = pool_over(&tunnel, KMIP_VERSION_2_1);
    CHECK(tunnel.asked == 0 && kmip_async_pool_version(pool) == KMIP_VERSION_2_1);
    ask_versions(pool, NULL, &outcomes);
    CHECK(outcome(&outcomes, 1) == KMIP_STATUS_CONNECTION);
    CHECK(tunnel.closed == 1);
    ask_versions(pool, NULL, &outcomes);
    CHECK(outcome(&outcomes, 2) == KMIP_STATUS_CONNECTION);
    CHECK(tunnel.asked == 1);
    kmip_async_pool_free(pool);
    CHECK(tunnel.closed == 1);
    tunnel_end(&tunnel);

    /* One that sent nothing keeps it, and the next request goes through. */
    kmip_async_transport transport = tunnel_transport(&tunnel);
    transport.tls_details = tunnel_tls;
    transport.limit_next_exchange = tunnel_limit;
    outcomes_end(&outcomes);
    outcomes_start(&outcomes);
    tunnel_start(&tunnel, NOT_READY);
    OK(kmip_async_pool_over(&transport, KMIP_VERSION_2_1, &pool, &error));
    ask_versions(pool, NULL, &outcomes);
    CHECK(outcome(&outcomes, 1) == KMIP_STATUS_CONFIGURATION);
    CHECK(tunnel.closed == 0 && tunnel.limit == 0);
    tunnel.how = AT_ONCE;
    kmip_call limited = KMIP_CALL_INIT;
    limited.exchange_timeout_ms = 1500;
    ask_versions(pool, &limited, &outcomes);
    CHECK(outcome(&outcomes, 2) == KMIP_STATUS_OK);
    CHECK(tunnel.closed == 0 && tunnel.limit == 1500);
    /* Its TLS details are asked each time: once when it was made. */
    char *tls = NULL;
    CHECK(kmip_async_pool_copy_tls_details(pool, &tls, NULL, NULL));
    CHECK(tls != NULL && strcmp(tls, "TLSv1.3") == 0);
    kmip_string_free(tls);
    kmip_async_pool_free(pool);
    tunnel_end(&tunnel);

    /* So it does when the version cannot be agreed, or is not one. */
    transport = tunnel_transport(&tunnel);
    tunnel_start(&tunnel, FAILING);
    pool = NULL;
    CHECK(kmip_async_pool_over(&transport, 0, &pool, &error) == KMIP_STATUS_CONNECTION);
    CHECK(error != NULL && strstr(kmip_error_message(error), "the tunnel is down") != NULL);
    kmip_error_free(error);
    error = NULL;
    CHECK(pool == NULL && tunnel.closed == 1);
    REFUSED(kmip_async_pool_over(&transport, 7, &pool, &error));
    CHECK(tunnel.closed == 2);
    /* Refused before it is taken: not closed. */
    REFUSED(kmip_async_pool_over(NULL, 0, &pool, &error));
    REFUSED(kmip_async_pool_over(&transport, 0, NULL, &error));
    transport.exchange = NULL;
    REFUSED(kmip_async_pool_over(&transport, 0, &pool, &error));
    transport.size = 0;
    REFUSED(kmip_async_pool_over(&transport, 0, &pool, &error));
    CHECK(tunnel.closed == 2);
    tunnel_end(&tunnel);

    /* In JSON, with what the program says of its TLS. */
    outcomes_end(&outcomes);
    outcomes_start(&outcomes);
    tunnel_start(&tunnel, LATER);
    tunnel.encoding = KMIP_ENCODING_JSON;
    transport = tunnel_transport(&tunnel);
    transport.encoding = KMIP_ENCODING_JSON;
    transport.tls_version = "TLSv1.2";
    transport.tls_cipher_suite = "ECDHE-RSA-AES256-GCM-SHA384";
    OK(kmip_async_pool_over(&transport, KMIP_VERSION_2_1, &pool, &error));
    char *suite = NULL, *group = NULL;
    CHECK(kmip_async_pool_copy_tls_details(pool, NULL, &suite, &group));
    CHECK(suite != NULL && strcmp(suite, "ECDHE-RSA-AES256-GCM-SHA384") == 0);
    CHECK(group == NULL);
    kmip_string_free(suite);
    ask_versions(pool, NULL, &outcomes);
    CHECK(outcome(&outcomes, 1) == KMIP_STATUS_OK);
    pthread_join(tunnel.thread, NULL);
    kmip_async_pool_free(pool);
    tunnel_end(&tunnel);

    /* An answer that does not come is a timeout; given after the call ended
     * and after the pool was freed, it is ignored and the reply freed. */
    kmip_call soon = KMIP_CALL_INIT;
    soon.exchange_timeout_ms = 50;
    for (int freed = 0; freed < 2; freed++) {
        outcomes_end(&outcomes);
        outcomes_start(&outcomes);
        tunnel_start(&tunnel, HELD);
        pool = pool_over(&tunnel, KMIP_VERSION_2_1);
        ask_versions(pool, &soon, &outcomes);
        if (freed) {
            /* Freeing waits for the call, which ends by its time. */
            kmip_async_pool_free(pool);
            CHECK(outcomes.arrived == 1 && outcomes.last == KMIP_STATUS_TIMEOUT);
            answer_kept(&tunnel);
        } else {
            CHECK(outcome(&outcomes, 1) == KMIP_STATUS_TIMEOUT);
            answer_kept(&tunnel);
            kmip_async_pool_free(pool);
        }
        CHECK(tunnel.closed == 1);
        tunnel_end(&tunnel);
    }
    outcomes_end(&outcomes);

    /* Null is accepted. */
    kmip_async_reply_set(NULL, NULL, 0);
    kmip_async_reply_fail(NULL, NULL);
}

/* A request in flight keeps what the pool had; one that waits for the
 * connection gets the change. Then the old trace can be freed. */
static void test_async_pool_changes_in_flight(void)
{
    struct outcomes outcomes;
    struct tunnel tunnel;
    outcomes_start(&outcomes);
    tunnel_start(&tunnel, HELD);
    kmip_async_pool *pool = pool_over(&tunnel, KMIP_VERSION_2_1);
    struct told *old = calloc(1, sizeof *old);
    struct told new = {0};
    OK(kmip_async_pool_set_trace(pool, on_told, old, &error));
    ask_versions(pool, NULL, &outcomes);
    wait_asked(&tunnel, 1);
    ask_versions(pool, NULL, &outcomes);
    CHECK(kmip_async_pool_in_flight(pool) == 2);
    kmip_item *eva = password_of("eva");
    OK(kmip_async_pool_add_credential(pool, eva, &error));
    kmip_item_free(eva);
    OK(kmip_async_pool_set_trace(pool, on_told, &new, &error));
    CHECK(!tunnel.eva);
    answer_kept(&tunnel);
    wait_asked(&tunnel, 2);
    CHECK(tunnel.eva);
    answer_kept(&tunnel);
    CHECK(outcome(&outcomes, 2) == KMIP_STATUS_OK);
    while (kmip_async_pool_in_flight(pool) != 0) {
        pause_ms(1);
    }
    CHECK(old->requests == 1 && old->responses == 1 && old->with_eva == 0);
    free(old);
    CHECK(new.requests == 1 && new.responses == 1 && new.with_eva == 1);
    ask_versions(pool, NULL, &outcomes);
    wait_asked(&tunnel, 3);
    answer_kept(&tunnel);
    kmip_async_pool_free(pool);
    CHECK(new.requests == 2);
    tunnel_end(&tunnel);
    outcomes_end(&outcomes);
}

/* What the echo server received for a Create with a mask on `client`,
 * sent with `call` (may be NULL); the caller frees it. */
static char *echoed_create(kmip_client *client, const kmip_call *call)
{
    kmip_attributes *attributes = kmip_attributes_new();
    CHECK(kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                          KMIP_CRYPTOGRAPHIC_ALGORITHM_AES));
    CHECK(kmip_attributes_add_integer(
        attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
        KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT | KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT));
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_create_response response = KMIP_CREATE_RESPONSE_INIT;
    kmip_error *error = NULL;
    char *sent = NULL;
    CHECK(kmip_send_with(client, KMIP_OPERATION_CREATE, &request, call, &response, &error) ==
          KMIP_STATUS_SERVER);
    if (error != NULL && kmip_error_result_message(error) != NULL) {
        sent = strdup(kmip_error_result_message(error));
    }
    kmip_error_free(error);
    kmip_attributes_free(attributes);
    return sent != NULL ? sent : strdup("");
}

/* A client of the echo server in `encoding`, with `opts` as given. */
static kmip_client *echo_client(kmip_options opts, uint32_t encoding)
{
    opts.port = (uint16_t)atoi(env("KMIP_TEST_ECHO_PORT"));
    opts.encoding = encoding;
    /* The echo server answers Discover Versions with a failure too. */
    opts.version = KMIP_VERSION_2_1;
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    return client;
}

static void test_profiles_and_settings(void)
{
    const char *numbers = "\"CryptographicUsageMask\",\"type\":\"Integer\",\"value\":12}";
    const char *names = "\"value\":\"Encrypt|Decrypt\"}";
    const char *hexadecimal = "\"type\":\"Enumeration\",\"value\":\"0x00000002\"}";

    /* The standard, unless told. */
    kmip_client *standard = echo_client(options(), KMIP_ENCODING_JSON);
    char *sent = echoed_create(standard, NULL);
    CHECK(strstr(sent, names) != NULL);
    CHECK(strstr(sent, "\"value\":\"SymmetricKey\"") != NULL);
    free(sent);

    /* Told by one call: that call only. */
    kmip_call call = KMIP_CALL_INIT;
    call.mask_names = KMIP_MASK_NAMES_NUMBER;
    call.enumeration_names = KMIP_ENUMERATION_NAMES_HEXADECIMAL;
    sent = echoed_create(standard, &call);
    CHECK(strstr(sent, numbers) != NULL && strstr(sent, hexadecimal) != NULL);
    free(sent);
    sent = echoed_create(standard, NULL);
    CHECK(strstr(sent, names) != NULL);
    free(sent);

    /* Every other form, by the connection. */
    kmip_options every = options();
    every.tag_names = KMIP_TAG_NAMES_HEXADECIMAL;
    every.json_numbers = KMIP_JSON_NUMBERS_HEXADECIMAL;
    every.structure_types = KMIP_STRUCTURE_TYPES_WRITTEN;
    every.text_reading = KMIP_TEXT_READING_STRICT;
    every.negotiation = KMIP_NEGOTIATION_ONLY_REFUSALS;
    kmip_client *told = echo_client(every, KMIP_ENCODING_JSON);
    sent = echoed_create(told, NULL);
    CHECK(strstr(sent, "{\"tag\":\"0x420078\",\"type\":\"Structure\"") != NULL);
    CHECK(strstr(sent, "\"tag\":\"0x42006A\",\"type\":\"Integer\",\"value\":\"0x00000002\"") !=
          NULL);
    free(sent);
    kmip_client_free(told);

    kmip_options xml = options();
    xml.xml_namespace = KMIP_XML_NAMESPACE_WRITTEN;
    xml.mask_names = KMIP_MASK_NAMES_NUMBER;
    told = echo_client(xml, KMIP_ENCODING_XML);
    sent = echoed_create(told, NULL);
    CHECK(strstr(sent, "<RequestMessage xmlns=\"urn:oasis:tc:kmip:xmlns\">") != NULL);
    CHECK(strstr(sent, "<CryptographicUsageMask type=\"Integer\" value=\"12\"/>") != NULL);
    free(sent);
    /* A call over the connection. */
    kmip_call by_name = KMIP_CALL_INIT;
    by_name.mask_names = KMIP_MASK_NAMES_BY_NAME;
    sent = echoed_create(told, &by_name);
    CHECK(strstr(sent, "value=\"Encrypt Decrypt\"") != NULL);
    free(sent);
    kmip_client_free(told);

    /* A profile, by product and version: what that server needs. */
    OK(kmip_profile_check("Cosmian KMS", "5.30.0", &error));
    kmip_error *error = NULL;
    CHECK(kmip_profile_check("Cosmian KMS", "5.31.0", &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(error != NULL && strstr(kmip_error_message(error), "5.30.0") != NULL);
    kmip_error_free(error);
    error = NULL;
    CHECK(kmip_profile_check("Other KMS", "1.0.0", &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;
    kmip_options cosmian = options();
    cosmian.profile_product = "Cosmian KMS";
    cosmian.profile_version = "5.30.0";
    kmip_client *profiled = echo_client(cosmian, KMIP_ENCODING_JSON);
    sent = echoed_create(profiled, NULL);
    CHECK(strstr(sent, numbers) != NULL && strstr(sent, hexadecimal) != NULL);
    free(sent);
    /* The call comes before the profile. */
    sent = echoed_create(profiled, &by_name);
    CHECK(strstr(sent, names) != NULL && strstr(sent, hexadecimal) != NULL);
    free(sent);

    /* A batch takes the settings of a call. */
    kmip_batch *batch = kmip_batch_new(profiled);
    OK(kmip_batch_set_call(batch, &by_name, &error));
    kmip_attributes *attributes = kmip_attributes_new();
    CHECK(kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                                      KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                          KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT));
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    size_t receipt = 0;
    OK(kmip_batch_add(batch, KMIP_OPERATION_CREATE, &request, &receipt, &error));
    kmip_batch_results *results = NULL;
    OK(kmip_batch_send(batch, &results, &error));
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    CHECK(kmip_batch_get(results, receipt, KMIP_OPERATION_CREATE, &created, &error) ==
          KMIP_STATUS_SERVER);
    CHECK(error != NULL && strstr(kmip_error_result_message(error), names) != NULL);
    kmip_error_free(error);
    error = NULL;
    kmip_batch_results_free(results);
    /* A batch has no extensions of its own: they are of one request, with the
     * names of the vendor as the settings of the batch say. */
    kmip_call extended = KMIP_CALL_INIT;
    const kmip_item *fields[] = {kmip_item_text(0x540002, "x")};
    extended.extensions.items = fields;
    extended.extensions.count = 1;
    CHECK(kmip_batch_set_call(batch, &extended, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "kmip_batch_set_extensions") != NULL);
    kmip_error_free(error);
    error = NULL;
    /* Cosmian's Certificate Attributes. */
    const kmip_item *named[] = {kmip_item_structure(0x540001u)};
    extended.extensions.items = named;
    extended.extension_names = KMIP_EXTENSION_NAMES_BY_NAME;
    sent = echoed_create(profiled, &extended);
    CHECK(strstr(sent, "\"tag\":\"CertificateAttributes\"") != NULL);
    free(sent);
    extended.extensions.count = 0;
    kmip_batch_free(batch);
    batch = kmip_batch_new(profiled);
    OK(kmip_batch_set_call(batch, &extended, &error));
    OK(kmip_batch_add(batch, KMIP_OPERATION_CREATE, &request, &receipt, &error));
    OK(kmip_batch_set_extensions(batch, receipt, named, 1, &error));
    OK(kmip_batch_send(batch, &results, &error));
    CHECK(kmip_batch_get(results, receipt, KMIP_OPERATION_CREATE, &created, &error) ==
          KMIP_STATUS_SERVER);
    CHECK(strstr(kmip_error_result_message(error), "\"tag\":\"CertificateAttributes\"") != NULL);
    kmip_error_free(error);
    error = NULL;
    kmip_batch_results_free(results);
    kmip_item_free((kmip_item *)fields[0]);
    kmip_item_free((kmip_item *)named[0]);
    kmip_batch_free(batch);
    kmip_attributes_free(attributes);

    /* A value that is not one of the constants. */
    kmip_options wrong = options();
    wrong.mask_names = 7;
    kmip_client *none = NULL;
    CHECK(kmip_connect(&wrong, &none, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(none == NULL);
    kmip_error_free(error);

    kmip_client_free(profiled);
    kmip_client_free(standard);
}

static void common_profile_without_settings(void)
{
    static const char *const known[][3] = {
        {"keytend-kmip-server", "0.10.0", "keytend_kmip_server"},
        {"PyKMIP", "0.11.0", "pykmip"},
    };
    kmip_error *error = NULL;
    for (size_t i = 0; i < 2; i++) {
        const kmip_profile *profile = NULL, *by_name = NULL;
        OK(kmip_profile_find(known[i][0], known[i][1], &profile, &error));
        OK(kmip_profile_find(known[i][2], known[i][1], &by_name, &error));
        CHECK(profile != NULL && profile == by_name);
        CHECK(strcmp(kmip_profile_name(profile), known[i][2]) == 0);
        CHECK(kmip_profile_built_in(profile) && kmip_profile_vendor(profile) == NULL);
        kmip_profile_identity identity = KMIP_PROFILE_IDENTITY_INIT;
        CHECK(!kmip_profile_identifies(profile, &identity));
        CHECK(kmip_profile_entry_count(profile) == 0 && kmip_profile_entry_at(profile, 0) == NULL);
        kmip_settings settings = KMIP_SETTINGS_INIT;
        OK(kmip_profile_settings(profile, &settings, &error));
        CHECK((settings.tag_names | settings.enumeration_names | settings.mask_names |
               settings.extension_names | settings.json_numbers | settings.json_date_times |
               settings.structure_types | settings.xml_namespace | settings.text_reading |
               settings.unreadable_attributes | settings.identifier_check) == 0);
        CHECK(settings.keep_unread_answer == 0);
        CHECK(kmip_profile_negotiation(profile) == 0);
        for (uint32_t encoding = KMIP_ENCODING_JSON; encoding <= KMIP_ENCODING_XML; encoding++) {
            kmip_options opts = options();
            kmip_client *without = echo_client(opts, encoding);
            opts.profile_product = known[i][0];
            opts.profile_version = known[i][1];
            kmip_client *with = echo_client(opts, encoding);
            char *plain = echoed_create(without, NULL), *sent = echoed_create(with, NULL);
            CHECK(strstr(plain, "CryptographicUsageMask") != NULL && strcmp(sent, plain) == 0);
            free(plain);
            free(sent);
            kmip_client_free(with);
            kmip_client_free(without);
        }
        char text[2][200];
        for (size_t n = 0; n < 2; n++) {
            snprintf(text[n], sizeof text[n],
                     "format: 1\nproduct: %s\nversions: [%s]\nsource: mine %zu\nsettings: []\n",
                     known[i][2], known[i][1], n);
        }
        OK(kmip_profile_load_text(text[0], NULL, NULL, &error));
        OK(kmip_profile_find(known[i][0], known[i][1], &profile, &error));
        CHECK(profile != by_name && !kmip_profile_built_in(profile));
        size_t listed = 0;
        for (size_t n = 0; n < kmip_profile_count(); n++) {
            CHECK(kmip_profile_at(n) != by_name);
            listed += kmip_profile_at(n) == profile;
        }
        CHECK(listed == 1);
        CHECK(kmip_profile_load_text(text[1], NULL, NULL, &error) == KMIP_STATUS_INVALID_ARGUMENT);
        kmip_error_free(error);
        error = NULL;
    }
}

static void test_profile_list_and_live_settings(void)
{
    const char *numbers = "\"CryptographicUsageMask\",\"type\":\"Integer\",\"value\":12}";
    const char *names = "\"value\":\"Encrypt|Decrypt\"}";
    const char *hexadecimal = "\"type\":\"Enumeration\",\"value\":\"0x00000002\"}";
    kmip_error *error = NULL;

    /* Every profile, with what it sets and why. */
    CHECK(kmip_profile_count() >= 1);
    CHECK(kmip_profile_at(kmip_profile_count()) == NULL);
    const kmip_profile *cosmian = NULL;
    for (size_t i = 0; i < kmip_profile_count(); i++) {
        const kmip_profile *profile = kmip_profile_at(i);
        CHECK(profile != NULL && kmip_profile_product(profile) != NULL);
        CHECK(kmip_profile_version(profile) != NULL && kmip_profile_name(profile) != NULL);
        if (strcmp(kmip_profile_product(profile), "Cosmian KMS") == 0 &&
            strcmp(kmip_profile_version(profile), "5.30.0") == 0) {
            cosmian = profile;
        }
    }
    CHECK(cosmian != NULL);
    const kmip_profile *found = NULL;
    OK(kmip_profile_find("cosmian_kms", "5.30.0", &found, &error));
    CHECK(found == cosmian);
    CHECK(strcmp(kmip_profile_name(found), "cosmian_kms") == 0);
    CHECK(strcmp(kmip_profile_vendor(found), "Cosmian KMS") == 0);
    CHECK(kmip_profile_find("Cosmian KMS", "5.31.0", &found, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(error != NULL && strstr(kmip_error_message(error), "5.30.0") != NULL);
    kmip_error_free(error);
    error = NULL;
    CHECK(kmip_profile_product(NULL) == NULL && kmip_profile_entry_count(NULL) == 0);

    int masks = 0;
    for (size_t i = 0; i < kmip_profile_entry_count(cosmian); i++) {
        const kmip_profile_entry *entry = kmip_profile_entry_at(cosmian, i);
        CHECK(entry != NULL && entry->size == sizeof(kmip_profile_entry));
        CHECK(entry != NULL && entry->setting != NULL && entry->value != 0);
        CHECK(entry->since != NULL && entry->date != NULL && entry->reason != NULL);
        CHECK(entry->change != NULL && entry->standard != NULL && entry->tested != NULL);
        if (strcmp(entry->setting, "mask_names") == 0) {
            masks++;
            CHECK(entry->value == KMIP_MASK_NAMES_NUMBER);
            CHECK(strcmp(entry->value_name, "Number") == 0);
            CHECK(strcmp(entry->since, "5.30.0") == 0 && entry->until == NULL);
        }
    }
    CHECK(masks == 1);
    CHECK(kmip_profile_entry_at(cosmian, kmip_profile_entry_count(cosmian)) == NULL);
    kmip_settings settings = KMIP_SETTINGS_INIT;
    OK(kmip_profile_settings(cosmian, &settings, &error));
    CHECK(settings.mask_names == KMIP_MASK_NAMES_NUMBER);
    CHECK(settings.enumeration_names == KMIP_ENUMERATION_NAMES_HEXADECIMAL);
    CHECK(settings.unreadable_attributes == KMIP_UNREADABLE_ATTRIBUTES_KEEP);
    CHECK(settings.tag_names == 0);
    CHECK(kmip_profile_negotiation(cosmian) == KMIP_NEGOTIATION_UNREADABLE_IS_REFUSAL);
    /* A structure without its size is refused, not overrun. */
    kmip_settings unsized = {0};
    CHECK(kmip_profile_settings(cosmian, &unsized, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;

    /* Settings given to a client already connected: the calls after use them. */
    kmip_client *client = echo_client(options(), KMIP_ENCODING_JSON);
    OK(kmip_client_settings(client, &settings, &error));
    CHECK(settings.mask_names == 0 && settings.enumeration_names == 0);
    kmip_settings numbers_please = KMIP_SETTINGS_INIT;
    numbers_please.mask_names = KMIP_MASK_NAMES_NUMBER;
    OK(kmip_client_set_settings(client, &numbers_please, &error));
    char *sent = echoed_create(client, NULL);
    CHECK(strstr(sent, numbers) != NULL);
    free(sent);
    /* What is 0 stays as it was. */
    kmip_settings hexadecimal_please = KMIP_SETTINGS_INIT;
    hexadecimal_please.enumeration_names = KMIP_ENUMERATION_NAMES_HEXADECIMAL;
    OK(kmip_client_set_settings(client, &hexadecimal_please, &error));
    sent = echoed_create(client, NULL);
    CHECK(strstr(sent, numbers) != NULL && strstr(sent, hexadecimal) != NULL);
    free(sent);
    OK(kmip_client_settings(client, &settings, &error));
    CHECK(settings.mask_names == KMIP_MASK_NAMES_NUMBER);
    CHECK(settings.enumeration_names == KMIP_ENUMERATION_NAMES_HEXADECIMAL);
    /* A call still comes first. */
    kmip_call by_name = KMIP_CALL_INIT;
    by_name.mask_names = KMIP_MASK_NAMES_BY_NAME;
    sent = echoed_create(client, &by_name);
    CHECK(strstr(sent, names) != NULL);
    free(sent);
    /* A value that is not one of the constants changes nothing. */
    kmip_settings wrong = KMIP_SETTINGS_INIT;
    wrong.text_reading = 7;
    CHECK(kmip_client_set_settings(client, &wrong, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;
    kmip_client_free(client);

    /* On a client of a pool, until it goes back. */
    kmip_options opts = options();
    opts.port = (uint16_t)atoi(env("KMIP_TEST_ECHO_PORT"));
    opts.encoding = KMIP_ENCODING_JSON;
    opts.version = KMIP_VERSION_2_1;
    kmip_pool *pool = NULL;
    OK(kmip_pool_new(&opts, 1, &pool, &error));
    kmip_client *lent = NULL;
    OK(kmip_pool_acquire(pool, &lent, &error));
    OK(kmip_client_set_settings(lent, &numbers_please, &error));
    sent = echoed_create(lent, NULL);
    CHECK(strstr(sent, numbers) != NULL);
    free(sent);
    kmip_client_free(lent);
    lent = NULL;
    OK(kmip_pool_acquire(pool, &lent, &error));
    OK(kmip_client_settings(lent, &settings, &error));
    CHECK(settings.mask_names == 0);
    sent = echoed_create(lent, NULL);
    CHECK(strstr(sent, names) != NULL);
    free(sent);
    kmip_client_free(lent);
    kmip_pool_free(pool);
}

/* --- Nothing leaves before every place for the answer is checked ------------- */

/* The name of the keys the calls below must never create: tests/c.rs checks
 * that no request with it reached the server. */
#define NEVER_SENT "abi-never-sent"

/* Structures one inside another, so many levels; null if one is refused. */
static kmip_item *nested(int levels)
{
    kmip_item *item = NULL;
    for (int level = 0; level < levels; level++) {
        kmip_item *outer = kmip_item_structure(KMIP_TAG_ATTRIBUTE_VALUE);
        if (item != NULL && !kmip_item_add(outer, item)) {
            kmip_item_free(outer);
            return NULL;
        }
        item = outer;
    }
    return item;
}

/* The call is refused for an argument of the caller, with a message that
 * has `what`, and says that nothing was sent. */
#define REFUSED_UNSENT(call, what)                                            \
    do {                                                                      \
        kmip_error *error = NULL;                                             \
        CHECK((call) == KMIP_STATUS_INVALID_ARGUMENT);                        \
        CHECK(error != NULL && strstr(kmip_error_message(error), what) != NULL); \
        CHECK(error != NULL && kmip_error_nothing_was_sent(error));           \
        kmip_error_free(error);                                               \
    } while (0)

static void test_nothing_sent_without_a_place_for_the_answer(void)
{
    kmip_options opts = options();
    REFUSED_UNSENT(kmip_connect(&opts, NULL, &error), "required");
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    if (client == NULL) {
        return;
    }

    kmip_attributes *attributes = kmip_attributes_new();
    CHECK(kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                          KMIP_CRYPTOGRAPHIC_ALGORITHM_AES));
    CHECK(kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256));
    CHECK(kmip_attributes_add_name(attributes, NEVER_SENT, 0));
    kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
    create.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    create.attributes = attributes;

    /* A Create with no response, or one not started from its _INIT macro,
     * or too small for its owner: refused before the request leaves, so no
     * key is created and a program that tries again creates only one. */
    REFUSED_UNSENT(kmip_create(client, &create, NULL, &error), "response is required");
    kmip_create_response zeroed = {0};
    REFUSED_UNSENT(kmip_create(client, &create, &zeroed, &error), "_INIT");
    CHECK(zeroed.owner == NULL && zeroed.unique_identifier.text == NULL);
    kmip_create_response small = KMIP_CREATE_RESPONSE_INIT;
    small.size = sizeof(size_t);
    REFUSED_UNSENT(kmip_create(client, &create, &small, &error), "too small");
    kmip_call call = KMIP_CALL_INIT;
    REFUSED_UNSENT(kmip_send_with(client, KMIP_OPERATION_CREATE, &create, &call, NULL, &error),
                   "response is required");
    REFUSED_UNSENT(kmip_send_raw(client, KMIP_OPERATION_CREATE, &create, &call, NULL, &error),
                   "payload is required");
    kmip_batch *batch = kmip_batch_new(client);
    size_t receipt = 0;
    OK(kmip_batch_add_create(batch, &create, &receipt, &error));
    REFUSED_UNSENT(kmip_batch_send(batch, NULL, &error), "results is required");
    kmip_batch_free(batch);

    /* A Destroy the same way: the key is still there afterwards. */
    char *id = create_key(client, "abi-not-destroyed");
    CHECK(id != NULL);
    if (id != NULL) {
        kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
        destroy.unique_identifier.text = id;
        REFUSED_UNSENT(kmip_destroy(client, &destroy, NULL, &error), "response is required");
        kmip_destroy_response unset = {0};
        REFUSED_UNSENT(kmip_destroy(client, &destroy, &unset, &error), "_INIT");
        kmip_get_request get = KMIP_GET_REQUEST_INIT;
        get.unique_identifier.text = id;
        kmip_get_response got = KMIP_GET_RESPONSE_INIT;
        OK(kmip_get(client, &get, &got, &error));
        CHECK(got.unique_identifier.text != NULL && strcmp(got.unique_identifier.text, id) == 0);
        kmip_response_free(&got);
        destroy_key(client, id);
        free(id);
    }
    kmip_client_free(client);

    /* Without waiting: refused before anything is queued. */
    kmip_async_pool *pool = NULL;
    REFUSED_UNSENT(kmip_async_pool_new(&opts, 1, NULL, NULL, &error), "pool is required");
    OK(kmip_async_pool_new(&opts, 1, NULL, &pool, &error));
    if (pool != NULL) {
        REFUSED_UNSENT(kmip_async_create(pool, &create, NULL, NULL, &error), "completion");
        REFUSED_UNSENT(kmip_async_send_raw(pool, KMIP_OPERATION_CREATE, &create, NULL, NULL, NULL,
                                           &error),
                       "completion");
        CHECK(kmip_async_pool_in_flight(pool) == 0);
        kmip_async_pool_free(pool);
    }
    kmip_attributes_free(attributes);
}

static void common_pool_sends_by_itself(void)
{
    kmip_options opts = options();
    kmip_pool *pool = NULL;
    OK(kmip_pool_new(&opts, 1, &pool, &error));
    const kmip_discover_versions_request discover = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
    kmip_discover_versions_response versions = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
    OK(kmip_pool_send_with(pool, KMIP_OPERATION_DISCOVER_VERSIONS, &discover, NULL, &versions,
                           &error));
    CHECK(versions.protocol_versions.count > 0);
    kmip_response_free(&versions);
    CHECK(kmip_pool_idle(pool) == 1 && kmip_pool_in_use(pool) == 0);
    /* What cannot be sent gives the connection back too. */
    REFUSED_UNSENT(kmip_pool_send_with(pool, KMIP_OPERATION_DISCOVER_VERSIONS, &discover, NULL,
                                       NULL, &error),
                   "response");
    CHECK(kmip_pool_idle(pool) == 1 && kmip_pool_in_use(pool) == 0);
    kmip_pool_free(pool);

    opts.port = (uint16_t)atoi(env("KMIP_TEST_ECHO_PORT"));
    opts.encoding = KMIP_ENCODING_XML;
    opts.version = KMIP_VERSION_2_1;
    OK(kmip_pool_new(&opts, 1, &pool, &error));
    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier.text = "a-key";
    kmip_call call = KMIP_CALL_INIT;
    call.client_correlation_value = "by-the-pool";
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    kmip_error *error = NULL;
    CHECK(kmip_pool_send_with(pool, KMIP_OPERATION_GET, &get, &call, &got, &error) ==
          KMIP_STATUS_SERVER);
    CHECK(strstr(kmip_error_result_message(error), "by-the-pool") != NULL);
    kmip_error_free(error);
    CHECK(kmip_pool_idle(pool) == 1 && kmip_pool_in_use(pool) == 0);
    kmip_pool_free(pool);
}

/* A request that its hook holds, of a pool that is being closed. */
struct holding {
    const kmip_pool *pool;
    _Atomic bool held, goes_on, answered;
};

static void hold_it(void *user, const uint8_t *message, size_t len, kmip_verdict *verdict)
{
    struct holding *holding = user;
    (void)message, (void)len, (void)verdict;
    holding->held = true;
    while (!holding->goes_on) {
        pause_ms(1);
    }
}

static void *send_one(void *argument)
{
    struct holding *holding = argument;
    const kmip_discover_versions_request discover = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
    kmip_discover_versions_response versions = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
    OK(kmip_pool_send_with(holding->pool, KMIP_OPERATION_DISCOVER_VERSIONS, &discover, NULL,
                           &versions, &error));
    kmip_response_free(&versions);
    holding->answered = true;
    return NULL;
}

static void *go_on_later(void *argument)
{
    pause_ms(200);
    ((struct holding *)argument)->goes_on = true;
    return NULL;
}

static void common_pool_closed_at_once(void)
{
    CHECK(kmip_pool_is_closed(NULL));
    kmip_pool_close_and_wait(NULL);
    for (int waits = 0; waits < 2; waits++) {
        struct holding holding = {0};
        kmip_options opts = options();
        opts.version = KMIP_VERSION_2_1;
        opts.request_hook = hold_it;
        opts.request_hook_user = &holding;
        kmip_pool *pool = NULL;
        OK(kmip_pool_new(&opts, 1, &pool, &error));
        holding.pool = pool;
        CHECK(!kmip_pool_is_closed(pool));
        pthread_t sending, telling;
        pthread_create(&sending, NULL, send_one, &holding);
        while (!holding.held) {
            pause_ms(1);
        }
        if (waits) {
            pthread_create(&telling, NULL, go_on_later, &holding);
            kmip_pool_close_and_wait(pool);
            CHECK(holding.goes_on);
            pthread_join(telling, NULL);
        } else {
            kmip_pool_close_now(pool);
            CHECK(!holding.answered);
            holding.goes_on = true;
        }
        CHECK(kmip_pool_is_closed(pool));
        kmip_client *client = NULL;
        kmip_error *error = NULL;
        CHECK(kmip_pool_acquire(pool, &client, &error) == KMIP_STATUS_CONFIGURATION);
        kmip_error_free(error);
        pthread_join(sending, NULL);
        CHECK(holding.answered);
        kmip_pool_free(pool);
    }
}

/* What a list or a structure refused is in the error of the call that uses it,
 * though something else was added after. */
static void test_what_was_refused_is_not_sent(void)
{
    kmip_error *error = NULL;
    kmip_item *parameters = kmip_item_structure(KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS);
    CHECK(!kmip_item_add(parameters, NULL));
    CHECK(kmip_item_add(parameters, kmip_item_integer(KMIP_TAG_TAG_LENGTH, 16)));
    CHECK(kmip_item_count(parameters) == 1);
    kmip_buffer bytes = KMIP_BUFFER_INIT;
    CHECK(kmip_item_encode(parameters, KMIP_ENCODING_TTLV, NULL, &bytes, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "was not added to Cryptographic Parameters") != NULL);
    kmip_error_free(error);
    error = NULL;
    kmip_item_free(parameters);

    kmip_options opts = options();
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
    OK(kmip_create_request_set_aes_key(&create, attributes, 256, &error));
    OK(kmip_request_validate(client, KMIP_OPERATION_CREATE, &create, NULL, &error));
    CHECK(!kmip_attributes_add_text(attributes, KMIP_TAG_OBJECT_GROUP, "caf\xe9"));
    CHECK(kmip_attributes_add_text(attributes, KMIP_TAG_OBJECT_GROUP, "cafe"));
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    CHECK(kmip_create(client, &create, &created, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "Object Group was not added") != NULL);
    CHECK(kmip_error_nothing_was_sent(error));
    kmip_error_free(error);
    error = NULL;
    kmip_attributes_free(attributes);
    kmip_client_free(client);
}

/* Sends Discover Versions to the server of unreadable answers in
 * `encoding`, keeping `connection` bytes on the connection and `call` bytes
 * in the call (0: says nothing), and returns the error. */
static kmip_error *unread(uint32_t encoding, int64_t connection, int64_t call_keeps)
{
    kmip_options opts = options();
    opts.port = (uint16_t)atoi(env("KMIP_TEST_UNREADABLE_PORT"));
    opts.encoding = encoding;
    opts.version = KMIP_VERSION_2_1;
    opts.keep_unread_answer = connection;
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    kmip_call call = KMIP_CALL_INIT;
    call.keep_unread_answer = call_keeps;
    kmip_discover_versions_request request = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
    kmip_discover_versions_response response = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
    kmip_error *error = NULL;
    CHECK(kmip_send_with(client, KMIP_OPERATION_DISCOVER_VERSIONS, &request, &call, &response,
                         &error) == KMIP_STATUS_INVALID_RESPONSE);
    kmip_client_free(client);
    return error;
}

/* An answer that cannot be read is kept only when asked, up to the limit,
 * and nothing but its own functions gives it. */
static void test_unread_answer(void)
{
    static const char json[] =
        "{\"tag\":\"ResponseMessage\",\"value\":[{\"tag\":\"NoSuchTag\",\"type\":"
        "\"TextString\",\"value\":\"hunter2\"}]}";

    /* Off by default: nothing, and the message and the hint do not have it. */
    kmip_error *got = unread(KMIP_ENCODING_JSON, 0, 0);
    CHECK(kmip_error_unread_answer(got).data == NULL);
    CHECK(kmip_error_unread_answer_length(got) == 0);
    CHECK(kmip_error_unread_answer_text(got) == NULL);
    CHECK(strstr(kmip_error_message(got), "hunter2") == NULL);
    CHECK(strstr(kmip_error_hint(got), "`keep_unread_answer` in `kmip_options`") != NULL);
    kmip_error_free(got);

    /* The connection keeps 12 bytes: the start, and the whole length. */
    got = unread(KMIP_ENCODING_JSON, 12, 0);
    kmip_bytes kept = kmip_error_unread_answer(got);
    CHECK(kept.len == 12 && memcmp(kept.data, json, 12) == 0);
    CHECK(kmip_error_unread_answer_length(got) == strlen(json));
    CHECK(kmip_error_unread_encoding(got) == KMIP_ENCODING_JSON);
    CHECK(strstr(kmip_error_unread_answer_text(got), "[truncated: 12 of") != NULL);
    /* A copy keeps it too. */
    kmip_error *copy = kmip_error_clone(got);
    CHECK(kmip_error_unread_answer(copy).len == 12);
    kmip_error_free(copy);
    kmip_error_free(got);

    /* A call comes first: all of it, or nothing. */
    got = unread(KMIP_ENCODING_JSON, 12, KMIP_UNREAD_ANSWER_MAX);
    kept = kmip_error_unread_answer(got);
    CHECK(kept.len == strlen(json) && memcmp(kept.data, json, kept.len) == 0);
    CHECK(strcmp(kmip_error_unread_answer_text(got), json) == 0);
    kmip_error_free(got);
    got = unread(KMIP_ENCODING_JSON, 12, -1);
    CHECK(kmip_error_unread_answer(got).data == NULL);
    kmip_error_free(got);

    /* TTLV that is not valid is kept as bytes, and as hexadecimal text. */
    got = unread(KMIP_ENCODING_TTLV, 64, 0);
    kept = kmip_error_unread_answer(got);
    CHECK(kept.len == 16 && kept.data[0] == 0x42 && kept.data[11] == 0xFF);
    CHECK(kmip_error_unread_encoding(got) == KMIP_ENCODING_TTLV);
    CHECK(strncmp(kmip_error_unread_answer_text(got), "42007B01", 8) == 0);
    kmip_error_free(got);

    /* The settings of a live connection carry it, and read it back. */
    kmip_settings settings = KMIP_SETTINGS_INIT;
    settings.keep_unread_answer = 5;
    kmip_options opts = options();
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    OK(kmip_client_set_settings(client, &settings, &error));
    kmip_settings read = KMIP_SETTINGS_INIT;
    OK(kmip_client_settings(client, &read, &error));
    CHECK(read.keep_unread_answer == 5);
    kmip_client_free(client);
}

/* Gets `id` from the server of answers about another object, with
 * `connection` on the connection and `call_checks` in the call (0: says
 * nothing), and gives the status. */
static kmip_status get_elsewhere(kmip_client *client, const char *id, uint32_t call_checks)
{
    kmip_call call = KMIP_CALL_INIT;
    call.identifier_check = call_checks;
    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier.text = id;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    kmip_error *error = NULL;
    kmip_status status = kmip_send_with(client, KMIP_OPERATION_GET, &get, &call, &got, &error);
    if (status == KMIP_STATUS_OK) {
        char other[256];
        snprintf(other, sizeof other, "%s-other", id);
        CHECK(strcmp(got.unique_identifier.text, other) == 0);
    } else {
        CHECK(strstr(kmip_error_message(error), id) != NULL);
        CHECK(strstr(kmip_error_hint(error), "KMIP_IDENTIFIER_CHECK_OFF") != NULL);
        char other[256];
        snprintf(other, sizeof other, "%s-other", id);
        /* The copy of an error has them after the first is freed. */
        kmip_error *copy = kmip_error_clone(error);
        kmip_error_free(error);
        error = copy;
        const kmip_error_values *values = kmip_error_get_values(error);
        CHECK(values != NULL);
        CHECK(strcmp(values->requested_identifier, id) == 0);
        CHECK(strcmp(values->answered_identifier, other) == 0);
        CHECK(values->waited_ms < 0 && values->server_versions.count == 0);
    }
    kmip_response_free(&got);
    kmip_error_free(error);
    return status;
}

/* What an error knows of a document or a profile that is wrong. */
static void test_error_values(void)
{
    /* A BatchCount, an integer, of 3 bytes. */
    static const uint8_t ttlv[] = {0x42, 0x00, 0x0D, 0x02, 0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0, 0};
    kmip_error *error = NULL;
    kmip_item *item = NULL;
    CHECK(kmip_item_decode(KMIP_ENCODING_TTLV, ttlv, sizeof ttlv, NULL, &item, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    const kmip_error_values *values = kmip_error_get_values(error);
    CHECK(values != NULL && values->ttlv_problem == KMIP_TTLV_PROBLEM_INVALID_LENGTH);
    CHECK(values->ttlv_value == 3 && values->found_type == KMIP_ITEM_TYPE_INTEGER);
    CHECK(values->ttlv_offset >= 0 && values->problem == NULL);
    kmip_error_free(error);
    error = NULL;

    static const char json[] = "{\"tag\":\"RequestMessage\",\"value\":["
                               "{\"tag\":\"BatchCount\",\"type\":\"Integer\",\"value\":\"x\"}]}";
    CHECK(kmip_item_decode(KMIP_ENCODING_JSON, (const uint8_t *)json, sizeof json - 1, NULL,
                           &item, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    values = kmip_error_get_values(error);
    CHECK(values != NULL && strcmp(values->item_path, "RequestMessage/BatchCount") == 0);
    CHECK(values->problem != NULL && values->ttlv_offset < 0);
    kmip_error_free(error);
    error = NULL;

    const kmip_profile *profile = NULL;
    CHECK(kmip_profile_find("Cosmian KMS", "1.0.0", &profile, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    values = kmip_error_get_values(error);
    CHECK(values != NULL && strcmp(values->product, "Cosmian KMS") == 0);
    CHECK(strcmp(values->product_version, "1.0.0") == 0);
    CHECK(values->product_versions.count > 0);
    kmip_error_free(error);
}

/* A response about another object than the request named is an error,
 * unless the connection or the call says not to compare. */
static void test_identifier_check(void)
{
    kmip_options opts = options();
    opts.port = (uint16_t)atoi(env("KMIP_TEST_OTHER_IDENTIFIER_PORT"));
    opts.version = KMIP_VERSION_2_1;
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    char *id = create_key(client, "elsewhere");
    if (id == NULL) {
        kmip_client_free(client);
        return;
    }
    CHECK(get_elsewhere(client, id, 0) == KMIP_STATUS_INVALID_RESPONSE);
    CHECK(get_elsewhere(client, id, KMIP_IDENTIFIER_CHECK_OFF) == KMIP_STATUS_OK);

    /* Off for the connection; a call still comes first. */
    kmip_settings settings = KMIP_SETTINGS_INIT;
    settings.identifier_check = KMIP_IDENTIFIER_CHECK_OFF;
    OK(kmip_client_set_settings(client, &settings, &error));
    kmip_settings read = KMIP_SETTINGS_INIT;
    OK(kmip_client_settings(client, &read, &error));
    CHECK(read.identifier_check == KMIP_IDENTIFIER_CHECK_OFF);
    CHECK(get_elsewhere(client, id, 0) == KMIP_STATUS_OK);
    CHECK(get_elsewhere(client, id, KMIP_IDENTIFIER_CHECK_MATCH) == KMIP_STATUS_INVALID_RESPONSE);
    kmip_client_free(client);

    /* The same from the options. */
    opts.identifier_check = KMIP_IDENTIFIER_CHECK_OFF;
    OK(kmip_connect(&opts, &client, &error));
    CHECK(get_elsewhere(client, id, 0) == KMIP_STATUS_OK);
    kmip_client_free(client);

    /* A number that is no choice is refused. */
    opts.identifier_check = 7;
    kmip_error *error = NULL;
    CHECK(kmip_connect(&opts, &client, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    free(id);
}

/* What a server says it is, from a client connected to it. */
static kmip_detected *detected_at(const char *port)
{
    kmip_options opts = options();
    opts.port = (uint16_t)atoi(env(port));
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    kmip_detected *detected = NULL;
    OK(kmip_profile_detect(client, &detected, &error));
    kmip_client_free(client);
    return detected;
}

/* What a completion of kmip_async_detect_profile keeps of the detection it
 * is lent: the profile, which lives as long as the program, and a copy of
 * the text. */
struct detected_async {
    kmip_status status;
    const kmip_profile *profile;
    char text[256];
};

static void on_detected(void *user, kmip_status status, const void *response,
                        const kmip_error *error)
{
    struct detected_async *kept = user;
    kept->status = status;
    CHECK((status == KMIP_STATUS_OK) == (response != NULL && error == NULL));
    if (response != NULL) {
        const kmip_detected *detected = response;
        kept->profile = kmip_detected_profile_at(detected, 0);
        snprintf(kept->text, sizeof kept->text, "%s", kmip_detected_text(detected));
    }
}

/* Which profile a server needs: only a suggestion. Loading a profile from
 * a file, or refusing it with the line and the key. */
static void test_profile_detect_and_load(void)
{
    kmip_error *error = NULL;
    const kmip_profile *cosmian = NULL;
    OK(kmip_profile_find("Cosmian KMS", "5.30.0", &cosmian, &error));
    CHECK(kmip_profile_built_in(cosmian));
    CHECK(kmip_profile_source(cosmian) != NULL && kmip_profile_source(NULL) == NULL);
    kmip_profile_identity identity = KMIP_PROFILE_IDENTITY_INIT;
    CHECK(kmip_profile_identifies(cosmian, &identity));
    CHECK(strcmp(identity.vendor_identification, "cosmian") == 0);
    CHECK(strcmp(identity.server_name, "Cosmian KMS") == 0 && identity.product_name == NULL);
    CHECK(identity.version_from == KMIP_VERSION_FROM_SERVER_VERSION);
    CHECK(!kmip_profile_identifies(NULL, &identity) && !kmip_profile_identifies(cosmian, NULL));

    /* A known product at a known version: its profile, applied to nothing. */
    kmip_detected *detected = detected_at("KMIP_TEST_COSMIAN_PORT");
    CHECK(strcmp(kmip_detected_vendor_identification(detected), "cosmian") == 0);
    CHECK(strcmp(kmip_detected_server_name(detected), "Cosmian KMS") == 0);
    CHECK(kmip_detected_product_name(detected) == NULL);
    CHECK(strcmp(kmip_detected_server_version(detected), "5.30.0") == 0);
    CHECK(strcmp(kmip_detected_version(detected), "5.30.0") == 0);
    CHECK(strcmp(kmip_detected_product(detected), "Cosmian KMS") == 0);
    CHECK(kmip_detected_profile_count(detected) == 1);
    CHECK(kmip_detected_profile_at(detected, 0) == cosmian);
    CHECK(kmip_detected_profile_at(detected, 1) == NULL);
    CHECK(kmip_detected_nearest(detected) == NULL);
    CHECK(strstr(kmip_detected_text(detected), "its profile: Cosmian KMS 5.30.0") != NULL);
    kmip_detected_free(detected);

    /* Another version: no profile, only the nearest older one. */
    detected = detected_at("KMIP_TEST_COSMIAN_NEXT_PORT");
    CHECK(kmip_detected_profile_count(detected) == 0);
    CHECK(kmip_detected_nearest(detected) == cosmian);
    CHECK(strstr(kmip_detected_text(detected), "only the program") != NULL);
    kmip_detected_free(detected);

    /* Through an asynchronous pool, without waiting: the same detection,
     * lent to the completion; freeing the pool waits for it. */
    kmip_options pool_options = options();
    pool_options.port = (uint16_t)atoi(env("KMIP_TEST_COSMIAN_PORT"));
    kmip_async_pool *pool = NULL;
    OK(kmip_async_pool_new(&pool_options, 1, NULL, &pool, &error));
    struct detected_async kept = {.status = KMIP_STATUS_INTERNAL};
    OK(kmip_async_detect_profile(pool, on_detected, &kept, &error));
    CHECK(kmip_async_detect_profile(pool, NULL, &kept, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;
    CHECK(kmip_async_detect_profile(NULL, on_detected, &kept, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;
    kmip_async_pool_free(pool);
    CHECK(kept.status == KMIP_STATUS_OK && kept.profile == cosmian);
    CHECK(strstr(kept.text, "its profile: Cosmian KMS 5.30.0") != NULL);

    /* A product no profile identifies, until its profile is loaded. */
    detected = detected_at("KMIP_TEST_EXAMPLE_PORT");
    CHECK(kmip_detected_product(detected) == NULL && kmip_detected_profile_count(detected) == 0);
    CHECK(strstr(kmip_detected_text(detected), "no profile identifies") != NULL);
    kmip_detected_free(detected);

    const kmip_profile *example = NULL;
    OK(kmip_profile_load_file(env("KMIP_TEST_PROFILE_FILE"), "1.2.0", &example, &error));
    CHECK(example != NULL && !kmip_profile_built_in(example));
    CHECK(strcmp(kmip_profile_product(example), "Example KMS") == 0);
    CHECK(strcmp(kmip_profile_name(example), "example_kms") == 0);
    CHECK(kmip_profile_vendor(example) == NULL);
    kmip_settings settings = KMIP_SETTINGS_INIT;
    OK(kmip_profile_settings(example, &settings, &error));
    CHECK(settings.mask_names == KMIP_MASK_NAMES_NUMBER);
    CHECK(settings.enumeration_names == KMIP_ENUMERATION_NAMES_HEXADECIMAL);
    /* Loaded again: the same profile; and the library lists it. */
    const kmip_profile *again = NULL;
    OK(kmip_profile_load_file(env("KMIP_TEST_PROFILE_FILE"), "1.2.0", &again, &error));
    CHECK(again == example);
    OK(kmip_profile_load_file(env("KMIP_TEST_PROFILE_FILE"), NULL, NULL, &error));
    const kmip_profile *found = NULL;
    OK(kmip_profile_find("example kms", "1.2.0", &found, &error));
    CHECK(found == example);
    CHECK(kmip_profile_at(kmip_profile_count() - 1) != NULL);
    OK(kmip_profile_check("Example KMS", "1.2.0", &error));

    detected = detected_at("KMIP_TEST_EXAMPLE_PORT");
    CHECK(kmip_detected_profile_at(detected, 0) == example);
    kmip_detected_free(detected);

    /* A connection with it, by name, as with a built-in one. */
    kmip_options opts = options();
    opts.port = (uint16_t)atoi(env("KMIP_TEST_EXAMPLE_PORT"));
    opts.profile_product = "Example KMS";
    opts.profile_version = "1.2.0";
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    OK(kmip_client_settings(client, &settings, &error));
    CHECK(settings.mask_names == KMIP_MASK_NAMES_NUMBER);

    /* Identifying an answer the program has. */
    const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_SERVER_INFORMATION};
    kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
    query.query_functions.items = functions;
    query.query_functions.count = 1;
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    OK(kmip_query(client, &query, &answer, &error));
    OK(kmip_profile_identify(&answer, &detected, &error));
    CHECK(kmip_detected_profile_at(detected, 0) == example);
    kmip_detected_free(detected);
    kmip_response_free(&answer);
    kmip_client_free(client);
    CHECK(kmip_profile_identify(NULL, &detected, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;

    /* Refused: where, and why. */
    const char *never = "format: 1\n"
                        "product: Bad KMS\n"
                        "versions: [\"1.0.0\"]\n"
                        "source: a test\n"
                        "settings:\n"
                        "  - setting: identifier_check\n"
                        "    value: off\n"
                        "    since: \"1.0.0\"\n"
                        "    note: {date: 2026-12-10, change: c, reason: r, standard: s, evidence: e}\n";
    CHECK(kmip_profile_validate(never, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "line 6") != NULL);
    CHECK(strstr(kmip_error_message(error), "settings[0].setting") != NULL);
    CHECK(strstr(kmip_error_message(error), "never") != NULL);
    const kmip_error_values *values = kmip_error_get_values(error);
    CHECK(values != NULL && values->profile_line == 6 && values->profile_column > 0);
    CHECK(strcmp(values->profile_key, "settings[0].setting") == 0);
    CHECK(values->profile_file == NULL && values->waited_ms < 0);
    kmip_error_free(error);
    error = NULL;
    CHECK(kmip_profile_load_text(never, NULL, NULL, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;
    CHECK(kmip_profile_load_file("/no/such/profile.yaml", NULL, NULL, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "/no/such/profile.yaml") != NULL);
    kmip_error_free(error);
    error = NULL;
    CHECK(kmip_profile_load_text(NULL, NULL, NULL, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;
    /* Arguments that are wrong load nothing: a version without the place
     * for the profile, or a version that is not UTF-8. */
    const char *valid = "format: 1\n"
                        "product: Unloaded KMS\n"
                        "versions: [\"1.0.0\"]\n"
                        "source: a test\n"
                        "settings: []\n";
    OK(kmip_profile_validate(valid, &error));
    size_t before = kmip_profile_count();
    CHECK(kmip_profile_load_text(valid, "1.0.0", NULL, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;
    CHECK(kmip_profile_load_text(valid, "\xff", &again, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;
    CHECK(kmip_profile_load_file(env("KMIP_TEST_PROFILE_FILE"), "1.2.0", NULL, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;
    CHECK(kmip_profile_count() == before);
    CHECK(kmip_profile_find("Unloaded KMS", "1.0.0", &found, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;
    /* A version the file does not have. */
    CHECK(kmip_profile_load_file(env("KMIP_TEST_PROFILE_FILE"), "9.9.9", &again, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    /* Those it has are in the values, as when one is looked for. */
    values = kmip_error_get_values(error);
    CHECK(values != NULL && values->product_versions.count > 0);
    CHECK(values != NULL && strcmp(values->product_version, "9.9.9") == 0);
    kmip_error_free(error);
}

/* A server that answers a byte at a time keeps every read within
 * `timeout_ms`; only `exchange_timeout_ms` stops it, with
 * KMIP_STATUS_TIMEOUT. */
static void test_exchange_timeout(void)
{
    kmip_options opts = options();
    opts.port = (uint16_t)atoi(env("KMIP_TEST_TRICKLING_PORT"));
    opts.version = KMIP_VERSION_2_1;
    opts.timeout_ms = 5000;
    opts.exchange_timeout_ms = 300;
    kmip_retry never = KMIP_RETRY_INIT;
    never.attempts = 0;
    opts.retry = &never;
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    kmip_call call = KMIP_CALL_INIT;
    kmip_discover_versions_request request = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
    kmip_discover_versions_response response = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
    kmip_error *error = NULL;
    time_t started = time(NULL);
    CHECK(kmip_send_with(client, KMIP_OPERATION_DISCOVER_VERSIONS, &request, &call, &response,
                         &error) == KMIP_STATUS_TIMEOUT);
    CHECK(time(NULL) - started < 3);
    kmip_error_free(error);
    kmip_client_free(client);

    /* The same limit for one call, on a connection without one. */
    opts.exchange_timeout_ms = -1;
    OK(kmip_connect(&opts, &client, &error));
    call.exchange_timeout_ms = 300;
    error = NULL;
    started = time(NULL);
    CHECK(kmip_send_with(client, KMIP_OPERATION_DISCOVER_VERSIONS, &request, &call, &response,
                         &error) == KMIP_STATUS_TIMEOUT);
    CHECK(time(NULL) - started < 3);
    kmip_error_free(error);
    kmip_client_free(client);
}

/* Whether two items are the same in TTLV. */
static bool same_item(const kmip_item *a, const kmip_item *b)
{
    kmip_buffer left = KMIP_BUFFER_INIT, right = KMIP_BUFFER_INIT;
    kmip_error *failure = NULL;
    bool same = a != NULL && b != NULL &&
                kmip_item_encode(a, KMIP_ENCODING_TTLV, NULL, &left, &failure) == KMIP_STATUS_OK &&
                kmip_item_encode(b, KMIP_ENCODING_TTLV, NULL, &right, &failure) == KMIP_STATUS_OK &&
                left.len == right.len && memcmp(left.data, right.data, left.len) == 0;
    kmip_error_free(failure);
    kmip_buffer_free(&left);
    kmip_buffer_free(&right);
    return same;
}

/* The structures made from named fields are what building them by hand gives. */
static void test_structures_from_named_fields(void)
{
    /* Cryptographic Parameters, in the order of the specification whatever the order given. */
    int32_t tag_length = 16;
    kmip_cryptographic_parameters gcm = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    gcm.block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_GCM;
    gcm.cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_AES;
    gcm.tag_length = &tag_length;
    kmip_item *named = kmip_item_cryptographic_parameters(&gcm);
    kmip_item *by_hand = kmip_item_structure(KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS);
    kmip_item_add(by_hand, kmip_item_enumeration(KMIP_TAG_BLOCK_CIPHER_MODE,
                                                 KMIP_BLOCK_CIPHER_MODE_GCM));
    kmip_item_add(by_hand, kmip_item_enumeration(KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                                 KMIP_CRYPTOGRAPHIC_ALGORITHM_AES));
    kmip_item_add(by_hand, kmip_item_integer(KMIP_TAG_TAG_LENGTH, 16));
    CHECK(same_item(named, by_hand));
    kmip_item_free(named);
    kmip_item_free(by_hand);

    /* Without its size, refused. */
    kmip_cryptographic_parameters unsized = {0};
    CHECK(kmip_item_cryptographic_parameters(&unsized) == NULL);

    /* A symmetric key for Register, as abi.c builds one by hand. */
    static const uint8_t bytes[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    named = kmip_item_symmetric_key(kmip_item_key_block(
        KMIP_KEY_FORMAT_TYPE_RAW, bytes, sizeof bytes, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 128));
    by_hand = symmetric_key();
    CHECK(same_item(named, by_hand));
    kmip_item_free(named);
    kmip_item_free(by_hand);
    /* A null block: nothing, and nothing leaks. */
    CHECK(kmip_item_symmetric_key(NULL) == NULL);

    /* Revocation Reason, with and without its message. */
    named = kmip_item_revocation_reason(KMIP_REVOCATION_REASON_CODE_KEY_COMPROMISE, "lost");
    by_hand = kmip_item_structure(KMIP_TAG_REVOCATION_REASON);
    kmip_item_add(by_hand, kmip_item_enumeration(KMIP_TAG_REVOCATION_REASON_CODE,
                                                 KMIP_REVOCATION_REASON_CODE_KEY_COMPROMISE));
    kmip_item_add(by_hand, kmip_item_text(KMIP_TAG_REVOCATION_MESSAGE, "lost"));
    CHECK(same_item(named, by_hand));
    kmip_item_free(named);
    kmip_item_free(by_hand);
    named = kmip_item_revocation_reason(KMIP_REVOCATION_REASON_CODE_UNSPECIFIED, NULL);
    CHECK(named != NULL && kmip_item_count(named) == 1);
    kmip_item_free(named);

    /* Name: a structure of value and type. */
    named = kmip_item_name("backups");
    CHECK(named != NULL && kmip_item_tag(named) == KMIP_TAG_NAME && kmip_item_count(named) == 2);
    kmip_item_free(named);

    /* Cosmian's Certificate Attributes: every one of the 24 fields, the empty ones too. */
    kmip_cosmian_certificate_attributes subject = KMIP_COSMIAN_CERTIFICATE_ATTRIBUTES_INIT;
    subject.subject_cn = "www.example.com";
    named = kmip_item_cosmian_certificate_attributes(&subject);
    CHECK(named != NULL && kmip_item_tag(named) == KMIP_COSMIAN_TAG_CERTIFICATE_ATTRIBUTES);
    CHECK(kmip_item_count(named) == 24);
    kmip_bytes cn = kmip_item_get_text(kmip_item_child(named, KMIP_TAG_CERTIFICATE_SUBJECT_CN));
    CHECK(cn.len == 15 && memcmp(cn.data, "www.example.com", 15) == 0);
    kmip_item_free(named);

    /* Protocol versions: read as one number, written as people do. */
    kmip_item *version = kmip_item_structure(KMIP_TAG_PROTOCOL_VERSION);
    kmip_item_add(version, kmip_item_integer(KMIP_TAG_PROTOCOL_VERSION_MAJOR, 1));
    kmip_item_add(version, kmip_item_integer(KMIP_TAG_PROTOCOL_VERSION_MINOR, 4));
    uint32_t number = 0;
    CHECK(kmip_item_get_protocol_version(version, &number) && number == 0x0104);
    CHECK(strcmp(kmip_version_name(number), "1.4") == 0);
    CHECK(strcmp(kmip_version_name(KMIP_VERSION_2_1), "2.1") == 0);
    CHECK(kmip_version_name(0x10000) == NULL);
    CHECK(!kmip_item_get_protocol_version(by_hand = kmip_item_name("x"), &number));
    kmip_item_free(by_hand);
    kmip_item_free(version);
}

/* The line of an attribute in tests/attributes.txt, beside this folder: its
 * value and, in hexadecimal, the item Rust writes. */
static void attribute_line(const char *name, char line[4096], char **value, char **hex)
{
    char path[4096];
    snprintf(path, sizeof path, "%s", __FILE__);
    snprintf(strrchr(path, '/'), 32, "/../attributes.txt");
    FILE *file = fopen(path, "r");
    size_t len = strlen(name);
    *value = *hex = NULL;
    while (file != NULL && *hex == NULL && fgets(line, 4096, file) != NULL) {
        if (strncmp(line, name, len) == 0 && line[len] == '\t') {
            line[strcspn(line, "\r\n")] = '\0';
            *hex = strrchr(line, '\t');
            *(*hex)++ = '\0';
            *value = strrchr(line, '\t') + 1;
        }
    }
    if (file != NULL) {
        fclose(file);
    }
    if (*hex == NULL) {
        fprintf(stderr, "%s has no line in %s\n", name, path);
        exit(1);
    }
}

/* The only attribute of the list is the item with these bytes. */
static bool one_attribute_is(const kmip_attributes *attributes, const char *hex)
{
    kmip_buffer bytes = KMIP_BUFFER_INIT;
    OK(kmip_item_encode(kmip_attributes_at(attributes, 0), KMIP_ENCODING_TTLV, NULL, &bytes,
                        &error));
    bool same = kmip_attributes_count(attributes) == 1 && strlen(hex) == bytes.len * 2;
    for (size_t index = 0; same && index < bytes.len; index++) {
        char digits[3];
        snprintf(digits, sizeof digits, "%02X", bytes.data[index]);
        same = memcmp(digits, hex + index * 2, 2) == 0;
    }
    kmip_buffer_free(&bytes);
    return same;
}

static kmip_item *item_of_hex(const char *hex)
{
    uint8_t bytes[2048];
    size_t len = strlen(hex) / 2;
    for (size_t index = 0; index < len; index++) {
        char digits[3] = {hex[index * 2], hex[index * 2 + 1], '\0'};
        bytes[index] = (uint8_t)strtoul(digits, NULL, 16);
    }
    kmip_item *item = NULL;
    OK(kmip_item_decode(KMIP_ENCODING_TTLV, bytes, len, NULL, &item, &error));
    return item;
}

/* Every attribute by its name: added, compared with what Rust writes, read. */
static void test_attribute_names(void)
{
    char line[4096], *value, *hex;
#define ATTRIBUTE(name, body)                             \
    {                                                     \
        attribute_line(#name, line, &value, &hex);        \
        kmip_attributes *list = kmip_attributes_new();    \
        body CHECK(one_attribute_is(list, hex));          \
        kmip_attributes_free(list);                       \
    }
#define NUMBER(name, snake, type)                                                    \
    ATTRIBUTE(name, type number = 0; type given = (type)strtoll(value, NULL, 10);    \
              CHECK(!kmip_attributes_get_##snake(list, &number));                    \
              CHECK(kmip_attributes_add_##snake(list, given));                       \
              CHECK(kmip_attributes_get_##snake(list, &number) && number == given);)
#define BOOLEAN(name, snake)                                                         \
    ATTRIBUTE(name, bool is = false; CHECK(!kmip_attributes_get_##snake(list, &is)); \
              CHECK(kmip_attributes_add_##snake(list, true));                        \
              CHECK(kmip_attributes_get_##snake(list, &is) && is);)
#define TEXT(name, snake)                                                            \
    ATTRIBUTE(name, CHECK(kmip_attributes_copy_##snake(list) == NULL);               \
              CHECK(kmip_attributes_add_##snake(list, value));                       \
              char *text = kmip_attributes_copy_##snake(list);                       \
              CHECK(text != NULL && strcmp(text, value) == 0);                       \
              kmip_string_free(text);)
#define BYTES(name, snake)                                                           \
    ATTRIBUTE(name, CHECK(kmip_attributes_get_##snake(list).data == NULL);           \
              CHECK(kmip_attributes_add_##snake(list, (const uint8_t *)"\1\2\377", 3)); \
              kmip_bytes bytes = kmip_attributes_get_##snake(list);                  \
              CHECK(bytes.len == 3 && memcmp(bytes.data, "\1\2\377", 3) == 0);)
#define STRUCTURE(name, snake, type)                                                 \
    ATTRIBUTE(name, type given; type read; bool found = true;                        \
              memset(&given, 0, sizeof given); given.size = sizeof given;            \
              memset(&read, 0, sizeof read); read.size = sizeof read;                \
              OK(kmip_attributes_get_##snake(list, &read, &found, &error));          \
              CHECK(!found);                                                         \
              kmip_item *item = item_of_hex(hex);                                    \
              OK(type##_from_item(item, &given, &error)); kmip_item_free(item);      \
              OK(kmip_attributes_add_##snake(list, &given, &error));                 \
              OK(kmip_attributes_get_##snake(list, &read, &found, &error));          \
              CHECK(found);                                                          \
              REFUSED(kmip_attributes_get_##snake(list, &given, NULL, &error));      \
              REFUSED(kmip_attributes_get_##snake(list, NULL, &found, &error));      \
              kmip_attributes *again = kmip_attributes_new();                        \
              OK(kmip_attributes_add_##snake(again, &read, &error));                 \
              CHECK(one_attribute_is(again, hex)); kmip_attributes_free(again);      \
              type##_free(&given); type##_free(&read);)
#include "attributes.inc"
#undef ATTRIBUTE
#undef NUMBER
#undef BOOLEAN
#undef TEXT
#undef BYTES
#undef STRUCTURE

    /* As another type, it is not there: its item is. */
    kmip_attributes *list = kmip_attributes_new();
    int64_t date = 7;
    CHECK(kmip_attributes_add_text(list, KMIP_TAG_ACTIVATION_DATE, "soon"));
    CHECK(!kmip_attributes_get_activation_date(list, &date) && date == 7);
    /* A structure that lacks a field says which, and nothing is added. */
    kmip_usage_limits limits = KMIP_USAGE_LIMITS_INIT;
    kmip_error *why = NULL;
    CHECK(kmip_attributes_add_usage_limits(list, &limits, &why) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(why != NULL && strstr(kmip_error_message(why), "unit") != NULL);
    CHECK(kmip_attributes_count(list) == 1);
    kmip_error_free(why);
    /* So does a list that is null. */
    limits.unit = KMIP_USAGE_LIMITS_UNIT_BYTE;
    REFUSED_UNSENT(kmip_attributes_add_usage_limits(NULL, &limits, &error), "list of attributes");
    kmip_attributes_free(list);
}

static void never_asked(void *user, const uint8_t *request, size_t len, kmip_reply *reply)
{
    (void)request;
    (void)len;
    (void)reply;
    (*(int *)user)++;
}

/* An item read with more levels than a message is sent with is made again
 * level by level, as the bindings do, and described; a request with it fails
 * before anything is sent, and says why. */
static void test_deep_items(void)
{
    kmip_item *whole = nested(128);
    CHECK(whole != NULL);
    kmip_item *outer = kmip_item_structure(KMIP_TAG_ATTRIBUTE_VALUE);
    CHECK(!kmip_item_add(outer, kmip_item_clone(whole)));
    kmip_item_free(outer);
    char *described = kmip_item_describe(whole, NULL);
    CHECK(described != NULL);
    kmip_string_free(described);
    kmip_item_free(whole);

    int asked = 0;
    kmip_transport transport = KMIP_TRANSPORT_INIT;
    transport.user = &asked;
    transport.exchange = never_asked;
    kmip_client *client = NULL;
    OK(kmip_client_over(&transport, KMIP_VERSION_2_1, &client, &error));
    kmip_attributes *list = kmip_attributes_new();
    kmip_item *deep = nested(70);
    kmip_vendor_attribute vendor = KMIP_VENDOR_ATTRIBUTE_INIT;
    vendor.vendor_identification = "x";
    vendor.attribute_name = "y";
    vendor.attribute_value = deep;
    kmip_item *attribute = NULL;
    OK(kmip_vendor_attribute_to_item(&vendor, &attribute, &error));
    CHECK(kmip_attributes_add_item(list, attribute));
    kmip_item_free(deep);
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = list;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    kmip_error *why = NULL;
    CHECK(kmip_create(client, &request, &created, &why) == KMIP_STATUS_INVALID_REQUEST);
    CHECK(strstr(kmip_error_message(why), "nested deeper than 64 levels") != NULL);
    CHECK(kmip_error_nothing_was_sent(why) && asked == 0);
    kmip_error_free(why);
    kmip_attributes_free(list);
    kmip_client_free(client);
}

/* The structures of KMIP as structures of C (KMIP_TYPE_*): what the samples
 * of `types.rs`, which has one of each, cannot say. */
static void test_types(void)
{
    /* One inside another, by its address, and what it says read back. */
    kmip_cryptographic_parameters key_wrap = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    key_wrap.block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_NISTKEYWRAP;
    kmip_key_information with = KMIP_KEY_INFORMATION_INIT;
    with.unique_identifier.text = "wrapping-key";
    with.cryptographic_parameters = &key_wrap;
    kmip_key_wrapping_specification wrapping = KMIP_KEY_WRAPPING_SPECIFICATION_INIT;
    wrapping.encryption_key_information = &with;
    kmip_item *item = NULL;
    kmip_error *why = NULL;
    /* A required field that is absent is named, wherever it is. */
    CHECK(kmip_key_wrapping_specification_to_item(&wrapping, &item, &why) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(item == NULL && why != NULL &&
          strstr(kmip_error_message(why), "wrapping_method: is required") != NULL);
    kmip_error_free(why);
    why = NULL;
    wrapping.wrapping_method = KMIP_WRAPPING_METHOD_ENCRYPT;
    with.unique_identifier.text = NULL;
    CHECK(kmip_key_wrapping_specification_to_item(&wrapping, &item, &why) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(why != NULL && strstr(kmip_error_message(why),
                                "encryption_key_information: unique_identifier: is required"));
    kmip_error_free(why);
    why = NULL;
    with.unique_identifier.text = "wrapping-key";
    OK(kmip_key_wrapping_specification_to_item(&wrapping, &item, &error));
    CHECK(kmip_item_tag(item) == KMIP_TAG_KEY_WRAPPING_SPECIFICATION);
    /* Freed by mistake: the program's own is left alone. */
    kmip_key_wrapping_specification_free(&wrapping);
    kmip_key_wrapping_specification read = KMIP_KEY_WRAPPING_SPECIFICATION_INIT;
    OK(kmip_key_wrapping_specification_from_item(item, &read, &error));
    kmip_item_free(item);
    item = NULL;
    /* What was read is its own, whatever became of the item. */
    CHECK(read.wrapping_method == KMIP_WRAPPING_METHOD_ENCRYPT);
    CHECK(read.mac_signature_key_information == NULL && read.attribute_names.count == 0);
    CHECK(read.encryption_key_information != NULL &&
          strcmp(read.encryption_key_information->unique_identifier.text, "wrapping-key") == 0 &&
          read.encryption_key_information->cryptographic_parameters->block_cipher_mode ==
              KMIP_BLOCK_CIPHER_MODE_NISTKEYWRAP);
    kmip_key_wrapping_specification_free(&read);
    kmip_key_wrapping_specification_free(&read);

    /* One whose item may have two tags keeps the one it was read with: alone,
     * and from inside another. The field it is given in decides, not its tag. */
    const uint32_t tags[] = {KMIP_TAG_ENCRYPTION_KEY_INFORMATION,
                             KMIP_TAG_MAC_SIGNATURE_KEY_INFORMATION};
    wrapping.mac_signature_key_information = &with;
    OK(kmip_key_wrapping_specification_to_item(&wrapping, &item, &error));
    OK(kmip_key_wrapping_specification_from_item(item, &read, &error));
    const kmip_key_information *both[] = {read.encryption_key_information,
                                          read.mac_signature_key_information};
    for (size_t i = 0; i < 2; i++) {
        kmip_item *one = NULL;
        OK(kmip_key_information_to_item(both[i], &one, &error));
        CHECK(kmip_item_tag(one) == tags[i]);
        kmip_key_information alone = KMIP_KEY_INFORMATION_INIT;
        OK(kmip_key_information_from_item(one, &alone, &error));
        kmip_item_free(one);
        one = NULL;
        OK(kmip_key_information_to_item(&alone, &one, &error));
        CHECK(kmip_item_tag(one) == tags[i]);
        kmip_item_free(one);
        kmip_key_information_free(&alone);
    }
    kmip_item_free(item);
    item = NULL;
    wrapping.encryption_key_information = read.mac_signature_key_information;
    wrapping.mac_signature_key_information = NULL;
    OK(kmip_key_wrapping_specification_to_item(&wrapping, &item, &error));
    CHECK(kmip_item_find(item, KMIP_TAG_ENCRYPTION_KEY_INFORMATION) != NULL);
    CHECK(kmip_item_find(item, KMIP_TAG_MAC_SIGNATURE_KEY_INFORMATION) == NULL);
    kmip_item_free(item);
    item = NULL;
    kmip_key_wrapping_specification_free(&read);
    /* A tag that neither is. */
    with.tag = KMIP_TAG_KEY_BLOCK;
    CHECK(kmip_key_information_to_item(&with, &item, &why) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(item == NULL && why != NULL &&
          strstr(kmip_error_message(why), "tag: is not one its item may have") != NULL);
    kmip_error_free(why);
    why = NULL;

    /* A value nobody defines yet is its number, there and back. */
    kmip_usage_limits limits = KMIP_USAGE_LIMITS_INIT;
    limits.total = 1000;
    limits.unit = 0x7F;
    OK(kmip_usage_limits_to_item(&limits, &item, &error));
    kmip_usage_limits back = KMIP_USAGE_LIMITS_INIT;
    OK(kmip_usage_limits_from_item(item, &back, &error));
    CHECK(back.total == 1000 && back.count == NULL && back.unit == 0x7F);
    kmip_usage_limits_free(&back);

    /* A field the structure has no place for, one twice and the item of
     * another structure: refused, naming it, and nothing is written. */
    CHECK(kmip_item_add(item, kmip_item_text(KMIP_TAG_COMMENT, "new")));
    back.total = 7;
    CHECK(kmip_usage_limits_from_item(item, &back, &why) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(why != NULL && strstr(kmip_error_message(why), "Comment") != NULL);
    CHECK(back.total == 7 && back.owner == NULL);
    kmip_error_free(why);
    why = NULL;
    kmip_item_free(item);
    item = kmip_item_structure(KMIP_TAG_NONCE);
    for (int time = 0; time < 2; time++) {
        kmip_item_add(item, kmip_item_bytes(KMIP_TAG_NONCE_ID, (const uint8_t *)"id", 2));
    }
    kmip_item_add(item, kmip_item_bytes(KMIP_TAG_NONCE_VALUE, (const uint8_t *)"value", 5));
    kmip_nonce nonce = KMIP_NONCE_INIT;
    CHECK(kmip_nonce_from_item(item, &nonce, &why) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(why != NULL && strstr(kmip_error_message(why), "Nonce ID") != NULL);
    kmip_error_free(why);
    why = NULL;
    CHECK(kmip_usage_limits_from_item(item, &back, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_item_free(item);
    item = NULL;

    /* A field that is missing is told from one that is not expected. */
    for (int extra = 0; extra < 2; extra++) {
        item = kmip_item_structure(KMIP_TAG_NAME);
        if (extra) {
            kmip_item_add(item, kmip_item_text(KMIP_TAG_NAME_VALUE, "a"));
            kmip_item_add(item, kmip_item_enumeration(KMIP_TAG_NAME_TYPE, 1));
            kmip_item_add(item, kmip_item_text(KMIP_TAG_COMMENT, "b"));
        }
        kmip_name of = KMIP_NAME_INIT;
        CHECK(kmip_name_from_item(item, &of, &why) == KMIP_STATUS_INVALID_ARGUMENT);
        const kmip_error_values *values = kmip_error_get_values(why);
        CHECK(values != NULL && values->parent_tag == KMIP_TAG_NAME);
        CHECK(values->tag == (extra ? KMIP_TAG_COMMENT : KMIP_TAG_NAME_VALUE));
        CHECK(values->missing == !extra && values->unexpected == extra);
        kmip_error_free(why);
        why = NULL;
        kmip_item_free(item);
        item = NULL;
    }

    /* A text with a zero byte does not become a shorter one. */
    const char *zero = "{\"tag\":\"Name\",\"value\":["
                       "{\"tag\":\"NameValue\",\"type\":\"TextString\",\"value\":\"a\\u0000b\"},"
                       "{\"tag\":\"NameType\",\"type\":\"Enumeration\",\"value\":\"0x00000001\"}]}";
    OK(kmip_item_decode(KMIP_ENCODING_JSON, (const uint8_t *)zero, strlen(zero), NULL, &item,
                        &error));
    kmip_name name = KMIP_NAME_INIT;
    REFUSED(kmip_name_from_item(item, &name, &error));
    kmip_item_free(item);
    item = NULL;

    /* A transparent key: its numbers in their structure, inside the block,
     * inside the object. */
    static const uint8_t modulus[] = {0x00, 0xC1, 0x02, 0x03}, exponent[] = {0x01, 0x00, 0x01};
    kmip_transparent_rsa_public_key numbers = KMIP_TRANSPARENT_RSA_PUBLIC_KEY_INIT;
    numbers.modulus = (kmip_bytes){modulus, sizeof modulus};
    numbers.public_exponent = (kmip_bytes){exponent, sizeof exponent};
    kmip_item *material = NULL;
    OK(kmip_transparent_rsa_public_key_to_item(&numbers, &material, &error));
    kmip_key_block block = KMIP_KEY_BLOCK_INIT;
    block.key_format_type = KMIP_KEY_FORMAT_TYPE_TRANSPARENT_RSA_PUBLIC_KEY;
    block.key_material_structure = material;
    kmip_public_key public_key = KMIP_PUBLIC_KEY_INIT;
    public_key.key_block = &block;
    OK(kmip_public_key_to_item(&public_key, &item, &error));
    kmip_public_key key = KMIP_PUBLIC_KEY_INIT;
    OK(kmip_public_key_from_item(item, &key, &error));
    CHECK(key.key_block->key_material.data == NULL);
    kmip_transparent_rsa_public_key same = KMIP_TRANSPARENT_RSA_PUBLIC_KEY_INIT;
    OK(kmip_transparent_rsa_public_key_from_item(key.key_block->key_material_structure, &same,
                                                 &error));
    /* The bytes are those given: only the message pads them. */
    CHECK(same.modulus.len == 4 && memcmp(same.modulus.data, modulus, 4) == 0);
    kmip_transparent_rsa_public_key_free(&same);
    kmip_public_key_free(&key);
    kmip_item_free(item);
    item = NULL;
    /* A key that is in two forms is none. */
    block.key_material = (kmip_bytes){modulus, sizeof modulus};
    CHECK(kmip_public_key_to_item(&public_key, &item, NULL) == KMIP_STATUS_INVALID_REQUEST);
    kmip_item_free(material);

    /* What the caller must give. */
    kmip_nonce unsized = {0};
    REFUSED(kmip_nonce_to_item(&unsized, &item, &error));
    REFUSED(kmip_nonce_to_item(NULL, &item, &error));
    REFUSED(kmip_nonce_to_item(&nonce, NULL, &error));
    REFUSED(kmip_nonce_from_item(NULL, &nonce, &error));
    REFUSED(kmip_type_to_item(9999, &nonce, &item, &error));
    CHECK(item == NULL);
    kmip_nonce_free(NULL);
    kmip_type_free(9999, &nonce);
}

/* The preview of `request` of `operation` on `client`; the caller frees it
 * (kmip_string_free). */
static char *preview(kmip_client *client, uint32_t operation, const void *request)
{
    char *text = NULL;
    OK(kmip_request_preview(client, operation, request, NULL, &text, &error));
    CHECK(text != NULL);
    return text;
}

/* The shortcuts of Rust that fill more than their arguments (docs/shortcuts.md):
 * the request each fills is the one written by hand, and it is sent as any other. */
static void test_shortcuts(void)
{
    kmip_options opts = options();
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    if (client == NULL) {
        return;
    }
    const uint32_t usage =
        KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT | KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT;

    /* create_aes_key(256).name("k").usage(...): algorithm and length first, whatever the
     * list had already, then what the program adds. */
    kmip_attributes *attributes = kmip_attributes_new();
    CHECK(kmip_attributes_add_name(attributes, "abi-shortcut", 0));
    kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
    OK(kmip_create_request_set_aes_key(&create, attributes, 256, &error));
    CHECK(kmip_attributes_add_usage(attributes, usage));
    CHECK(create.object_type == KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
    CHECK(create.attributes == attributes);
    CHECK(kmip_attributes_count(attributes) == 4);
    CHECK(kmip_item_tag(kmip_attributes_at(attributes, 0)) == KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM);
    CHECK(kmip_item_tag(kmip_attributes_at(attributes, 1)) == KMIP_TAG_CRYPTOGRAPHIC_LENGTH);
    CHECK(kmip_item_tag(kmip_attributes_at(attributes, 2)) == KMIP_TAG_NAME);

    kmip_attributes *by_hand = kmip_attributes_new();
    CHECK(kmip_attributes_add_enumeration(by_hand, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                          KMIP_CRYPTOGRAPHIC_ALGORITHM_AES));
    CHECK(kmip_attributes_add_integer(by_hand, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256));
    CHECK(kmip_attributes_add_name(by_hand, "abi-shortcut", 0));
    CHECK(kmip_attributes_add_mask(by_hand, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, usage));
    kmip_create_request written = KMIP_CREATE_REQUEST_INIT;
    written.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    written.attributes = by_hand;
    char *shortcut_text = preview(client, KMIP_OPERATION_CREATE, &create);
    char *hand_text = preview(client, KMIP_OPERATION_CREATE, &written);
    CHECK(strcmp(shortcut_text, hand_text) == 0);
    kmip_string_free(shortcut_text);
    kmip_string_free(hand_text);

    /* Sent as any request. */
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    OK(kmip_create(client, &create, &created, &error));
    if (created.owner != NULL) {
        CHECK(created.object_type == KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
        destroy_key(client, created.unique_identifier.text);
    }
    kmip_response_free(&created);

    /* create_symmetric_key: another algorithm. */
    kmip_attributes *hmac = kmip_attributes_new();
    kmip_create_request create_hmac = KMIP_CREATE_REQUEST_INIT;
    OK(kmip_create_request_set_symmetric_key(&create_hmac, hmac,
                                             KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA256, 256,
                                             &error));
    uint32_t algorithm = 0;
    CHECK(kmip_item_get_enumeration(kmip_attributes_get(hmac, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM),
                                    &algorithm) &&
          algorithm == KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA256);
    kmip_attributes_free(hmac);

    /* What is refused, before anything is sent. */
    kmip_create_request unsized = {0};
    kmip_error *refused = NULL;
    CHECK(kmip_create_request_set_aes_key(&unsized, attributes, 256, &refused) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(refused != NULL && strstr(kmip_error_message(refused), "_INIT") != NULL);
    kmip_error_free(refused);
    CHECK(kmip_create_request_set_aes_key(&create, NULL, 256, NULL) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_create_request_set_symmetric_key(&create, attributes, 0, 256, NULL) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_attributes_free(attributes);
    kmip_attributes_free(by_hand);

    /* create_key_pair(RSA, 2048).usage(SIGN, VERIFY): the common attributes. */
    kmip_attributes *common = kmip_attributes_new();
    kmip_attributes *for_private = kmip_attributes_new();
    kmip_attributes *for_public = kmip_attributes_new();
    kmip_create_key_pair_request pair = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
    OK(kmip_create_key_pair_request_set_algorithm(&pair, common, KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA,
                                                   2048, &error));
    CHECK(kmip_attributes_add_usage(for_private, KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN));
    CHECK(kmip_attributes_add_usage(for_public, KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY));
    pair.private_key_attributes = for_private;
    pair.public_key_attributes = for_public;
    CHECK(pair.common_attributes == common && kmip_attributes_count(common) == 2);
    kmip_attributes *common_by_hand = kmip_attributes_new();
    CHECK(kmip_attributes_add_enumeration(common_by_hand, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                          KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA));
    CHECK(kmip_attributes_add_integer(common_by_hand, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 2048));
    kmip_create_key_pair_request pair_by_hand = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
    pair_by_hand.common_attributes = common_by_hand;
    pair_by_hand.private_key_attributes = for_private;
    pair_by_hand.public_key_attributes = for_public;
    shortcut_text = preview(client, KMIP_OPERATION_CREATE_KEY_PAIR, &pair);
    hand_text = preview(client, KMIP_OPERATION_CREATE_KEY_PAIR, &pair_by_hand);
    CHECK(strcmp(shortcut_text, hand_text) == 0);
    kmip_string_free(shortcut_text);
    kmip_string_free(hand_text);
    kmip_attributes_free(common);
    kmip_attributes_free(common_by_hand);
    kmip_attributes_free(for_private);
    kmip_attributes_free(for_public);

    /* register(object): the object type is the object's. */
    kmip_item *key = symmetric_key();
    CHECK(kmip_item_object_type(key) == KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
    CHECK(kmip_item_object_type(NULL) == 0);
    kmip_item *not_an_object = kmip_item_name("x");
    CHECK(kmip_item_object_type(not_an_object) == 0);
    kmip_attributes *named = kmip_attributes_new();
    CHECK(kmip_attributes_add_name(named, "abi-registered", 0));
    kmip_register_request registering = KMIP_REGISTER_REQUEST_INIT;
    OK(kmip_register_request_set_object(&registering, named, key, &error));
    CHECK(registering.object_type == KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
    CHECK(registering.object == key && registering.attributes == named);
    kmip_register_request register_by_hand = KMIP_REGISTER_REQUEST_INIT;
    register_by_hand.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    register_by_hand.attributes = named;
    register_by_hand.object = key;
    shortcut_text = preview(client, KMIP_OPERATION_REGISTER, &registering);
    hand_text = preview(client, KMIP_OPERATION_REGISTER, &register_by_hand);
    CHECK(strcmp(shortcut_text, hand_text) == 0);
    kmip_string_free(shortcut_text);
    kmip_string_free(hand_text);
    /* Null attributes leave those the request had. */
    OK(kmip_register_request_set_object(&registering, NULL, key, &error));
    CHECK(registering.attributes == named);
    CHECK(kmip_register_request_set_object(&registering, named, not_an_object, NULL) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_register_request_set_object(&registering, named, NULL, NULL) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_attributes_free(named);
    kmip_item_free(key);
    kmip_item_free(not_an_object);

    /* delete_attribute(id, tag) and get_attributes(id).attribute(tag): an Attribute
     * Reference is the tag, as an enumeration. */
    kmip_item *reference = kmip_item_attribute_reference(KMIP_TAG_STATE);
    kmip_item *reference_by_hand =
        kmip_item_enumeration(KMIP_TAG_ATTRIBUTE_REFERENCE, KMIP_TAG_STATE);
    CHECK(same_item(reference, reference_by_hand));
    kmip_item_free(reference);
    kmip_item_free(reference_by_hand);
    /* Also an attribute that the latest version no longer has. */
    reference = kmip_item_attribute_reference(KMIP_TAG_LINK);
    reference_by_hand = kmip_item_enumeration(KMIP_TAG_ATTRIBUTE_REFERENCE, KMIP_TAG_LINK);
    CHECK(reference != NULL && same_item(reference, reference_by_hand));
    kmip_item_free(reference);
    kmip_item_free(reference_by_hand);
    CHECK(kmip_item_attribute_reference(0x12345678) == NULL);

    /* A link: a Link in 2.x, the attribute of its kind in 3.0. */
    CHECK(kmip_link_tag(KMIP_LINK_TYPE_REPLACEMENT_OBJECT_LINK, KMIP_VERSION_2_1) == KMIP_TAG_LINK);
    CHECK(kmip_link_tag(KMIP_LINK_TYPE_REPLACEMENT_OBJECT_LINK, KMIP_VERSION_3_0) ==
          KMIP_TAG_REPLACEMENT_OBJECT_LINK);
    CHECK(kmip_link_tag(KMIP_LINK_TYPE_DERIVED_KEY_LINK, KMIP_VERSION_3_0) ==
          KMIP_TAG_DERIVED_OBJECT_LINK);
    const uint32_t link_versions[] = {KMIP_VERSION_2_0, KMIP_VERSION_2_1, KMIP_VERSION_3_0};
    for (size_t i = 0; i < 3; i++) {
        kmip_item *link =
            kmip_item_link(KMIP_LINK_TYPE_REPLACEMENT_OBJECT_LINK, "new-key", link_versions[i]);
        CHECK(link != NULL);
        CHECK(kmip_item_tag(link) ==
              kmip_link_tag(KMIP_LINK_TYPE_REPLACEMENT_OBJECT_LINK, link_versions[i]));
        CHECK(kmip_item_link_type(link) == KMIP_LINK_TYPE_REPLACEMENT_OBJECT_LINK);
        char *linked = kmip_item_copy_linked_object(link);
        CHECK(linked != NULL && strcmp(linked, "new-key") == 0);
        kmip_string_free(linked);
        kmip_item_free(link);
    }
    CHECK(kmip_item_link_type(NULL) == 0);
    CHECK(kmip_item_copy_linked_object(NULL) == NULL);

    kmip_client_free(client);
}

/* The state of the object `id`, as Get Attributes reads it with the reference of
 * kmip_item_attribute_reference; 0 if it could not be read. */
static uint32_t state_of(kmip_client *client, const char *id)
{
    kmip_item *reference = kmip_item_attribute_reference(KMIP_TAG_STATE);
    const kmip_item *references[] = {reference};
    kmip_get_attributes_request get = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    get.unique_identifier.text = id;
    get.attribute_references.items = references;
    get.attribute_references.count = 1;
    kmip_get_attributes_response read = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    uint32_t state = 0;
    OK(kmip_get_attributes(client, &get, &read, &error));
    if (read.owner != NULL) {
        kmip_item_get_enumeration(kmip_attributes_get(read.attributes, KMIP_TAG_STATE), &state);
    }
    kmip_response_free(&read);
    kmip_item_free(reference);
    return state;
}

/* The shortcuts the test server carries out, sent: register (kmip_register_request_set_object),
 * then locate by name, activate, encrypt and decrypt, an attribute added and deleted by its
 * reference (kmip_item_attribute_reference), revoke and destroy. */
static void test_shortcuts_round_trip(void)
{
    kmip_error *error = NULL;
    kmip_options opts = options();
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    if (client == NULL) {
        return;
    }
    /* The test server answers Get Attributes with one attribute written against KMIP. */
    OK(unreadable(client, KMIP_UNREADABLE_ATTRIBUTES_KEEP, &error));

    kmip_attributes *named = kmip_attributes_new();
    CHECK(kmip_attributes_add_name(named, "abi-round-trip", 0));
    CHECK(kmip_attributes_add_usage(named, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                               KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT));
    kmip_item *key = symmetric_key();
    kmip_register_request registering = KMIP_REGISTER_REQUEST_INIT;
    OK(kmip_register_request_set_object(&registering, named, key, &error));
    kmip_register_response registered = KMIP_REGISTER_RESPONSE_INIT;
    OK(kmip_register(client, &registering, &registered, &error));
    kmip_attributes_free(named);
    kmip_item_free(key);
    if (registered.owner == NULL) {
        kmip_client_free(client);
        return;
    }
    char *id = strdup(registered.unique_identifier.text);
    kmip_response_free(&registered);

    /* locate().name("abi-round-trip") */
    kmip_attributes *by_name = kmip_attributes_new();
    CHECK(kmip_attributes_add_name(by_name, "abi-round-trip", 0));
    kmip_locate_request locate = KMIP_LOCATE_REQUEST_INIT;
    locate.attributes = by_name;
    kmip_locate_response located = KMIP_LOCATE_RESPONSE_INIT;
    OK(kmip_locate(client, &locate, &located, &error));
    CHECK(located.unique_identifiers.count == 1 &&
          strcmp(located.unique_identifiers.items[0].text, id) == 0);
    kmip_response_free(&located);
    kmip_attributes_free(by_name);

    /* activate(id) */
    kmip_activate_request activate = KMIP_ACTIVATE_REQUEST_INIT;
    activate.unique_identifier.text = id;
    kmip_activate_response activated = KMIP_ACTIVATE_RESPONSE_INIT;
    OK(kmip_activate(client, &activate, &activated, &error));
    kmip_response_free(&activated);
    CHECK(state_of(client, id) == KMIP_STATE_ACTIVE);

    /* encrypt(id, data), then decrypt(id, what it gave) */
    static const uint8_t plain[] = "pay 100";
    kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
    encrypt.unique_identifier.text = id;
    encrypt.data.data = plain;
    encrypt.data.len = sizeof plain - 1;
    kmip_encrypt_response encrypted = KMIP_ENCRYPT_RESPONSE_INIT;
    OK(kmip_encrypt(client, &encrypt, &encrypted, &error));
    if (encrypted.owner != NULL) {
        CHECK(encrypted.data.len == sizeof plain - 1 &&
              memcmp(encrypted.data.data, plain, sizeof plain - 1) != 0);
        kmip_decrypt_request decrypt = KMIP_DECRYPT_REQUEST_INIT;
        decrypt.unique_identifier.text = id;
        decrypt.data.data = encrypted.data.data;
        decrypt.data.len = encrypted.data.len;
        kmip_decrypt_response decrypted = KMIP_DECRYPT_RESPONSE_INIT;
        OK(kmip_decrypt(client, &decrypt, &decrypted, &error));
        CHECK(decrypted.owner != NULL && decrypted.data.len == sizeof plain - 1 &&
              memcmp(decrypted.data.data, plain, sizeof plain - 1) == 0);
        kmip_response_free(&decrypted);
    }
    kmip_response_free(&encrypted);

    /* add_attribute(id, contact), then delete_attribute(id, Contact Information) */
    kmip_item *contact = kmip_item_text(KMIP_TAG_CONTACT_INFORMATION, "security@example.com");
    kmip_add_attribute_request add = KMIP_ADD_ATTRIBUTE_REQUEST_INIT;
    add.unique_identifier.text = id;
    add.new_attribute = contact;
    kmip_add_attribute_response added = KMIP_ADD_ATTRIBUTE_RESPONSE_INIT;
    OK(kmip_add_attribute(client, &add, &added, &error));
    kmip_response_free(&added);
    kmip_item_free(contact);
    kmip_item *reference = kmip_item_attribute_reference(KMIP_TAG_CONTACT_INFORMATION);
    kmip_delete_attribute_request delete = KMIP_DELETE_ATTRIBUTE_REQUEST_INIT;
    delete.unique_identifier.text = id;
    delete.attribute_reference = reference;
    kmip_delete_attribute_response deleted = KMIP_DELETE_ATTRIBUTE_RESPONSE_INIT;
    OK(kmip_delete_attribute(client, &delete, &deleted, &error));
    kmip_response_free(&deleted);
    /* Deleted: a second time, there is none. */
    kmip_delete_attribute_response none = KMIP_DELETE_ATTRIBUTE_RESPONSE_INIT;
    CHECK(kmip_delete_attribute(client, &delete, &none, &error) == KMIP_STATUS_SERVER);
    CHECK(kmip_error_result_reason(error) == KMIP_RESULT_REASON_ATTRIBUTE_INSTANCE_NOT_FOUND);
    kmip_error_free(error);
    error = NULL;
    kmip_item_free(reference);

    /* revoke(id, reason) */
    kmip_item *reason =
        kmip_item_revocation_reason(KMIP_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION, NULL);
    kmip_revoke_request revoke = KMIP_REVOKE_REQUEST_INIT;
    revoke.unique_identifier.text = id;
    revoke.revocation_reason = reason;
    kmip_revoke_response revoked = KMIP_REVOKE_RESPONSE_INIT;
    OK(kmip_revoke(client, &revoke, &revoked, &error));
    kmip_response_free(&revoked);
    CHECK(state_of(client, id) == KMIP_STATE_DEACTIVATED);

    /* retire(id, reason): Deactivated, so destroyed without a Revoke. */
    kmip_destroy_response retired = KMIP_DESTROY_RESPONSE_INIT;
    OK(kmip_retire(client, &(kmip_id){.text = id}, reason, 0, &retired, &error));
    CHECK(retired.unique_identifier.text != NULL && strcmp(retired.unique_identifier.text, id) == 0);
    kmip_response_free(&retired);
    /* Gone: a second time, the server does not find it. */
    kmip_destroy_response again = KMIP_DESTROY_RESPONSE_INIT;
    CHECK(kmip_retire(client, &(kmip_id){.text = id}, reason, KMIP_STATE_DEACTIVATED, &again,
                      &error) == KMIP_STATUS_SERVER);
    kmip_error_free(error);
    error = NULL;
    /* Without a reason, nothing is sent. */
    CHECK(kmip_retire(client, &(kmip_id){.text = id}, NULL, 0, &again, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;
    /* Nor without an identifier, nor with a place in a batch: each request is alone. */
    CHECK(kmip_retire(client, NULL, reason, 0, &again, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    CHECK(kmip_retire(client, &(kmip_id){0}, reason, 0, &again, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "unique_identifier") != NULL);
    kmip_error_free(error);
    CHECK(kmip_retire(client, &(kmip_id){.kind = KMIP_ID_INDEX}, reason, 0, &again, &error) ==
          KMIP_STATUS_INVALID_REQUEST);
    CHECK(strstr(kmip_error_message(error), "a message of its own") != NULL);
    kmip_error_free(error);
    error = NULL;
    kmip_item_free(reason);

    free(id);
    kmip_client_free(client);
}

int main(void)
{
    test_names_and_statuses();
    test_items();
    test_types();
    test_attribute_names();
    test_attributes();
    test_key_lifecycle();
    test_kmip_3_0();
    test_batch();
    test_receipts();
    test_closed_pool();
    test_pool();
    test_pool_turn();
    test_pool_request();
    test_connection_errors();
    test_transport_and_handler();
    test_transport_in_text();
    test_transport_nothing_sent();
    test_answer_too_large();
    test_message_length();
    test_message_extensions();
    test_identifier_with_a_zero_byte();
    test_result_message_with_a_zero_byte();
    test_pending();
    test_from_poll();
    test_listener();
    test_one_by_one();
    common_tls_session_reused();
    common_listener_that_reads_what_it_cannot();
    common_listener_behind_a_balancer();
    common_listener_that_knows_its_servers();
    common_listener_that_looks_for_what_was_revoked();
    common_listener_that_nobody_holds();
    common_listener_that_takes_so_many_items();
    common_listener_whose_client_comes_back();
    test_incoming();
    test_listener_close();
    test_listener_handshake_timeout();
    test_listener_tls_settings();
    test_listener_message_timeout();
    test_connection_close();
    test_client_correlation_value();
    common_pool_sends_by_itself();
    common_pool_closed_at_once();
    common_async_pool_closed_at_once();
    common_async_pool_closed_by_its_hook();
    common_async_pool_opening_that_is_ended();
    common_async_transport_with_a_time_of_its_own();
    common_async_transport_with_a_wait_of_its_own();
    common_trace_of_a_cancelled_call();
    test_header_fields();
    test_vendor_operation();
    test_numbered_operation();
    test_exchange();
    test_hook_that_has_to_answer();
    test_batch_extensions();
    test_sizes();
    test_sizes_of_what_the_library_reads();
    test_async();
    test_nothing_sent_without_a_place_for_the_answer();
    test_what_was_refused_is_not_sent();
    test_profiles_and_settings();
    common_profile_without_settings();
    test_profile_list_and_live_settings();
    test_unread_answer();
    test_ttlv_of_any_size();
    test_identifier_check();
    test_error_values();
    test_profile_detect_and_load();
    test_async_check_inside();
    test_async_pool_changes();
    test_async_pool_changed_by_threads();
    test_async_pool_request_hook();
    test_async_cancel();
    test_async_cancel_between_requests();
    test_async_client();
    test_deep_items();
    test_async_answer_too_large();
    test_async_events_say_their_request();
    test_async_transport();
    test_async_pool_changes_in_flight();
    test_exchange_timeout();
    test_structures_from_named_fields();
    test_shortcuts();
    test_shortcuts_round_trip();
    if (failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    printf("abi.c: ok\n");
    return 0;
}
