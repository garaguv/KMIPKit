/*
 * The common tests (common_cases.c) of the calls that programs use most: those of the
 * cases `shortcut_...`. tests/c.rs says the environment: beside that of abi.c,
 * KMIP_TEST_CASES is the list, and KMIP_TEST_SHORTCUTS the servers of each word,
 * `word=port` each, as many as are asked for.
 */

/* nanosleep */
#define _POSIX_C_SOURCE 200809L

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "cases.h"
#include "kmipkit.h"
#include "shortcuts.h"

static uint32_t algorithm(const char *name)
{
    return strcmp(name, "AES") == 0 ? KMIP_CRYPTOGRAPHIC_ALGORITHM_AES
                                    : KMIP_CRYPTOGRAPHIC_ALGORITHM_CHACHA20POLY1305;
}

/* ChaCha20-Poly1305 is not of FIPS. */
static bool not_here(const char *name)
{
    bool by_default = false, loaded = false;
    kmip_copy_fips_state(&by_default, &loaded, NULL, NULL);
    return by_default && loaded && strcmp(name, "AES") != 0;
}

/* A new key of 256 bits, active and to encrypt. */
static kmip_create_response a_key(kmip_client *client, uint32_t of, const char *name)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    GOES(kmip_create_request_set_symmetric_key(&request, attributes, of, 256, KMIP_KEY_PURPOSE_ENCRYPT, &error));
    kmip_attributes_add_active(attributes);
    if (name != NULL) {
        kmip_attributes_add_name(attributes, name, 0);
    }
    GOES(kmip_create(client, &request, &created, &error));
    kmip_attributes_free(attributes);
    return created;
}

static const uint8_t WITH[] = "for 42";

static kmip_status encrypt(kmip_client *client, uint32_t of, const kmip_id *key, const char *text,
                           kmip_encrypt_response *encrypted, kmip_error **error)
{
    kmip_encrypt_request request = KMIP_ENCRYPT_REQUEST_INIT;
    kmip_item *parameters = NULL;
    const uint8_t *data = (const uint8_t *)text;
    kmip_status status = kmip_encrypt_request_set_aead(
        &request, &parameters, of, key, data, strlen(text), WITH, sizeof WITH - 1, error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_encrypt(client, &request, encrypted, error);
    }
    kmip_item_free(parameters);
    if (status == KMIP_STATUS_OK) {
        status = kmip_encrypted_check(encrypted->iv_counter_nonce.len,
                                      encrypted->authenticated_encryption_tag.len,
                                      encrypted->data.len, strlen(text), error);
    }
    return status;
}

static kmip_status decrypt(kmip_client *client, uint32_t of, const kmip_encrypt_response *encrypted,
                           const uint8_t *with, size_t with_len, kmip_decrypt_response *decrypted,
                           kmip_error **error)
{
    kmip_decrypt_request request = KMIP_DECRYPT_REQUEST_INIT;
    kmip_item *parameters = NULL;
    kmip_status status = kmip_decrypt_request_set_aead(&request, &parameters, of, encrypted, with,
                                                       with_len, error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_decrypt(client, &request, decrypted, error);
    }
    kmip_item_free(parameters);
    if (status == KMIP_STATUS_OK) {
        status = kmip_decrypted_check(decrypted->data.len, encrypted->data.len, error);
    }
    return status;
}

/* What the program kept of the answer, with a bit changed in the part `change`. */
static kmip_encrypt_response kept(const kmip_encrypt_response *made, uint8_t copy[3][64], int change)
{
    kmip_encrypt_response kept = KMIP_ENCRYPT_RESPONSE_INIT;
    kept.unique_identifier = made->unique_identifier;
    const kmip_bytes *from[] = {&made->data, &made->iv_counter_nonce,
                                &made->authenticated_encryption_tag};
    kmip_bytes *into[] = {&kept.data, &kept.iv_counter_nonce, &kept.authenticated_encryption_tag};
    for (int part = 0; part < 3; part++) {
        if (from[part]->len > 0) {
            memcpy(copy[part], from[part]->data, from[part]->len);
        }
        copy[part][0] ^= part == change;
        *into[part] = (kmip_bytes){copy[part], from[part]->len};
    }
    return kept;
}

static void in_one_call(const row *row)
{
    if (not_here(row->field[0])) {
        return;
    }
    const uint32_t of = algorithm(row->field[0]);
    kmip_client *client = on("plain");
    kmip_create_response key = a_key(client, of, NULL), other = a_key(client, of, NULL);
    const char *texts[] = {"a text", ""};
    for (int n = 0; n < 2; n++) {
        kmip_encrypt_response made = KMIP_ENCRYPT_RESPONSE_INIT;
        kmip_decrypt_response opened = KMIP_DECRYPT_RESPONSE_INIT;
        GOES(encrypt(client, of, &key.unique_identifier, texts[n], &made, &error));
        CHECK(strcmp(made.unique_identifier.text, key.unique_identifier.text) == 0);
        uint8_t copy[3][64];
        const kmip_encrypt_response again = kept(&made, copy, -1);
        GOES(decrypt(client, of, &again, WITH, sizeof WITH - 1, &opened, &error));
        CHECK(opened.data.len == strlen(texts[n]));
        CHECK(opened.data.len == 0 || memcmp(opened.data.data, texts[n], opened.data.len) == 0);
        kmip_response_free(&opened);
        kmip_response_free(&made);
    }
    kmip_encrypt_response made = KMIP_ENCRYPT_RESPONSE_INIT;
    GOES(encrypt(client, of, &key.unique_identifier, "a text", &made, &error));
    for (int wrong = 0; wrong < 6; wrong++) {
        uint8_t copy[3][64];
        kmip_encrypt_response given = kept(&made, copy, wrong);
        const char *with = wrong == 3 ? "" : wrong == 4 ? "for 43" : (const char *)WITH;
        if (wrong == 5) {
            given.unique_identifier = other.unique_identifier;
        }
        kmip_decrypt_response opened = KMIP_DECRYPT_RESPONSE_INIT;
        kmip_error *error = NULL;
        CHECK(decrypt(client, of, &given, (const uint8_t *)with, strlen(with), &opened, &error) ==
              KMIP_STATUS_SERVER);
        CHECK(kmip_error_result_reason(error) == KMIP_RESULT_REASON_CRYPTOGRAPHIC_FAILURE);
        CHECK(strstr(kmip_error_hint(error), "have to be the same") != NULL);
        kmip_error_free(error);
        kmip_response_free(&opened);
    }
    kmip_response_free(&made);
    kmip_response_free(&other);
    kmip_response_free(&key);
    kmip_client_free(client);
}

static void common_shortcut_data_in_one_call(void)
{
    rows("shortcut_data_in_one_call", in_one_call);
}

/* Registers the bytes of a symmetric key. */
static kmip_register_response registered(kmip_client *client, uint32_t of, const uint8_t *bytes,
                                         size_t len, uint32_t usage)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_register_request request = KMIP_REGISTER_REQUEST_INIT;
    kmip_register_response response = KMIP_REGISTER_RESPONSE_INIT;
    kmip_item *object = NULL;
    GOES(kmip_register_request_set_symmetric_key(&request, attributes, &object, of, bytes, len,
                                                 usage, &error));
    kmip_attributes_add_active(attributes);
    GOES(kmip_register(client, &request, &response, &error));
    kmip_item_free(object);
    kmip_attributes_free(attributes);
    return response;
}

static void of_a_vector(const row *row)
{
    if (not_here(row->field[0])) {
        return;
    }
    static uint8_t part[6][FIELD];
    size_t len[6];
    for (int n = 0; n < 6; n++) {
        len[n] = unhex(row->field[n + 1], part[n]);
    }
    const uint32_t of = algorithm(row->field[0]);
    kmip_client *client = on("plain");
    kmip_register_response key =
        registered(client, of, part[0], len[0], KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);
    kmip_encrypt_response given = KMIP_ENCRYPT_RESPONSE_INIT;
    given.unique_identifier = key.unique_identifier;
    given.iv_counter_nonce = (kmip_bytes){part[1], len[1]};
    given.data = (kmip_bytes){part[3], len[3]};
    given.authenticated_encryption_tag = (kmip_bytes){part[4], len[4]};
    kmip_decrypt_response opened = KMIP_DECRYPT_RESPONSE_INIT;
    GOES(decrypt(client, of, &given, part[2], len[2], &opened, &error));
    CHECK(opened.data.len == len[5] && memcmp(opened.data.data, part[5], len[5]) == 0);
    kmip_response_free(&opened);
    kmip_response_free(&key);
    kmip_client_free(client);
}

static void common_shortcut_data_of_a_vector(void)
{
    rows("shortcut_data_of_a_vector", of_a_vector);
}

static void not_whole(const row *row)
{
    const uint32_t aes = KMIP_CRYPTOGRAPHIC_ALGORITHM_AES;
    static const uint8_t zeros[32];
    kmip_decrypt_response opened = KMIP_DECRYPT_RESPONSE_INIT;
    if (strcmp(row->field[0], "before") == 0) {
        kmip_encrypt_response given = KMIP_ENCRYPT_RESPONSE_INIT;
        given.unique_identifier.text = "a-key";
        given.iv_counter_nonce = (kmip_bytes){zeros, (size_t)atoi(row->field[1])};
        given.data = (kmip_bytes){zeros, 3};
        given.authenticated_encryption_tag = (kmip_bytes){zeros, (size_t)atoi(row->field[2])};
        /* Refused before there is a client. */
        REFUSED(decrypt(NULL, aes, &given, NULL, 0, &opened, &error), KMIP_STATUS_INVALID_REQUEST,
                row->field[3]);
        return;
    }
    kmip_client *client = on(row->field[1]);
    kmip_create_response key = a_key(client, aes, NULL);
    kmip_encrypt_response made = KMIP_ENCRYPT_RESPONSE_INIT;
    if (strcmp(row->field[0], "encrypt") == 0) {
        REFUSED(encrypt(client, aes, &key.unique_identifier, "a text", &made, &error),
                KMIP_STATUS_INVALID_RESPONSE, row->field[2]);
    } else {
        GOES(encrypt(client, aes, &key.unique_identifier, "a text", &made, &error));
        REFUSED(decrypt(client, aes, &made, WITH, sizeof WITH - 1, &opened, &error),
                KMIP_STATUS_INVALID_RESPONSE, row->field[2]);
    }
    kmip_response_free(&opened);
    kmip_response_free(&made);
    kmip_response_free(&key);
    kmip_client_free(client);
}

static void common_shortcut_data_that_is_not_whole(void)
{
    rows("shortcut_data_that_is_not_whole", not_whole);
}

/* What the program changed of a request of the library, before it is sent. */
static void something_else(const row *row)
{
    const uint32_t aes = KMIP_CRYPTOGRAPHIC_ALGORITHM_AES;
    const bool encrypts = strcmp(row->field[0], "encrypt") == 0;
    const char *what = row->field[1];
    kmip_item *own = NULL, *cbc = NULL;
    static const uint8_t zeros[16];
    const kmip_id key = {.text = "a-key"};
    if (encrypts) {
        kmip_encrypt_request request = KMIP_ENCRYPT_REQUEST_INIT;
        GOES(kmip_encrypt_request_set_aead(&request, &own, aes, &key, zeros, 3, NULL, 0, &error));
        GOES(kmip_aead_check(aes, true, request.cryptographic_parameters, false, 0, 0, &error));
    } else {
        kmip_encrypt_response given = KMIP_ENCRYPT_RESPONSE_INIT;
        given.unique_identifier = key;
        given.iv_counter_nonce = (kmip_bytes){zeros, 12};
        given.data = (kmip_bytes){zeros, 3};
        given.authenticated_encryption_tag = (kmip_bytes){zeros, 16};
        kmip_decrypt_request request = KMIP_DECRYPT_REQUEST_INIT;
        GOES(kmip_decrypt_request_set_aead(&request, &own, aes, &given, NULL, 0, &error));
        GOES(kmip_aead_check(aes, false, request.cryptographic_parameters, false, 12, 16, &error));
    }
    GOES(kmip_parameters_aes_cbc_pkcs5(false, &cbc, &error));
    const size_t iv = strcmp(what, "nonce") != 0 ? (encrypts ? 0 : 12) : (encrypts ? 12 : 11);
    REFUSED(kmip_aead_check(aes, encrypts, strcmp(what, "parameters") == 0 ? cbc : own,
                            strcmp(what, "parts") == 0, iv, strcmp(what, "tag") == 0 ? 1 : 16,
                            &error),
            KMIP_STATUS_INVALID_REQUEST, row->field[2]);
    REFUSED(kmip_aead_check(aes, encrypts, NULL, false, 12, 16, &error),
            KMIP_STATUS_INVALID_REQUEST, "the Cryptographic Parameters");
    kmip_item_free(own);
    kmip_item_free(cbc);
}

static void common_shortcut_data_with_something_else_said(void)
{
    rows("shortcut_data_with_something_else_said", something_else);
}

static void by_its_name(const row *row)
{
    kmip_client *client = on(row->field[0]);
    kmip_create_response made[2] = {KMIP_CREATE_RESPONSE_INIT, KMIP_CREATE_RESPONSE_INIT};
    const int count = atoi(row->field[1]);
    for (int n = 0; n < count; n++) {
        made[n] = a_key(client, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, "the name");
    }
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_locate_request request = KMIP_LOCATE_REQUEST_INIT;
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    GOES(kmip_locate_request_set_name(&request, attributes, "the name", &error));
    GOES(kmip_locate(client, &request, &found, &error));
    bool one = false;
    const size_t given = found.unique_identifiers.count;
    if (strcmp(row->field[2], "refused") == 0) {
        REFUSED(kmip_located_one(given, found.located_items, &one, &error),
                KMIP_STATUS_INVALID_RESPONSE, "");
    } else {
        GOES(kmip_located_one(given, found.located_items, &one, &error));
        CHECK(one == (strcmp(row->field[2], "yes") == 0));
        CHECK(given == (size_t)atoi(row->field[3]));
        CHECK(!one || strcmp(found.unique_identifiers.items[0].text,
                             made[0].unique_identifier.text) == 0);
    }
    kmip_response_free(&found);
    kmip_attributes_free(attributes);
    for (int n = 0; n < count; n++) {
        kmip_response_free(&made[n]);
    }
    kmip_client_free(client);
}

static void common_shortcut_object_by_its_name(void)
{
    rows("shortcut_object_by_its_name", by_its_name);
}

static uint32_t hash(const char *name)
{
    return strcmp(name, "-") == 0       ? 0
           : strcmp(name, "SHA_1") == 0 ? KMIP_HASHING_ALGORITHM_SHA_1
                                        : KMIP_HASHING_ALGORITHM_SHA_512;
}

/* The bytes of the object `id` are `wanted`. */
static void has_bytes(kmip_client *client, const kmip_id *id, const uint8_t *wanted, size_t len)
{
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    kmip_buffer bytes = KMIP_BUFFER_INIT;
    request.unique_identifier = *id;
    GOES(kmip_get(client, &request, &got, &error));
    GOES(kmip_object_key_bytes(got.object, KMIP_VERSION_2_1, &bytes, &error));
    CHECK(bytes.len == len && memcmp(bytes.data, wanted, len) == 0);
    int32_t length = 0;
    const kmip_item *block = kmip_item_child(got.object, KMIP_TAG_KEY_BLOCK);
    CHECK(kmip_item_get_integer(kmip_item_child(block, KMIP_TAG_CRYPTOGRAPHIC_LENGTH), &length));
    CHECK(length == (int32_t)len * 8);
    kmip_buffer_free(&bytes);
    kmip_response_free(&got);
}

static void is_derived(const row *row)
{
    static uint8_t secret[FIELD], salt[FIELD], info[FIELD], wanted[FIELD];
    const size_t secret_len = unhex(row->field[1], secret), salt_len = unhex(row->field[2], salt);
    const size_t wanted_len = unhex(row->field[6], wanted);
    const bool hkdf = strcmp(row->field[0], "hkdf") == 0;
    kmip_client *client = on("plain");

    kmip_item *stored = kmip_item_secret_data(
        hkdf ? KMIP_SECRET_DATA_TYPE_SEED : KMIP_SECRET_DATA_TYPE_PASSWORD,
        kmip_item_key_block(KMIP_KEY_FORMAT_TYPE_OPAQUE, secret, secret_len, 0, 0));
    kmip_attributes *of_secret = kmip_attributes_new(), *attributes = kmip_attributes_new();
    kmip_attributes_add_usage(of_secret, KMIP_CRYPTOGRAPHIC_USAGE_MASK_DERIVE_KEY);
    kmip_attributes_add_active(of_secret);
    kmip_register_request registers = KMIP_REGISTER_REQUEST_INIT;
    kmip_register_response from = KMIP_REGISTER_RESPONSE_INIT;
    GOES(kmip_register_request_set_object(&registers, of_secret, stored, &error));
    GOES(kmip_register(client, &registers, &from, &error));

    kmip_derive_key_request request = KMIP_DERIVE_KEY_REQUEST_INIT;
    kmip_derive_key_response derived = KMIP_DERIVE_KEY_RESPONSE_INIT;
    kmip_item *parameters = NULL;
    const int32_t length = atoi(row->field[4]);
    const uint32_t with = hash(row->field[5]);
    if (hkdf) {
        const size_t info_len = unhex(row->field[3], info);
        GOES(kmip_derive_key_request_set_aes_hkdf(
            &request, attributes, &parameters, &from.unique_identifier, length,
            KMIP_KEY_PURPOSE_ENCRYPT, salt, salt_len, info, info_len, with, &error));
    } else {
        GOES(kmip_derive_key_request_set_aes_pbkdf2(
            &request, attributes, &parameters, &from.unique_identifier, length,
            KMIP_KEY_PURPOSE_ENCRYPT, salt, salt_len, atoi(row->field[3]), with, &error));
    }
    kmip_attributes_add_active(attributes);
    GOES(kmip_derive_key(client, &request, &derived, &error));
    has_bytes(client, &derived.unique_identifier, wanted, wanted_len);
    kmip_encrypt_response made = KMIP_ENCRYPT_RESPONSE_INIT;
    kmip_decrypt_response opened = KMIP_DECRYPT_RESPONSE_INIT;
    const uint32_t aes = KMIP_CRYPTOGRAPHIC_ALGORITHM_AES;
    GOES(encrypt(client, aes, &derived.unique_identifier, "a text", &made, &error));
    GOES(decrypt(client, aes, &made, WITH, sizeof WITH - 1, &opened, &error));
    CHECK(opened.data.len == 6 && memcmp(opened.data.data, "a text", 6) == 0);

    kmip_response_free(&opened);
    kmip_response_free(&made);
    kmip_response_free(&derived);
    kmip_response_free(&from);
    kmip_item_free(parameters);
    kmip_item_free(stored);
    kmip_attributes_free(attributes);
    kmip_attributes_free(of_secret);
    kmip_client_free(client);
}

static void common_shortcut_key_derived(void)
{
    rows("shortcut_key_derived", is_derived);
}

static void is_not_derived(const row *row)
{
    static const uint8_t salt[16];
    const uint32_t purpose = strcmp(row->field[4], "encrypt") == 0 ? KMIP_KEY_PURPOSE_ENCRYPT
                             : strcmp(row->field[4], "wrap") == 0  ? KMIP_KEY_PURPOSE_WRAP
                                                                   : KMIP_KEY_PURPOSE_SIGN;
    const size_t salt_len = (size_t)atoi(row->field[1]);
    const int32_t length = atoi(row->field[3]);
    kmip_derive_key_request request = KMIP_DERIVE_KEY_REQUEST_INIT;
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_item *parameters = NULL;
    const kmip_id key = {.text = "a"};
    if (strcmp(row->field[0], "hkdf") == 0) {
        REFUSED(kmip_derive_key_request_set_aes_hkdf(&request, attributes, &parameters, &key,
                                                     length, purpose, salt, salt_len, NULL, 0,
                                                     hash(row->field[5]), &error),
                KMIP_STATUS_INVALID_REQUEST, row->field[6]);
    } else {
        REFUSED(kmip_derive_key_request_set_aes_pbkdf2(
                    &request, attributes, &parameters, &key, length, purpose, salt, salt_len,
                    atoi(row->field[2]), hash(row->field[5]), &error),
                KMIP_STATUS_INVALID_REQUEST, row->field[6]);
    }
    CHECK(parameters == NULL && kmip_attributes_count(attributes) == 0);
    kmip_attributes_free(attributes);
}

static void common_shortcut_key_derived_refused(void)
{
    rows("shortcut_key_derived_refused", is_not_derived);
}

static const uint8_t SIXTEEN[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};

/* A key to wrap, without padding too if it is said. */
static kmip_create_response to_wrap(kmip_client *client, uint32_t mode)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    kmip_item *how = NULL;
    GOES(kmip_create_request_set_aes_key(&request, attributes, 256, KMIP_KEY_PURPOSE_WRAP,
                                             &error));
    if (mode == KMIP_WRAP_MODE_UNPADDED) {
        GOES(kmip_parameters_aes_key_wrap(false, &how, &error));
        kmip_attributes_add_item(attributes, how); /* the list has it now */
    }
    kmip_attributes_add_active(attributes);
    GOES(kmip_create(client, &request, &created, &error));
    kmip_attributes_free(attributes);
    return created;
}

static kmip_status read_wrapped(kmip_client *client, const kmip_id *key, const kmip_id *with,
                                uint32_t how, kmip_buffer *wrapped, kmip_error **error)
{
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    kmip_item *specification = NULL;
    kmip_status status = kmip_get_request_set_wrapped(&request, &specification, key, with, how, error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_get(client, &request, &got, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_object_wrapped_key(got.object, with, how, wrapped, error);
    }
    kmip_response_free(&got);
    kmip_item_free(specification);
    return status;
}

static void wrapped_with_another(const row *row)
{
    const uint32_t how = (uint32_t)atoi(row->field[0]);
    const uint32_t aes = KMIP_CRYPTOGRAPHIC_ALGORITHM_AES;
    const uint32_t usage = KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                           KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT;
    kmip_client *client = on("plain");
    kmip_create_response with = to_wrap(client, how);
    kmip_register_response key = registered(client, aes, SIXTEEN, sizeof SIXTEEN, usage);
    kmip_buffer wrapped = KMIP_BUFFER_INIT;
    GOES(read_wrapped(client, &key.unique_identifier, &with.unique_identifier, how, &wrapped,
                      &error));
    CHECK(wrapped.len == 24 && memcmp(wrapped.data, SIXTEEN, sizeof SIXTEEN) != 0);

    kmip_attributes *attributes = kmip_attributes_new();
    kmip_register_request request = KMIP_REGISTER_REQUEST_INIT;
    kmip_register_response again = KMIP_REGISTER_RESPONSE_INIT;
    kmip_item *object = NULL;
    GOES(kmip_register_request_set_wrapped_key(&request, attributes, &object, aes, 128,
                                               wrapped.data, wrapped.len, &with.unique_identifier,
                                               usage, how, &error));
    kmip_attributes_add_active(attributes);
    GOES(kmip_register(client, &request, &again, &error));
    has_bytes(client, &again.unique_identifier, SIXTEEN, sizeof SIXTEEN);
    kmip_item_free(object);
    kmip_attributes_free(attributes);

    attributes = kmip_attributes_new();
    kmip_import_request imports = KMIP_IMPORT_REQUEST_INIT;
    kmip_import_response imported = KMIP_IMPORT_RESPONSE_INIT;
    const kmip_id name = {.text = "imported"};
    object = NULL;
    GOES(kmip_import_request_set_wrapped_key(&imports, attributes, &object, &name, aes, 128,
                                             wrapped.data, wrapped.len, &with.unique_identifier,
                                             usage, how, &error));
    kmip_attributes_add_active(attributes);
    GOES(kmip_import(client, &imports, &imported, &error));
    CHECK(strcmp(imported.unique_identifier.text, "imported") == 0);
    has_bytes(client, &imported.unique_identifier, SIXTEEN, sizeof SIXTEEN);
    kmip_item_free(object);
    kmip_attributes_free(attributes);

    kmip_encrypt_response made = KMIP_ENCRYPT_RESPONSE_INIT;
    kmip_decrypt_response opened = KMIP_DECRYPT_RESPONSE_INIT;
    GOES(encrypt(client, aes, &again.unique_identifier, "a text", &made, &error));
    uint8_t copy[3][64];
    kmip_encrypt_response same = kept(&made, copy, -1);
    same.unique_identifier = key.unique_identifier;
    GOES(decrypt(client, aes, &same, WITH, sizeof WITH - 1, &opened, &error));
    CHECK(opened.data.len == 6 && memcmp(opened.data.data, "a text", 6) == 0);
    kmip_response_free(&opened);
    kmip_response_free(&made);

    kmip_response_free(&imported);
    kmip_response_free(&again);
    kmip_buffer_free(&wrapped);
    kmip_response_free(&key);
    kmip_response_free(&with);
    kmip_client_free(client);
}

static void common_shortcut_key_wrapped_with_another(void)
{
    rows("shortcut_key_wrapped_with_another", wrapped_with_another);
}

/* One usage, which is `mask` if it is not 0, and one date. */
static void has_one(kmip_client *client, kmip_id id, int32_t mask)
{
    kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    kmip_get_attributes_response says = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    request.unique_identifier = id;
    GOES(kmip_get_attributes(client, &request, &says, &error));
    int masks = 0, dates = 0;
    for (size_t at = 0; at < kmip_attributes_count(says.attributes); at++) {
        const kmip_item *item = kmip_attributes_at(says.attributes, at);
        int32_t value = 0;
        if (kmip_item_tag(item) == KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK) {
            masks++;
            CHECK(kmip_item_get_integer(item, &value) && (mask == 0 || value == mask));
        }
        dates += kmip_item_tag(item) == KMIP_TAG_ACTIVATION_DATE;
    }
    CHECK(masks == 1 && dates == 1);
    kmip_response_free(&says);
}

static void common_shortcut_attributes_said_twice(void)
{
    const uint32_t both = KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                          KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT;
    const uint32_t decrypt_only = KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT;
    const uint32_t aes = KMIP_CRYPTOGRAPHIC_ALGORITHM_AES;
    kmip_client *client = on("plain");
    kmip_create_response with = to_wrap(client, KMIP_WRAP_MODE_PADDED);
    kmip_register_response key = registered(client, aes, SIXTEEN, sizeof SIXTEEN, both);
    kmip_register_response from =
        registered(client, aes, SIXTEEN, sizeof SIXTEEN, KMIP_CRYPTOGRAPHIC_USAGE_MASK_DERIVE_KEY);
    kmip_buffer wrapped = KMIP_BUFFER_INIT;
    GOES(read_wrapped(client, &key.unique_identifier, &with.unique_identifier,
                      KMIP_WRAP_MODE_PADDED, &wrapped, &error));

    kmip_attributes *attributes = kmip_attributes_new();
    kmip_derive_key_request derive = KMIP_DERIVE_KEY_REQUEST_INIT;
    kmip_derive_key_response derived = KMIP_DERIVE_KEY_RESPONSE_INIT;
    kmip_item *made = NULL;
    GOES(kmip_derive_key_request_set_aes_hkdf(&derive, attributes, &made, &from.unique_identifier,
                                              256, KMIP_KEY_PURPOSE_ENCRYPT, NULL, 0,
                                              (const uint8_t *)"a", 1, 0, &error));
    kmip_attributes_add_usage(attributes, decrypt_only);
    kmip_attributes_add_active(attributes);
    GOES(kmip_derive_key(client, &derive, &derived, &error));
    has_one(client, derived.unique_identifier, (int32_t)decrypt_only);
    kmip_response_free(&derived);
    kmip_item_free(made);
    kmip_attributes_free(attributes);

    attributes = kmip_attributes_new();
    made = NULL;
    const kmip_id name = {.text = "an"};
    kmip_import_request imports = KMIP_IMPORT_REQUEST_INIT;
    kmip_import_response imported = KMIP_IMPORT_RESPONSE_INIT;
    GOES(kmip_import_request_set_wrapped_key(&imports, attributes, &made, &name, aes, 128,
                                             wrapped.data, wrapped.len, &with.unique_identifier,
                                             both, KMIP_WRAP_MODE_PADDED, &error));
    kmip_attributes_add_usage(attributes, decrypt_only);
    kmip_attributes_add_active(attributes);
    GOES(kmip_import(client, &imports, &imported, &error));
    has_one(client, imported.unique_identifier, (int32_t)decrypt_only);
    kmip_response_free(&imported);
    kmip_item_free(made);
    kmip_attributes_free(attributes);

    kmip_attributes *lists[3] = {kmip_attributes_new(), kmip_attributes_new(),
                                 kmip_attributes_new()};
    kmip_create_key_pair_request makes = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
    kmip_create_key_pair_response pair = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
    GOES(kmip_create_key_pair_request_set_ec(&makes, lists[0], lists[1], lists[2],
                                             KMIP_RECOMMENDED_CURVE_P_256, KMIP_KEY_PURPOSE_SIGN,
                                             &error));
    kmip_attributes_add_date_time(lists[0], KMIP_TAG_ACTIVATION_DATE, 1);
    kmip_attributes_add_active(lists[0]);
    GOES(kmip_create_key_pair(client, &makes, &pair, &error));
    has_one(client, pair.private_key_unique_identifier, 0);
    has_one(client, pair.public_key_unique_identifier, 0);
    kmip_response_free(&pair);
    for (int n = 0; n < 3; n++) {
        kmip_attributes_free(lists[n]);
    }
    kmip_buffer_free(&wrapped);
    kmip_response_free(&from);
    kmip_response_free(&key);
    kmip_response_free(&with);
    kmip_client_free(client);
}

static void before_it_is_sent(const row *row)
{
    static const uint8_t wrapped[32];
    const size_t len = (size_t)atoi(row->field[1]);
    const uint32_t usage = (uint32_t)atoi(row->field[2]), aes = KMIP_CRYPTOGRAPHIC_ALGORITHM_AES;
    const int32_t length = atoi(row->field[3]);
    const kmip_status status = strcmp(row->field[4], "Configuration") == 0
                                   ? KMIP_STATUS_CONFIGURATION
                                   : KMIP_STATUS_INVALID_REQUEST;
    const kmip_id with = {.text = "a"}, name = {.text = "an"};
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_register_request request = KMIP_REGISTER_REQUEST_INIT;
    kmip_import_request imports = KMIP_IMPORT_REQUEST_INIT;
    kmip_item *object = NULL;
    REFUSED(kmip_register_request_set_wrapped_key(&request, attributes, &object, aes, length,
                                                  wrapped, len, &with, usage, KMIP_WRAP_MODE_PADDED, &error),
            status, row->field[5]);
    REFUSED(kmip_import_request_set_wrapped_key(&imports, attributes, &object, &name, aes, length,
                                                wrapped, len, &with, usage, KMIP_WRAP_MODE_PADDED, &error),
            status, row->field[5]);
    CHECK(object == NULL);
    kmip_attributes_free(attributes);
}

static void common_shortcut_key_that_is_not_wrapped(void)
{
    const char *servers[4][2] = {{"in-clear", "without wrapping it"},
                                 {"another-key", "and not with"},
                                 {"another-way", "and not with AESKeyWrapPadding"},
                                 {"another-algorithm", "and not with AES"}};
    for (int n = 0; n < 4; n++) {
        kmip_client *client = on(servers[n][0]);
        kmip_create_response with = to_wrap(client, KMIP_WRAP_MODE_PADDED);
        kmip_register_response key =
            registered(client, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, SIXTEEN, sizeof SIXTEEN,
                       KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT);
        kmip_buffer wrapped = KMIP_BUFFER_INIT;
        REFUSED(read_wrapped(client, &key.unique_identifier, &with.unique_identifier,
                             KMIP_WRAP_MODE_PADDED, &wrapped, &error),
                KMIP_STATUS_INVALID_RESPONSE, servers[n][1]);
        CHECK(wrapped.data == NULL);
        kmip_buffer_free(&wrapped);
        kmip_response_free(&key);
        kmip_response_free(&with);
        kmip_client_free(client);
    }
    rows("shortcut_key_that_is_not_wrapped", before_it_is_sent);
}

/* The PEM of the line `csr` with the label of another; and the first of them. */
static char body[FIELD + 128], pem[2 * FIELD];

static kmip_status certified(kmip_client *client, const void *csr, size_t len, kmip_buffer *der,
                             kmip_error **error)
{
    kmip_certify_request request = KMIP_CERTIFY_REQUEST_INIT;
    kmip_certify_response certified = KMIP_CERTIFY_RESPONSE_INIT;
    kmip_status status = kmip_certify_request_set_csr(&request, der, csr, len, error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    status = kmip_certify(client, &request, &certified, error);
    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    kmip_buffer certificate = KMIP_BUFFER_INIT;
    get.unique_identifier = certified.unique_identifier;
    GOES(kmip_get(client, &get, &got, &error));
    CHECK(got.object_type == KMIP_OBJECT_TYPE_CERTIFICATE);
    GOES(kmip_item_to_der(got.object, &certificate, &error));
    CHECK(certificate.len > 0 && certificate.data[0] == 0x30);
    kmip_buffer_free(&certificate);
    kmip_response_free(&got);
    kmip_response_free(&certified);
    return status;
}

static void a_certificate(const row *row)
{
    static kmip_client *client = NULL;
    if (client == NULL) {
        client = on("plain");
    }
    kmip_buffer der = KMIP_BUFFER_INIT;
    if (strcmp(row->field[0], "csr") == 0) {
        body[0] = '\0';
        for (const char *at = row->field[1]; *at != '\0'; at += strnlen(at, 64)) {
            snprintf(body + strlen(body), sizeof body - strlen(body), "%.64s\n", at);
        }
    } else if (strcmp(row->field[0], "label") == 0) {
        char label[64];
        snprintf(label, sizeof label, "%.60s", row->field[1]);
        for (char *at = label; *at != '\0'; at++) {
            *at = *at == '_' ? ' ' : *at;
        }
        const int len = snprintf(pem, sizeof pem, "-----BEGIN %s-----\n%s-----END %s-----\n",
                                 label, body, label);
        GOES(certified(client, pem, (size_t)len, &der, &error));
        /* The DER, which is what was sent, is taken too, but not with a byte more. */
        kmip_buffer again = KMIP_BUFFER_INIT;
        GOES(certified(client, der.data, der.len, &again, &error));
        kmip_buffer_free(&again);
        uint8_t *more = calloc(1, der.len + 1);
        memcpy(more, der.data, der.len);
        REFUSED(certified(client, more, der.len + 1, &again, &error), KMIP_STATUS_CONFIGURATION,
                "");
        free(more);
        memcpy(pem + len, pem, (size_t)len);
        REFUSED(certified(client, pem, 2 * (size_t)len, &again, &error),
                KMIP_STATUS_CONFIGURATION, "");
    } else {
        static uint8_t bytes[FIELD];
        const size_t len = unhex(row->field[1], bytes);
        REFUSED(certified(client, bytes, len, &der, &error), KMIP_STATUS_CONFIGURATION, "");
        if (strcmp(row->field[1], "3003020101") == 0) { /* the last */
            kmip_client_free(client);
        }
    }
    kmip_buffer_free(&der);
}

static void common_shortcut_certificate_of_a_request(void)
{
    rows("shortcut_certificate_of_a_request", a_certificate);
}

static uint32_t known(const char *word)
{
    return word[0] == '-'   ? KMIP_READINESS_NOT_KNOWN
           : word[0] == 'y' ? KMIP_READINESS_YES
                            : KMIP_READINESS_NO;
}

/* What a completion found, and the line it is compared with. */
struct found {
    _Atomic int done;
    const row *row;
};

static void is_ready(const kmip_readiness *readiness, const row *row)
{
    CHECK(kmip_readiness_answer(readiness, KMIP_READINESS_OF_ALL) == KMIP_READINESS_NO);
    CHECK(kmip_readiness_answer(readiness, KMIP_READINESS_OF_CONNECTION) == KMIP_READINESS_NO);
    CHECK(kmip_readiness_answer(readiness, KMIP_READINESS_OF_SERVER) == known(row->field[1]));
    CHECK(kmip_readiness_answer(readiness, KMIP_READINESS_OF_ENCAPSULATION) ==
          known(row->field[2]));
    char why[256];
    snprintf(why, sizeof why, "%.250s", row->field[3]);
    for (char *at = why; *at != '\0'; at++) {
        *at = *at == '_' ? ' ' : *at;
    }
    const char *said = kmip_readiness_explanation(readiness);
    CHECK(strncmp(said, "Not ready for post-quantum", 26) == 0 && strstr(said, why) != NULL);
}

static void answered(void *user, kmip_status status, const void *response, const kmip_error *error)
{
    struct found *found = user;
    (void)error;
    CHECK(status == KMIP_STATUS_OK);
    if (status == KMIP_STATUS_OK) {
        is_ready(response, found->row);
    }
    found->done = 1;
}

static void ready(const row *row)
{
    kmip_options options = to(row->field[0]);
    options.groups = "secp256r1";
    kmip_client *client = NULL;
    kmip_readiness *readiness = NULL;
    GOES(kmip_connect(&options, &client, &error));
    GOES(kmip_post_quantum_readiness(client, &readiness, &error));
    is_ready(readiness, row);
    kmip_readiness_free(readiness);
    kmip_client_free(client);

    struct found found = {0, row};
    kmip_async_pool *pool = NULL;
    GOES(kmip_async_pool_new(&options, 1, NULL, &pool, &error));
    GOES(kmip_async_post_quantum_readiness(pool, answered, &found, &error));
    for (int left = 1000; !found.done && left > 0; left--) {
        nanosleep(&(struct timespec){.tv_nsec = 10000000}, NULL);
    }
    CHECK(found.done);
    kmip_async_pool_free(pool);
}

static void common_shortcut_ready_for_post_quantum(void)
{
    rows("shortcut_ready_for_post_quantum", ready);
    CHECK(kmip_readiness_answer(NULL, KMIP_READINESS_OF_ALL) == KMIP_READINESS_NOT_KNOWN);
    CHECK(kmip_readiness_explanation(NULL) == NULL);
    kmip_readiness_free(NULL);
}

int main(void)
{
    common_shortcut_data_in_one_call();
    common_shortcut_data_of_a_vector();
    common_shortcut_data_that_is_not_whole();
    common_shortcut_data_with_something_else_said();
    common_shortcut_object_by_its_name();
    common_shortcut_key_derived();
    common_shortcut_key_derived_refused();
    common_shortcut_attributes_said_twice();
    common_shortcut_key_wrapped_with_another();
    common_shortcut_key_that_is_not_wrapped();
    common_shortcut_certificate_of_a_request();
    common_shortcut_ready_for_post_quantum();
    if (failures != 0) {
        fprintf(stderr, "%d checks failed\n", failures);
        return 1;
    }
    printf("ok\n");
    return 0;
}
