/*
 * The common tests (common_cases.c) of data in parts. tests/c.rs starts a server for each
 * line of the cases, and looks at how many requests those were sent. The environment is that
 * of common_waiting.c.
 */

#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "cases.h"
#include "kmipkit.h"

static int failures = 0;

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__,  \
                    #condition);                                              \
            failures++;                                                       \
        }                                                                     \
    } while (0)

#define OK(call) CHECK((call) == KMIP_STATUS_OK)

struct bytes {
    uint8_t data[FIELD];
    size_t len;
};

static void append(struct bytes *to, const uint8_t *data, size_t len)
{
    CHECK(to->len + len <= sizeof to->data);
    if (len != 0 && to->len + len <= sizeof to->data) {
        memcpy(to->data + to->len, data, len);
        to->len += len;
    }
}

static struct bytes of_hex(const char *hex)
{
    struct bytes out = {{0}, 0};
    out.len = unhex(hex, out.data);
    return out;
}

static bool same(const struct bytes *one, const uint8_t *data, size_t len)
{
    return one->len == len && (len == 0 || memcmp(one->data, data, len) == 0);
}

/* The options for the next server of `script`, whose port is told to tests/c.rs. */
static kmip_options to(const char *script, const char *which)
{
    static char all[4096];
    if (all[0] == '\0') {
        snprintf(all, sizeof all, " %s", getenv("KMIP_TEST_SCRIPTS"));
    }
    char wanted[128];
    snprintf(wanted, sizeof wanted, " %s=", script);
    char *found = strstr(all, wanted);
    if (found == NULL) {
        fprintf(stderr, "no more servers of %s\n", script);
        exit(2);
    }
    found[1] = '.'; /* taken */
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = (uint16_t)atoi(found + strlen(wanted));
    options.ca_file = getenv("KMIP_TEST_CA");
    options.certificate_file = getenv("KMIP_TEST_CERT");
    options.key_file = getenv("KMIP_TEST_KEY");
    options.version = KMIP_VERSION_2_1;
    printf("%s %u\n", which, (unsigned)options.port);
    return options;
}

static kmip_item *parameters(uint32_t tag, uint32_t value)
{
    kmip_item *item = kmip_item_structure(KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS);
    CHECK(kmip_item_add(item, kmip_item_enumeration(tag, value)));
    return item;
}

static const uint8_t IV[12] = {7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7};

static void activate(kmip_client *client, const char *id)
{
    kmip_activate_request request = KMIP_ACTIVATE_REQUEST_INIT;
    request.unique_identifier.text = id;
    kmip_activate_response activated = KMIP_ACTIVATE_RESPONSE_INIT;
    OK(kmip_activate(client, &request, &activated, NULL));
    kmip_response_free(&activated);
}

/* Makes a key and activates it: AES, or HMAC of SHA-256. */
static void make(kmip_client *client, bool aes, char id[128])
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    if (aes) {
        OK(kmip_create_request_set_aes_key(&request, attributes, 256, KMIP_KEY_PURPOSE_ENCRYPT, NULL));
    } else {
        OK(kmip_create_request_set_hmac_key(&request, attributes, KMIP_HASHING_ALGORITHM_SHA_256,
                                            256, NULL));
    }
    kmip_create_response made = KMIP_CREATE_RESPONSE_INIT;
    OK(kmip_create(client, &request, &made, NULL));
    snprintf(id, 128, "%s", made.unique_identifier.text);
    kmip_response_free(&made);
    kmip_attributes_free(attributes);
    activate(client, id);
}

/* ---- The parts of either client ---- */

/* What a completion was told: a copy of what was lent to it. */
struct told {
    _Atomic int done;
    kmip_status status;
    uint32_t operation;
    kmip_async_client *client;
    struct bytes data;
    struct bytes tag;
    uint32_t validity;
    char text[512];
    bool interrupted;
    bool may_be_done; /* its one step, not sure */
};

static kmip_status wait_for_it(struct told *told)
{
    for (int left = 1000; !told->done && left > 0; left--) {
        nanosleep(&(struct timespec){.tv_nsec = 1000000}, NULL);
    }
    CHECK(told->done);
    told->done = 0;
    return told->status;
}

static void got(void *user, kmip_status status, kmip_async_client *client, const kmip_error *error)
{
    (void)error;
    struct told *told = user;
    told->client = client;
    told->status = status;
    told->done = 1;
}

static void piece(void *user, kmip_status status, const void *response, const kmip_error *error)
{
    struct told *told = user;
    if (error != NULL) {
        snprintf(told->text, sizeof told->text, "%s", kmip_error_message(error));
        const kmip_error_values *values = kmip_error_get_values(error);
        told->interrupted = values != NULL && values->interrupted;
        told->may_be_done =
            values != NULL && values->done.count == 1 && !values->done.items[0].sure;
    }
    const kmip_bytes *given = response;
    if (given != NULL) {
        append(&told->data, given->data, given->len);
    }
    told->status = status;
    told->done = 1;
}

/* What the end of each operation has. */
static void read_end(struct told *told, const void *response)
{
    switch (told->operation) {
    case KMIP_OPERATION_ENCRYPT: {
        const kmip_encrypt_response *end = response;
        append(&told->data, end->data.data, end->data.len);
        append(&told->tag, end->authenticated_encryption_tag.data,
               end->authenticated_encryption_tag.len);
        break;
    }
    case KMIP_OPERATION_DECRYPT: {
        const kmip_decrypt_response *end = response;
        append(&told->data, end->data.data, end->data.len);
        break;
    }
    case KMIP_OPERATION_HASH: {
        const kmip_hash_response *end = response;
        append(&told->data, end->data.data, end->data.len);
        break;
    }
    case KMIP_OPERATION_MAC: {
        const kmip_mac_response *end = response;
        append(&told->data, end->mac_data.data, end->mac_data.len);
        break;
    }
    case KMIP_OPERATION_SIGN: {
        const kmip_sign_response *end = response;
        append(&told->data, end->signature_data.data, end->signature_data.len);
        break;
    }
    case KMIP_OPERATION_MAC_VERIFY:
        told->validity = ((const kmip_mac_verify_response *)response)->validity_indicator;
        break;
    default:
        told->validity = ((const kmip_signature_verify_response *)response)->validity_indicator;
        break;
    }
}

static void only_ends(void *user, kmip_status status, const void *response, const kmip_error *error)
{
    (void)response;
    (void)error;
    struct told *told = user;
    told->status = status;
    told->done = 1;
}

static void ended(void *user, kmip_status status, const void *response, const kmip_error *error)
{
    (void)error;
    struct told *told = user;
    if (response != NULL) {
        read_end(told, response);
    }
    told->status = status;
    told->done = 1;
}

/* The answer of any of the operations. */
union answer {
    size_t size;
    kmip_encrypt_response encrypt;
    kmip_decrypt_response decrypt;
    kmip_hash_response hash;
    kmip_mac_response mac;
    kmip_mac_verify_response mac_verify;
    kmip_sign_response sign;
    kmip_signature_verify_response signature_verify;
};

static size_t size_of(uint32_t operation)
{
    switch (operation) {
    case KMIP_OPERATION_ENCRYPT:
        return sizeof(kmip_encrypt_response);
    case KMIP_OPERATION_DECRYPT:
        return sizeof(kmip_decrypt_response);
    case KMIP_OPERATION_HASH:
        return sizeof(kmip_hash_response);
    case KMIP_OPERATION_MAC:
        return sizeof(kmip_mac_response);
    case KMIP_OPERATION_SIGN:
        return sizeof(kmip_sign_response);
    case KMIP_OPERATION_MAC_VERIFY:
        return sizeof(kmip_mac_verify_response);
    default:
        return sizeof(kmip_signature_verify_response);
    }
}

/* Sends `data` in `count` pieces with one of the two clients: all that it gave. */
static struct told in_parts(kmip_client *client, const kmip_async_client *later, uint32_t operation,
                            const void *request, const struct bytes *data, size_t count)
{
    struct told told = {0};
    told.operation = operation;
    const bool decrypts = operation == KMIP_OPERATION_DECRYPT;
    const size_t size = (data->len + count - 1) / count;
    kmip_parts *parts = NULL;
    kmip_async_parts *async = NULL;
    if (later == NULL) {
        OK(kmip_parts_new(client, operation, request, NULL, &parts, NULL));
    } else {
        OK(kmip_async_parts_new(later, operation, request, NULL, &async, NULL));
    }
    for (size_t at = 0; at < data->len; at += size) {
        const uint8_t *from = data->data + at;
        const size_t len = data->len - at < size ? data->len - at : size;
        if (later == NULL) {
            kmip_buffer out = KMIP_BUFFER_INIT;
            OK((decrypts ? kmip_decrypt_parts_add : kmip_parts_add)(parts, from, len, &out, NULL));
            append(&told.data, out.data, out.len);
            kmip_buffer_free(&out);
        } else {
            OK((decrypts ? kmip_async_decrypt_parts_add
                         : kmip_async_parts_add)(async, from, len, piece, &told, NULL));
            OK(wait_for_it(&told));
        }
    }
    if (later == NULL) {
        union answer answer;
        memset(&answer, 0, sizeof answer);
        answer.size = size_of(operation);
        OK(kmip_parts_finish(parts, &answer, NULL));
        read_end(&told, &answer);
        kmip_response_free(&answer);
    } else {
        OK(kmip_async_parts_finish(async, ended, &told, NULL));
        OK(wait_for_it(&told));
    }
    kmip_parts_free(parts);
    kmip_async_parts_free(async);
    return told;
}

/* ---- The cases ---- */

static void gives_the_same(kmip_client *client, const kmip_async_client *later,
                           const struct bytes *data, size_t count)
{
    char key[128];
    char mac_key[128];
    make(client, true, key);
    make(client, false, mac_key);
    kmip_item *gcm = parameters(KMIP_TAG_BLOCK_CIPHER_MODE, KMIP_BLOCK_CIPHER_MODE_GCM);
    CHECK(kmip_item_add(gcm, kmip_item_integer(KMIP_TAG_TAG_LENGTH, 16)));

    kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
    encrypt.unique_identifier.text = key;
    encrypt.cryptographic_parameters = gcm;
    encrypt.iv_counter_nonce = (kmip_bytes){IV, sizeof IV};
    const struct told sealed =
        in_parts(client, later, KMIP_OPERATION_ENCRYPT, &encrypt, data, count);
    encrypt.data.data = data->data;
    encrypt.data.len = data->len;
    kmip_encrypt_response once = KMIP_ENCRYPT_RESPONSE_INIT;
    OK(kmip_encrypt(client, &encrypt, &once, NULL));
    CHECK(same(&sealed.data, once.data.data, once.data.len));
    CHECK(sealed.tag.len == 16 && same(&sealed.tag, once.authenticated_encryption_tag.data,
                                       once.authenticated_encryption_tag.len));
    kmip_response_free(&once);

    kmip_decrypt_request decrypt = KMIP_DECRYPT_REQUEST_INIT;
    decrypt.unique_identifier.text = key;
    decrypt.cryptographic_parameters = gcm;
    decrypt.iv_counter_nonce = (kmip_bytes){IV, sizeof IV};
    decrypt.authenticated_encryption_tag = (kmip_bytes){sealed.tag.data, sealed.tag.len};
    const struct told opened =
        in_parts(client, later, KMIP_OPERATION_DECRYPT, &decrypt, &sealed.data, count);
    CHECK(same(&opened.data, data->data, data->len));
    kmip_item_free(gcm);

    kmip_item *sha256 = parameters(KMIP_TAG_HASHING_ALGORITHM, KMIP_HASHING_ALGORITHM_SHA_256);
    kmip_hash_request hash = KMIP_HASH_REQUEST_INIT;
    hash.cryptographic_parameters = sha256;
    const struct told hashed = in_parts(client, later, KMIP_OPERATION_HASH, &hash, data, count);
    hash.data.data = data->data;
    hash.data.len = data->len;
    kmip_hash_response digest = KMIP_HASH_RESPONSE_INIT;
    OK(kmip_hash(client, &hash, &digest, NULL));
    CHECK(same(&hashed.data, digest.data.data, digest.data.len));
    kmip_response_free(&digest);
    kmip_item_free(sha256);

    kmip_mac_request mac = KMIP_MAC_REQUEST_INIT;
    mac.unique_identifier.text = mac_key;
    const struct told maced = in_parts(client, later, KMIP_OPERATION_MAC, &mac, data, count);
    mac.data.data = data->data;
    mac.data.len = data->len;
    kmip_mac_response code = KMIP_MAC_RESPONSE_INIT;
    OK(kmip_mac(client, &mac, &code, NULL));
    CHECK(same(&maced.data, code.mac_data.data, code.mac_data.len));
    kmip_response_free(&code);
    kmip_mac_verify_request verify = KMIP_MAC_VERIFY_REQUEST_INIT;
    verify.unique_identifier.text = mac_key;
    verify.mac_data = (kmip_bytes){maced.data.data, maced.data.len};
    CHECK(in_parts(client, later, KMIP_OPERATION_MAC_VERIFY, &verify, data, count).validity ==
          KMIP_VALIDITY_INDICATOR_VALID);

    kmip_attributes *common = kmip_attributes_new();
    kmip_attributes *private_only = kmip_attributes_new();
    kmip_attributes *public_only = kmip_attributes_new();
    kmip_create_key_pair_request pair = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
    kmip_attributes_add_enumeration(common, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA);
    kmip_attributes_add_integer(common, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 2048);
    kmip_attributes_add_integer(private_only, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                                KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN);
    kmip_attributes_add_integer(public_only, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                                KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY);
    pair.common_attributes = common;
    pair.private_key_attributes = private_only;
    pair.public_key_attributes = public_only;
    kmip_create_key_pair_response keys = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
    OK(kmip_create_key_pair(client, &pair, &keys, NULL));
    activate(client, keys.private_key_unique_identifier.text);
    activate(client, keys.public_key_unique_identifier.text);
    kmip_item *rsa = parameters(KMIP_TAG_PADDING_METHOD, KMIP_PADDING_METHOD_PKCS1_V1_5);
    CHECK(kmip_item_add(rsa, kmip_item_enumeration(KMIP_TAG_HASHING_ALGORITHM,
                                                   KMIP_HASHING_ALGORITHM_SHA_256)));
    CHECK(kmip_item_add(
        rsa, kmip_item_enumeration(KMIP_TAG_DIGITAL_SIGNATURE_ALGORITHM,
                                   KMIP_DIGITAL_SIGNATURE_ALGORITHM_SHA_256_WITH_RSA_ENCRYPTION)));
    kmip_sign_request sign = KMIP_SIGN_REQUEST_INIT;
    sign.unique_identifier = keys.private_key_unique_identifier;
    sign.cryptographic_parameters = rsa;
    const struct told signature = in_parts(client, later, KMIP_OPERATION_SIGN, &sign, data, count);
    kmip_signature_verify_request valid = KMIP_SIGNATURE_VERIFY_REQUEST_INIT;
    valid.unique_identifier = keys.public_key_unique_identifier;
    valid.cryptographic_parameters = rsa;
    valid.signature_data = (kmip_bytes){signature.data.data, signature.data.len};
    CHECK(in_parts(client, later, KMIP_OPERATION_SIGNATURE_VERIFY, &valid, data, count).validity ==
          KMIP_VALIDITY_INDICATOR_VALID);
    kmip_item_free(rsa);
    kmip_response_free(&keys);
    kmip_attributes_free(common);
    kmip_attributes_free(private_only);
    kmip_attributes_free(public_only);
}

static void what_one_gives(const row *row)
{
    const kmip_options options = to(row->field[0], "one");
    const struct bytes data = of_hex(row->field[2]);
    const size_t count = (size_t)atoi(row->field[1]);
    kmip_client *client = NULL;
    OK(kmip_connect(&options, &client, NULL));
    gives_the_same(client, NULL, &data, count);
    kmip_async_pool *pool = NULL;
    OK(kmip_async_pool_new(&options, 1, NULL, &pool, NULL));
    struct told taken = {0};
    OK(kmip_async_pool_acquire(pool, got, &taken, NULL));
    OK(wait_for_it(&taken));
    gives_the_same(client, taken.client, &data, count);
    kmip_async_client_free(taken.client);
    kmip_async_pool_free(pool);
    kmip_client_free(client);
}

/* A *Hash* in parts. */
static kmip_parts *hashing(kmip_client *client)
{
    kmip_item *sha256 = parameters(KMIP_TAG_HASHING_ALGORITHM, KMIP_HASHING_ALGORITHM_SHA_256);
    kmip_hash_request request = KMIP_HASH_REQUEST_INIT;
    request.cryptographic_parameters = sha256;
    kmip_parts *parts = NULL;
    OK(kmip_hash_parts(client, &request, NULL, &parts, NULL));
    kmip_item_free(sha256);
    return parts;
}

static void of_nothing(const row *row)
{
    const struct bytes expected = of_hex(row->field[1]);
    for (int empty = 0; empty < 2; empty++) {
        const kmip_options options = to(row->field[0], "nothing");
        kmip_client *client = NULL;
        OK(kmip_connect(&options, &client, NULL));
        kmip_parts *parts = hashing(client);
        if (empty) {
            OK(kmip_parts_add(parts, NULL, 0, NULL, NULL));
        }
        kmip_hash_response digest = KMIP_HASH_RESPONSE_INIT;
        OK(kmip_hash_parts_finish(parts, &digest, NULL));
        CHECK(same(&expected, digest.data.data, digest.data.len));
        kmip_response_free(&digest);
        kmip_parts_free(parts);
        kmip_client_free(client);
    }
}

static void closed(const row *row)
{
    kmip_options options = to(row->field[0], "closed");
    const uint32_t also[] = {KMIP_OPERATION_HASH};
    kmip_retry retry = KMIP_RETRY_INIT;
    retry.attempts = 2;
    retry.also.items = also;
    retry.also.count = 1;
    options.retry = &retry;
    kmip_client *client = NULL;
    OK(kmip_connect(&options, &client, NULL));
    kmip_parts *parts = hashing(client);
    OK(kmip_parts_add(parts, (const uint8_t *)"one", 3, NULL, NULL));
    kmip_error *error = NULL;
    CHECK(kmip_parts_add(parts, (const uint8_t *)"two", 3, NULL, &error) != KMIP_STATUS_OK);
    const kmip_error_values *values = kmip_error_get_values(error);
    CHECK(values != NULL && values->interrupted && values->may_repeat);
    CHECK(values != NULL && values->during == KMIP_OPERATION_HASH && values->left.count == 0);
    kmip_error_free(error);
    error = NULL;
    CHECK(kmip_parts_add(parts, (const uint8_t *)"three", 5, NULL, &error) != KMIP_STATUS_OK);
    CHECK(kmip_error_nothing_was_sent(error));
    kmip_error_free(error);
    error = NULL;
    kmip_hash_response digest = KMIP_HASH_RESPONSE_INIT;
    CHECK(kmip_hash_parts_finish(parts, &digest, &error) != KMIP_STATUS_OK);
    CHECK(kmip_error_nothing_was_sent(error));
    kmip_error_free(error);
    kmip_parts_free(parts);
    kmip_client_free(client);
}

static void unverified(const row *row)
{
    const kmip_options options = to(row->field[0], "unverified");
    const struct bytes data = of_hex(row->field[1]);
    kmip_client *client = NULL;
    OK(kmip_connect(&options, &client, NULL));
    char key[128];
    make(client, true, key);
    kmip_item *gcm = parameters(KMIP_TAG_BLOCK_CIPHER_MODE, KMIP_BLOCK_CIPHER_MODE_GCM);
    CHECK(kmip_item_add(gcm, kmip_item_integer(KMIP_TAG_TAG_LENGTH, 16)));
    kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
    encrypt.unique_identifier.text = key;
    encrypt.cryptographic_parameters = gcm;
    encrypt.iv_counter_nonce = (kmip_bytes){IV, sizeof IV};
    encrypt.data.data = data.data;
    encrypt.data.len = data.len;
    kmip_encrypt_response once = KMIP_ENCRYPT_RESPONSE_INIT;
    OK(kmip_encrypt(client, &encrypt, &once, NULL));
    static const uint8_t another[16] = {0};
    kmip_decrypt_request decrypt = KMIP_DECRYPT_REQUEST_INIT;
    decrypt.unique_identifier.text = key;
    decrypt.cryptographic_parameters = gcm;
    decrypt.iv_counter_nonce = (kmip_bytes){IV, sizeof IV};
    decrypt.authenticated_encryption_tag = (kmip_bytes){another, sizeof another};
    kmip_parts *parts = NULL;
    OK(kmip_decrypt_parts(client, &decrypt, NULL, &parts, NULL));
    kmip_buffer given = KMIP_BUFFER_INIT;
    /* C has no type for it: the function that adds says it. */
    const size_t half = once.data.len / 2;
    OK(kmip_decrypt_parts_add(parts, once.data.data, half, &given, NULL));
    kmip_buffer_free(&given);
    OK(kmip_decrypt_parts_add(parts, once.data.data + half, once.data.len - half, &given, NULL));
    kmip_buffer_free(&given);
    kmip_decrypt_response end = KMIP_DECRYPT_RESPONSE_INIT;
    CHECK(kmip_decrypt_parts_finish(parts, &end, NULL) != KMIP_STATUS_OK);
    kmip_parts_free(parts);
    kmip_response_free(&once);
    kmip_item_free(gcm);
    kmip_client_free(client);
}

static void missing(const row *row)
{
    const kmip_options options = to(row->field[0], "missing");
    struct bytes says = of_hex(row->field[1]);
    says.data[says.len] = '\0';
    kmip_client *client = NULL;
    OK(kmip_connect(&options, &client, NULL));
    char key[128];
    make(client, false, key);
    kmip_mac_request request = KMIP_MAC_REQUEST_INIT;
    request.unique_identifier.text = key;
    kmip_parts *parts = NULL;
    OK(kmip_mac_parts(client, &request, NULL, &parts, NULL));
    OK(kmip_parts_add(parts, (const uint8_t *)"one", 3, NULL, NULL));
    kmip_mac_response end = KMIP_MAC_RESPONSE_INIT;
    kmip_error *error = NULL;
    CHECK(kmip_mac_parts_finish(parts, &end, &error) != KMIP_STATUS_OK);
    const kmip_error_values *values = kmip_error_get_values(error);
    CHECK(values != NULL && values->interrupted);
    CHECK(error != NULL && strstr(kmip_error_message(error), (const char *)says.data) != NULL);
    kmip_error_free(error);
    kmip_parts_free(parts);
    kmip_client_free(client);
}

static kmip_status asks(kmip_client *client, kmip_error **error)
{
    kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    const kmip_status status = kmip_query(client, &query, &answer, error);
    kmip_response_free(&answer);
    return status;
}

static void meanwhile(const row *row)
{
    const kmip_options options = to(row->field[0], "meanwhile");
    kmip_client *client = NULL;
    OK(kmip_connect(&options, &client, NULL));
    kmip_parts *parts = hashing(client);
    OK(kmip_parts_add(parts, (const uint8_t *)"one", 3, NULL, NULL));
    kmip_error *error = NULL;
    CHECK(asks(client, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_error_nothing_was_sent(error));
    kmip_error_free(error);
    kmip_parts_free(parts);
    OK(asks(client, NULL));
    parts = hashing(client);
    kmip_client_free(client);
    CHECK(kmip_parts_add(parts, (const uint8_t *)"one", 3, NULL, NULL) != KMIP_STATUS_OK);
    kmip_parts_free(parts);
}

/* A *Hash* in parts without blocking. */
static kmip_async_parts *hashing_later(const kmip_async_client *client)
{
    kmip_item *sha256 = parameters(KMIP_TAG_HASHING_ALGORITHM, KMIP_HASHING_ALGORITHM_SHA_256);
    kmip_hash_request request = KMIP_HASH_REQUEST_INIT;
    request.cryptographic_parameters = sha256;
    kmip_async_parts *parts = NULL;
    OK(kmip_async_hash_parts(client, &request, NULL, &parts, NULL));
    kmip_item_free(sha256);
    return parts;
}

/* To add and to finish is an error, with nothing sent; and it frees them. */
static void are_closed(kmip_async_parts *parts, struct told *told)
{
    kmip_error *error = NULL;
    CHECK(kmip_async_parts_add(parts, (const uint8_t *)"more", 4, piece, told, &error) ==
          KMIP_STATUS_CONFIGURATION);
    CHECK(kmip_error_nothing_was_sent(error));
    kmip_error_free(error);
    error = NULL;
    CHECK(kmip_async_parts_finish(parts, ended, told, &error) == KMIP_STATUS_CONFIGURATION);
    CHECK(kmip_error_nothing_was_sent(error));
    kmip_error_free(error);
    kmip_async_parts_free(parts);
}

static void cancelled(const row *row)
{
    const kmip_options options = to(row->field[0], "cancelled");
    kmip_async_pool *pool = NULL;
    OK(kmip_async_pool_new(&options, 1, NULL, &pool, NULL));
    struct told taken = {0}, told = {0}, asked = {0}, lost = {0};
    OK(kmip_async_pool_acquire(pool, got, &taken, NULL));
    OK(wait_for_it(&taken));
    kmip_async_parts *parts = hashing_later(taken.client);
    OK(kmip_async_parts_add(parts, (const uint8_t *)"one", 3, piece, &told, NULL));
    OK(wait_for_it(&told));
    OK(kmip_async_parts_add(parts, (const uint8_t *)"two", 3, piece, &told, NULL));
    OK(wait_for_it(&told));
    kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
    OK(kmip_async_send(kmip_async_client_pool(taken.client), KMIP_OPERATION_QUERY, &query, only_ends,
                       &asked, NULL));
    OK(kmip_async_parts_add(parts, (const uint8_t *)"LOST", 4, piece, &lost, NULL));
    kmip_async_pool_cancel(pool, &lost);
    CHECK(wait_for_it(&lost) == KMIP_STATUS_CANCELLED);
    CHECK(lost.interrupted && strstr(lost.text, "before it was sent") == NULL);
    OK(wait_for_it(&asked));
    are_closed(parts, &told);
    kmip_async_client_free(taken.client);
    kmip_async_pool_free(pool);
}

/* Cancelled with its request in the server: it does not say that nothing was sent. */
static void cancelled_on_its_way(void)
{
    const kmip_options options = to("Streams,Hash:Silent", "cancelled");
    kmip_async_pool *pool = NULL;
    OK(kmip_async_pool_new(&options, 1, NULL, &pool, NULL));
    struct told taken = {0}, told = {0}, lost = {0};
    OK(kmip_async_pool_acquire(pool, got, &taken, NULL));
    OK(wait_for_it(&taken));
    kmip_async_parts *parts = hashing_later(taken.client);
    OK(kmip_async_parts_add(parts, (const uint8_t *)"one", 3, piece, &told, NULL));
    OK(wait_for_it(&told));
    /* This sends the one before, which has no answer. */
    OK(kmip_async_parts_add(parts, (const uint8_t *)"two", 3, piece, &lost, NULL));
    nanosleep(&(struct timespec){.tv_sec = 1}, NULL);
    kmip_async_pool_cancel(pool, &lost);
    CHECK(wait_for_it(&lost) == KMIP_STATUS_CANCELLED);
    CHECK(lost.may_be_done);
    CHECK(strstr(lost.text, "before it was sent") == NULL);
    are_closed(parts, &told);
    kmip_async_client_free(taken.client);
    kmip_async_pool_free(pool);
}

static void pool_closed_with_them(const row *row)
{
    const kmip_options options = to(row->field[0], "pool_closed_with_them");
    kmip_async_pool *pool = NULL;
    OK(kmip_async_pool_new(&options, 1, NULL, &pool, NULL));
    struct told taken = {0}, told = {0}, asked = {0};
    OK(kmip_async_pool_acquire(pool, got, &taken, NULL));
    OK(wait_for_it(&taken));
    kmip_async_parts *parts = hashing_later(taken.client);
    kmip_async_client_free(taken.client);
    OK(kmip_async_parts_add(parts, (const uint8_t *)"one", 3, piece, &told, NULL));
    OK(wait_for_it(&told));
    kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
    OK(kmip_async_send(pool, KMIP_OPERATION_QUERY, &query, only_ends, &asked, NULL));
    kmip_async_pool_free(pool);
    CHECK(wait_for_it(&asked) == KMIP_STATUS_CONFIGURATION && !asked.may_be_done);
    kmip_async_parts_free(parts);
}

static void not_added(const row *row)
{
    const kmip_options options = to(row->field[0], "not_added");
    kmip_client *client = NULL;
    OK(kmip_connect(&options, &client, NULL));
    kmip_async_pool *pool = NULL;
    OK(kmip_async_pool_new(&options, 1, NULL, &pool, NULL));
    struct told taken = {0}, told = {0};
    OK(kmip_async_pool_acquire(pool, got, &taken, NULL));
    OK(wait_for_it(&taken));
    for (int what = 0; what < 2; what++) {
        kmip_parts *parts = hashing(client);
        OK(kmip_parts_add(parts, (const uint8_t *)"one", 3, NULL, NULL));
        CHECK((what == 0 ? kmip_parts_add_file(parts, "there-is-none", 0, NULL)
                         : kmip_parts_add(parts, NULL, 5, NULL, NULL)) != KMIP_STATUS_OK);
        kmip_error *error = NULL;
        CHECK(kmip_parts_add(parts, (const uint8_t *)"more", 4, NULL, &error) != KMIP_STATUS_OK);
        CHECK(kmip_error_nothing_was_sent(error));
        kmip_error_free(error);
        kmip_hash_response digest = KMIP_HASH_RESPONSE_INIT;
        CHECK(kmip_hash_parts_finish(parts, &digest, NULL) == KMIP_STATUS_CONFIGURATION);
        kmip_parts_free(parts);

        kmip_async_parts *later = hashing_later(taken.client);
        OK(kmip_async_parts_add(later, (const uint8_t *)"one", 3, piece, &told, NULL));
        OK(wait_for_it(&told));
        if (what == 0) {
            OK(kmip_async_parts_add_file(later, "there-is-none", 0, piece, &told, NULL));
            CHECK(wait_for_it(&told) != KMIP_STATUS_OK);
        } else {
            CHECK(kmip_async_parts_add(later, NULL, 5, piece, &told, NULL) != KMIP_STATUS_OK);
        }
        are_closed(later, &told);
    }
    kmip_async_client_free(taken.client);
    kmip_async_pool_free(pool);
    kmip_client_free(client);
}

static void common_parts_closed_by_a_cancellation(void)
{
    rows("parts_closed_by_a_cancellation", cancelled);
}

static void common_parts_closed_by_what_was_not_added(void)
{
    rows("parts_closed_by_what_was_not_added", not_added);
}

static void common_parts_give_what_one_request_gives(void)
{
    rows("parts_give_what_one_request_gives", what_one_gives);
}

static void common_parts_of_nothing(void)
{
    rows("parts_of_nothing", of_nothing);
}

static void common_parts_closed_by_an_error(void)
{
    rows("parts_closed_by_an_error", closed);
}

static void common_parts_decrypted_are_unverified(void)
{
    rows("parts_decrypted_are_unverified", unverified);
}

static void common_parts_say_a_missing_result(void)
{
    rows("parts_say_a_missing_result", missing);
}

static void common_parts_refuse_the_client_meanwhile(void)
{
    rows("parts_refuse_the_client_meanwhile", meanwhile);
}

static void common_async_pool_closed_with_parts_kept(void)
{
    rows("async_pool_closed_with_parts_kept", pool_closed_with_them);
}

int main(void)
{
    common_parts_give_what_one_request_gives();
    common_parts_of_nothing();
    common_parts_closed_by_an_error();
    common_parts_decrypted_are_unverified();
    common_parts_say_a_missing_result();
    common_parts_refuse_the_client_meanwhile();
    common_parts_closed_by_a_cancellation();
    cancelled_on_its_way();
    common_async_pool_closed_with_parts_kept();
    common_parts_closed_by_what_was_not_added();
    if (failures != 0) {
        fprintf(stderr, "%d checks failed\n", failures);
        return 1;
    }
    printf("ok\n");
    return 0;
}
