/*
 * The common tests (common_cases.c) of an AES key that two sides have from a KEM. tests/c.rs
 * starts a server for each line of the cases, and looks at how many requests those were sent.
 * The environment is that of common_waiting.c.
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

/* The options for the server of `script`, whose port is told to tests/c.rs. */
static kmip_options to(const char *script, const char *which)
{
    static char all[4096];
    snprintf(all, sizeof all, " %s", getenv("KMIP_TEST_SCRIPTS"));
    char wanted[256];
    snprintf(wanted, sizeof wanted, " %s=", script);
    const char *found = strstr(all, wanted);
    if (found == NULL) {
        fprintf(stderr, "no server of %s\n", script);
        exit(2);
    }
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = (uint16_t)atoi(found + strlen(wanted));
    options.ca_file = getenv("KMIP_TEST_CA");
    options.certificate_file = getenv("KMIP_TEST_CERT");
    options.key_file = getenv("KMIP_TEST_KEY");
    options.version = strncmp(script, "KEM", 3) == 0 ? KMIP_VERSION_3_0 : KMIP_VERSION_2_1;
    printf("%s %u\n", which, (unsigned)options.port);
    return options;
}

typedef struct pair {
    char public_key[128];
    char private_key[128];
} pair;

/* An ML-KEM pair, active. */
static pair make(kmip_client *client)
{
    kmip_attributes *common = kmip_attributes_new(), *agrees = kmip_attributes_new();
    CHECK(kmip_attributes_add_enumeration(common, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                          KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_KEM_768));
    CHECK(kmip_attributes_add_mask(agrees, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                                   KMIP_CRYPTOGRAPHIC_USAGE_MASK_KEY_AGREEMENT));
    kmip_create_key_pair_request request = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
    request.common_attributes = common;
    request.private_key_attributes = agrees;
    request.public_key_attributes = agrees;
    kmip_create_key_pair_response made = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
    OK(kmip_create_key_pair(client, &request, &made, NULL));
    pair ids;
    snprintf(ids.public_key, sizeof ids.public_key, "%s", made.public_key_unique_identifier.text);
    snprintf(ids.private_key, sizeof ids.private_key, "%s", made.private_key_unique_identifier.text);
    kmip_response_free(&made);
    kmip_attributes_free(common);
    kmip_attributes_free(agrees);
    const char *both[] = {ids.public_key, ids.private_key};
    for (int at = 0; at < 2; at++) {
        kmip_activate_request activate = KMIP_ACTIVATE_REQUEST_INIT;
        activate.unique_identifier.text = both[at];
        kmip_activate_response activated = KMIP_ACTIVATE_RESPONSE_INIT;
        OK(kmip_activate(client, &activate, &activated, NULL));
        kmip_response_free(&activated);
    }
    return ids;
}

static kmip_item *gcm_parameters(void)
{
    kmip_item *gcm = kmip_item_structure(KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS);
    CHECK(kmip_item_add(gcm, kmip_item_enumeration(KMIP_TAG_BLOCK_CIPHER_MODE,
                                                   KMIP_BLOCK_CIPHER_MODE_GCM)));
    CHECK(kmip_item_add(gcm, kmip_item_enumeration(KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                                   KMIP_CRYPTOGRAPHIC_ALGORITHM_AES)));
    CHECK(kmip_item_add(gcm, kmip_item_integer(KMIP_TAG_TAG_LENGTH, 16)));
    return gcm;
}

static const uint8_t IV[12] = {7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7};
static const uint8_t ORDER[] = {'a', 'n', ' ', 'o', 'r', 'd', 'e', 'r'};

/* Encrypts ORDER with the key: freed by the caller. */
static kmip_encrypt_response seal(kmip_client *client, const char *key)
{
    kmip_item *gcm = gcm_parameters();
    kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
    encrypt.unique_identifier.text = key;
    encrypt.cryptographic_parameters = gcm;
    encrypt.iv_counter_nonce = (kmip_bytes){IV, sizeof IV};
    encrypt.data.data = ORDER;
    encrypt.data.len = sizeof ORDER;
    kmip_encrypt_response said = KMIP_ENCRYPT_RESPONSE_INIT;
    OK(kmip_encrypt(client, &encrypt, &said, NULL));
    kmip_item_free(gcm);
    return said;
}

/* What one side encrypts the other opens. */
static void talk(kmip_client *client, const char *from, const char *at)
{
    CHECK(strcmp(from, at) != 0);
    kmip_encrypt_response said = seal(client, from);
    kmip_item *gcm = gcm_parameters();
    kmip_decrypt_request decrypt = KMIP_DECRYPT_REQUEST_INIT;
    decrypt.unique_identifier.text = at;
    decrypt.cryptographic_parameters = gcm;
    decrypt.iv_counter_nonce = (kmip_bytes){IV, sizeof IV};
    decrypt.data.data = said.data.data;
    decrypt.data.len = said.data.len;
    decrypt.authenticated_encryption_tag = said.authenticated_encryption_tag;
    kmip_decrypt_response heard = KMIP_DECRYPT_RESPONSE_INIT;
    OK(kmip_decrypt(client, &decrypt, &heard, NULL));
    CHECK(heard.data.len == sizeof ORDER && memcmp(heard.data.data, ORDER, sizeof ORDER) == 0);
    kmip_response_free(&heard);
    kmip_response_free(&said);
    kmip_item_free(gcm);
}

static void fixed(const row *row)
{
    const kmip_options options = to(row->field[0], "fixed");
    kmip_client *client = NULL;
    OK(kmip_connect(&options, &client, NULL));
    const pair ids = make(client);
    kmip_id secret = {0};
    secret.text = ids.private_key;
    uint8_t given[1088], info[FIELD], sealed[FIELD];
    memset(given, 7, sizeof given);
    const size_t len = unhex(row->field[2], info), wanted = unhex(row->field[3], sealed);
    kmip_shared_key got = KMIP_SHARED_KEY_INIT;
    OK(kmip_decapsulate_aes_key(client, &secret, given, sizeof given, atoi(row->field[1]), info, len,
                                0, NULL, &got, NULL));
    kmip_encrypt_response said = seal(client, got.key.text);
    CHECK(said.data.len == sizeof ORDER && wanted == sizeof ORDER + 16);
    CHECK(memcmp(said.data.data, sealed, sizeof ORDER) == 0);
    CHECK(said.authenticated_encryption_tag.len == 16 &&
          memcmp(said.authenticated_encryption_tag.data, sealed + sizeof ORDER, 16) == 0);
    kmip_response_free(&said);
    kmip_response_free(&got);
    kmip_client_free(client);
}

/* What a completion was told: a copy of what was lent to it. */
struct told {
    _Atomic int done;
    kmip_status status;
    char key[128];
    uint8_t encapsulated[1568];
    size_t len;
    size_t left;
};

static void copy(struct told *told, const kmip_shared_key *shared)
{
    snprintf(told->key, sizeof told->key, "%s", shared->key.text);
    CHECK(shared->encapsulated.len <= sizeof told->encapsulated);
    if (shared->encapsulated.len != 0) {
        memcpy(told->encapsulated, shared->encapsulated.data, shared->encapsulated.len);
    }
    told->len = shared->encapsulated.len;
    told->left = shared->left.count;
}

static void made(void *user, kmip_status status, const void *response, const kmip_error *error)
{
    (void)error;
    struct told *told = user;
    if (response != NULL) {
        copy(told, response);
    }
    told->status = status;
    told->done = 1;
}

static kmip_status wait_for_it(struct told *told)
{
    for (int left = 5000; !told->done && left > 0; left--) {
        nanosleep(&(struct timespec){.tv_nsec = 1000000}, NULL);
    }
    CHECK(told->done);
    return told->status;
}

static void both_sides(const row *row)
{
    const kmip_options options = to(row->field[0], "both");
    const int32_t bits = atoi(row->field[1]);
    uint8_t info[FIELD];
    const size_t len = unhex(row->field[2], info);
    kmip_client *client = NULL;
    OK(kmip_connect(&options, &client, NULL));
    const pair ids = make(client);
    kmip_id open = {0}, secret = {0};
    open.text = ids.public_key;
    secret.text = ids.private_key;

    struct told from = {0}, at = {0};
    kmip_shared_key shared = KMIP_SHARED_KEY_INIT;
    OK(kmip_encapsulate_aes_key(client, &open, bits, info, len, 0, NULL, &shared, NULL));
    copy(&from, &shared);
    CHECK(strcmp(shared.kem_key.text, ids.public_key) == 0);
    kmip_response_free(&shared);
    shared = (kmip_shared_key)KMIP_SHARED_KEY_INIT;
    OK(kmip_decapsulate_aes_key(client, &secret, from.encapsulated, from.len, bits, info, len, 0,
                                NULL, &shared, NULL));
    copy(&at, &shared);
    kmip_response_free(&shared);
    CHECK(from.left == 0 && at.left == 0 && at.len == 0 && from.len == 1088);
    talk(client, from.key, at.key);

    kmip_async_pool *pool = NULL;
    OK(kmip_async_pool_new(&options, 1, NULL, &pool, NULL));
    struct told later = {0}, end = {0};
    OK(kmip_async_encapsulate_aes_key(pool, &open, bits, info, len, 0, NULL, made, &later, NULL));
    OK(wait_for_it(&later));
    OK(kmip_async_decapsulate_aes_key(pool, &secret, later.encapsulated, later.len, bits, info, len,
                                      0, NULL, made, &end, NULL));
    OK(wait_for_it(&end));
    talk(client, later.key, end.key);
    kmip_async_pool_free(pool);
    kmip_client_free(client);
}

static void left_is_said(const kmip_left *left, size_t count, const char *types)
{
    CHECK(count == (strcmp(types, "-") == 0 ? 0u : 1u));
    for (size_t at = 0; at < count; at++) {
        CHECK(left[at].has_object && left[at].sure && left[at].why[0] != '\0');
        CHECK(left[at].name != NULL && strncmp(left[at].name, "kmipkit-kem-", 12) == 0);
        CHECK(left[at].object_type == KMIP_OBJECT_TYPE_SECRET_DATA);
    }
}

static void says(const row *row)
{
    const kmip_options options = to(row->field[0], "left");
    kmip_client *client = NULL;
    OK(kmip_connect(&options, &client, NULL));
    const pair ids = make(client);
    kmip_id open = {0};
    open.text = ids.public_key;
    kmip_shared_key shared = KMIP_SHARED_KEY_INIT;
    kmip_error *error = NULL;
    const kmip_status status = kmip_encapsulate_aes_key(client, &open, 256, (const uint8_t *)"orders",
                                                        6, 0, NULL, &shared, &error);
    if (strcmp(row->field[1], "key") == 0) {
        CHECK(status == KMIP_STATUS_OK);
        left_is_said(shared.left.items, shared.left.count, row->field[2]);
    } else {
        CHECK(status != KMIP_STATUS_OK);
        const kmip_error_values *values = kmip_error_get_values(error);
        CHECK(values != NULL && values->interrupted);
        if (values != NULL) {
            CHECK(values->may_repeat == (values->left.count == 0));
            left_is_said(values->left.items, values->left.count, row->field[2]);
        }
    }
    kmip_error_free(error);
    kmip_response_free(&shared);
    kmip_client_free(client);
}

static void refused(const row *row)
{
    const kmip_options options = to(row->field[0], "refused");
    kmip_client *client = NULL;
    OK(kmip_connect(&options, &client, NULL));
    const int32_t bits = atoi(row->field[1]);
    uint8_t info[FIELD];
    const size_t len = unhex(row->field[2], info);
    static const uint8_t zeros[1568] = {0};
    kmip_id key = {0};
    key.text = "key";
    for (int sends = 0; sends < (strcmp(row->field[4], "both") == 0 ? 2 : 1); sends++) {
        kmip_shared_key shared = KMIP_SHARED_KEY_INIT;
        kmip_error *error = NULL;
        CHECK((sends ? kmip_encapsulate_aes_key(client, &key, bits, info, len, 0, NULL, &shared, &error)
                     : kmip_decapsulate_aes_key(client, &key, zeros, (size_t)atoi(row->field[3]), bits,
                                                info, len, 0, NULL, &shared, &error)) != KMIP_STATUS_OK);
        CHECK(kmip_error_nothing_was_sent(error));
        kmip_error_free(error);
        kmip_response_free(&shared);
    }
    kmip_client_free(client);
}

static void common_kem_key_the_same_on_both_sides(void)
{
    rows("kem_key_the_same_on_both_sides", both_sides);
}

static void common_kem_key_of_fixed_bytes(void)
{
    rows("kem_key_of_fixed_bytes", fixed);
}

static void common_kem_key_says_what_is_left(void)
{
    rows("kem_key_says_what_is_left", says);
}

static void common_kem_key_refused_before_sending(void)
{
    rows("kem_key_refused_before_sending", refused);
}

int main(void)
{
    common_kem_key_the_same_on_both_sides();
    common_kem_key_of_fixed_bytes();
    common_kem_key_says_what_is_left();
    common_kem_key_refused_before_sending();
    if (failures != 0) {
        fprintf(stderr, "%d checks failed\n", failures);
        return 1;
    }
    puts("ok");
    return 0;
}
