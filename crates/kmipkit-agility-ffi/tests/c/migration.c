/*
 * Migration, re-encryption and two signatures from C (decision 0040), with
 * the client of the core's library: run by tests/c.rs, which counts what the
 * server received, with a server that encrypts the output of another request
 * and, "migration-forgets", with one that does not and has no tags.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kmipkit_agility.h"

static int failures = 0;

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__,  \
                    #condition);                                              \
            failures++;                                                       \
        }                                                                     \
    } while (0)

static const char *POLICY =
    "format: 1\n"
    "name: payments\n"
    "serial: %d\n"
    "recipes:\n"
    "  dek:\n"
    "    object_type: Symmetric Key\n"
    "    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: %d, "
    "Cryptographic Usage Mask: [Encrypt, Decrypt]}\n"
    "  signing:\n"
    "    object_type: Key Pair\n"
    "    attributes: {Cryptographic Algorithm: %s, Cryptographic Length: 256}\n"
    "    private_key_attributes: {Cryptographic Usage Mask: [Sign]}\n"
    "    public_key_attributes: {Cryptographic Usage Mask: [Verify]}\n"
    "  classic:\n"
    "    object_type: Key Pair\n"
    "    attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 2048}\n";

static kmip_client *client = NULL;
static kmip_agility_guard *guard = NULL;

/* The guard's hook, counted, which refuses from a request on. */
static int requests = 0;
static int refuse_from = -1;

static void hook(void *user, const uint8_t *message, size_t len, kmip_verdict *verdict)
{
    if (refuse_from >= 0 && requests >= refuse_from) {
        kmip_verdict_refuse(verdict, "stopped by the program", NULL);
        return;
    }
    requests++;
    kmip_agility_hook(user, message, len, verdict);
}

/* Before the policy changes, or after it: longer keys, another algorithm. */
static kmip_agility_policy *policy(bool after)
{
    static int serial = 0;
    char text[1024];
    kmip_agility_policy *made = NULL;
    snprintf(text, sizeof text, POLICY, ++serial, after ? 256 : 128, after ? "Ed25519" : "ECDSA");
    CHECK(kmip_agility_policy_from_yaml(text, &made, NULL) == KMIP_STATUS_OK);
    return made;
}

static void change(bool after)
{
    kmip_agility_policy *next = policy(after);
    CHECK(kmip_agility_guard_set_policy(guard, next, NULL) == KMIP_STATUS_OK);
    kmip_agility_policy_free(next);
}

static void activate(const char *id)
{
    kmip_activate_request request = KMIP_ACTIVATE_REQUEST_INIT;
    request.unique_identifier.text = id;
    kmip_activate_response response = KMIP_ACTIVATE_RESPONSE_INIT;
    CHECK(kmip_activate(client, &request, &response, NULL) == KMIP_STATUS_OK);
    kmip_response_free(&response);
}

/* An Active key, or a pair, of `recipe` named `name`. */
static kmip_agility_created make(const char *recipe, const char *name)
{
    kmip_agility_created made = {0};
    CHECK(kmip_agility_create_key(client, guard, recipe, name, &made, NULL, NULL)
          == KMIP_STATUS_OK);
    activate(made.unique_identifier.text);
    if (made.public_key.text != NULL) {
        activate(made.public_key.text);
    }
    return made;
}

static bool same(kmip_bytes bytes, const char *text)
{
    return bytes.len == strlen(text) && (bytes.len == 0 || memcmp(bytes.data, text, bytes.len) == 0);
}

static kmip_bytes bytes_of(const char *text)
{
    const kmip_bytes bytes = {(const uint8_t *)text, strlen(text)};
    return bytes;
}

/* Fails as the procedure does: its error, and none of the client. */
static void refused(kmip_status status, kmip_status expected, kmip_agility_error *why,
                    kmip_error *error)
{
    CHECK(status == expected);
    CHECK(kmip_agility_error_status(why) == expected);
    CHECK(error == NULL);
    kmip_agility_error_free(why);
    kmip_error_free(error);
}

/* Whether `name` leads to `id`. */
static bool leads(const char *name, const char *id)
{
    kmip_agility_step key = KMIP_AGILITY_STEP_INIT;
    const kmip_status status = kmip_agility_key(client, guard, name, &key, NULL, NULL);
    const bool it = status == KMIP_STATUS_OK && strcmp(key.unique_identifier.text, id) == 0;
    kmip_agility_step_free(&key);
    return it;
}

/*
 * The program stops its requests from each one of a migration on. Before the
 * server makes the key its own error comes back; after it, the new key. Then
 * it goes on: with the same key, or with the identifiers of both, if they
 * were not linked yet.
 */
static void stopped(const char *recipe)
{
    int before = 0;
    int unfinished = 0;
    int continued = 0;
    for (int at = 0;; at++) {
        char name[32];
        snprintf(name, sizeof name, "%s-%d", recipe, at);
        change(false);
        kmip_agility_created old = make(recipe, name);
        change(true);
        kmip_agility_step migrated = KMIP_AGILITY_STEP_INIT;
        kmip_agility_error *why = NULL;
        kmip_error *error = NULL;
        refuse_from = requests + at;
        kmip_status status =
            kmip_agility_migrate(client, guard, recipe, name, &migrated, &why, &error);
        refuse_from = -1;
        if (status == KMIP_STATUS_REFUSED) {
            before++;
            CHECK(why == NULL && kmip_error_status(error) == status);
            CHECK(error != NULL && strstr(kmip_error_message(error), "stopped by") != NULL);
            CHECK(migrated.unique_identifier.text == NULL && leads(name, old.unique_identifier.text));
            kmip_error_free(error);
            kmip_agility_created_free(&old);
            continue;
        }
        CHECK(status == KMIP_STATUS_OK && why == NULL && error == NULL);
        CHECK(migrated.unique_identifier.text != NULL);
        CHECK((migrated.public_key.text != NULL) == (old.public_key.text != NULL));
        const uint32_t problems = migrated.problems;
        CHECK((problems != 0) == (strstr(migrated.json, "stopped by the program") != NULL));
        if ((problems & KMIP_AGILITY_PROBLEM_NAME_NOT_MOVED) != 0) {
            kmip_agility_step again = KMIP_AGILITY_STEP_INIT;
            status = kmip_agility_migrate(client, guard, recipe, name, &again, &why, &error);
            if (status == KMIP_AGILITY_STATUS_UNFINISHED) {
                unfinished++;
                CHECK(strcmp(kmip_agility_error_named(why)->text, old.unique_identifier.text) == 0);
                CHECK(strcmp(kmip_agility_error_replaced(why, 0)->text, old.unique_identifier.text) == 0);
                CHECK(kmip_agility_error_replaced(why, 1) == NULL);
                CHECK(kmip_agility_error_replaced(why, 0)->kind == KMIP_ID_TEXT);
                CHECK(strcmp(kmip_agility_error_waiting(why, 0)->text, migrated.unique_identifier.text) == 0);
                CHECK(kmip_agility_error_waiting(why, 1) == NULL);
                CHECK(kmip_agility_error_check(why, 0) == 0);
                CHECK(kmip_agility_error_check_why(why, 0) == NULL);
                CHECK(strstr(kmip_agility_error_message(why), old.unique_identifier.text) != NULL);
                refused(status, KMIP_AGILITY_STATUS_UNFINISHED, why, error);
            } else {
                continued++;
                CHECK(status == KMIP_STATUS_OK && again.problems == 0);
                /* Null: only what it read at the end was missing. */
                CHECK(again.unique_identifier.text == NULL ||
                      strcmp(again.unique_identifier.text, migrated.unique_identifier.text) == 0);
                CHECK(leads(name, migrated.unique_identifier.text));
            }
            kmip_agility_step_free(&again);
        } else {
            CHECK(leads(name, migrated.unique_identifier.text));
        }
        if (problems == 0) {
            CHECK(strstr(migrated.json, old.unique_identifier.text) != NULL);
            /* Nothing more to do. */
            kmip_agility_step_free(&migrated);
            CHECK(kmip_agility_migrate(client, guard, recipe, name, &migrated, &why, &error)
                  == KMIP_STATUS_OK);
            CHECK(migrated.unique_identifier.text == NULL && migrated.json == NULL);
        }
        kmip_agility_step_free(&migrated);
        kmip_agility_created_free(&old);
        if (problems == 0) {
            break;
        }
    }
    CHECK(before >= 3 && unfinished >= 1 && continued >= 2);
}

static kmip_item *gcm(void)
{
    static const int32_t tag_length = 16;
    static const bool random_iv = true;
    kmip_cryptographic_parameters fields = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    fields.block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_GCM;
    fields.tag_length = &tag_length;
    fields.random_iv = &random_iv;
    return kmip_item_cryptographic_parameters(&fields);
}

/* What `encrypted` says, decrypted by the key it names. */
static void opens(const kmip_agility_encrypted *encrypted, const char *text)
{
    kmip_decrypt_request request = KMIP_DECRYPT_REQUEST_INIT;
    request.unique_identifier = encrypted->unique_identifier;
    request.data.data = encrypted->data.data;
    request.data.len = encrypted->data.len;
    request.iv_counter_nonce = encrypted->iv_counter_nonce;
    request.authenticated_encryption_tag = encrypted->authenticated_encryption_tag;
    request.authenticated_encryption_additional_data =
        encrypted->authenticated_encryption_additional_data;
    kmip_decrypt_response response = KMIP_DECRYPT_RESPONSE_INIT;
    CHECK(kmip_decrypt(client, &request, &response, NULL) == KMIP_STATUS_OK);
    CHECK(same(response.data, text));
    kmip_response_free(&response);
}

static void reencryption(bool forgets)
{
    change(false);
    kmip_agility_created old = make("dek", "orders");
    const char *order = "order 1: 3 pens, and more than sixteen bytes";
    kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
    encrypt.unique_identifier = old.unique_identifier;
    encrypt.data.data = (const uint8_t *)order;
    encrypt.data.len = strlen(order);
    kmip_item *parameters = forgets ? NULL : gcm();
    if (!forgets) {
        encrypt.cryptographic_parameters = parameters;
        encrypt.authenticated_encryption_additional_data = bytes_of("shelf 7");
    }
    kmip_encrypt_response response = KMIP_ENCRYPT_RESPONSE_INIT;
    CHECK(kmip_encrypt(client, &encrypt, &response, NULL) == KMIP_STATUS_OK);
    kmip_agility_encrypted kept = KMIP_AGILITY_ENCRYPTED_INIT;
    kept.unique_identifier = old.unique_identifier;
    kept.data = response.data;
    kept.iv_counter_nonce = response.iv_counter_nonce;
    kept.authenticated_encryption_tag = response.authenticated_encryption_tag;
    kept.authenticated_encryption_additional_data =
        encrypt.authenticated_encryption_additional_data;

    change(true);
    kmip_agility_step moved = KMIP_AGILITY_STEP_INIT;
    kmip_agility_error *why = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_agility_reencrypt(client, guard, "dek", "orders", &kept, NULL, 0,
                                                &moved, &why, &error);
    refused(status, KMIP_AGILITY_STATUS_NOT_AS_RECIPE, why, error);
    CHECK(kmip_agility_migrate(client, guard, "dek", "orders", &moved, NULL, NULL)
          == KMIP_STATUS_OK);
    kmip_agility_step_free(&moved);

    why = NULL;
    uint32_t options = 0;
    /* What that server encrypts has no tag: the program says that it is right. */
    kmip_agility_old_key known = KMIP_AGILITY_OLD_KEY_INIT;
    known.unique_identifier = old.unique_identifier;
    const kmip_agility_old_key *const keys[] = {&known};
    const size_t count = forgets ? 1 : 0;
    if (forgets) {
        status = kmip_agility_reencrypt(client, guard, "dek", "orders", &kept, NULL, 0, &moved,
                                        &why, &error);
        CHECK(moved.encrypted == NULL);
        refused(status, KMIP_STATUS_REFUSED, why, error);
        why = NULL;
        status = kmip_agility_reencrypt_with_old_keys(client, guard, "dek", "orders", &kept, NULL,
                                                      0, keys, count, &moved, &why, &error);
        CHECK(moved.encrypted == NULL);
        refused(status, KMIP_AGILITY_STATUS_PLAINTEXT_NEEDED, why, error);
        why = NULL;
        options = KMIP_AGILITY_OPTION_THROUGH_THE_CLIENT;
        /* Its modes authenticate nothing, so nor the additional data. */
        kept.authenticated_encryption_additional_data = bytes_of("shelf 7");
        status = kmip_agility_reencrypt_with_old_keys(client, guard, "dek", "orders", &kept, NULL,
                                                      options, keys, count, &moved, &why, &error);
        CHECK(moved.encrypted == NULL);
        refused(status, KMIP_AGILITY_STATUS_WRONG_DATA, why, error);
        why = NULL;
        kept.authenticated_encryption_additional_data = bytes_of("");
        kept.authenticated_encryption_additional_data.data = NULL;
    }
    CHECK(kmip_agility_reencrypt_with_old_keys(client, guard, "dek", "orders", &kept, parameters,
                                               options, forgets ? keys : NULL, count, &moved, &why,
                                               &error) == KMIP_STATUS_OK);
    if (moved.encrypted != NULL) {
        CHECK(leads("orders", moved.encrypted->unique_identifier.text));
        CHECK(same(moved.encrypted->authenticated_encryption_additional_data,
                   forgets ? "" : "shelf 7"));
        CHECK((moved.encrypted->cryptographic_parameters.data != NULL) == !forgets);
        opens(moved.encrypted, order);
        /* That key did it already: its answer is a task's argument as it is. */
        kmip_agility_step again = KMIP_AGILITY_STEP_INIT;
        CHECK(kmip_agility_reencrypt(client, guard, "dek", "orders", moved.encrypted, parameters,
                                     options, &again, &why, &error) == KMIP_STATUS_OK);
        CHECK(again.encrypted == NULL && again.operation == 0);
        kmip_agility_step_free(&again);
    } else {
        CHECK(!"nothing was encrypted again");
    }
    kmip_agility_step_free(&moved);
    CHECK(moved.encrypted == NULL && moved.owner == NULL);

    /* Data that is not what the old key encrypted: refused by the server. */
    if (!forgets) {
        kept.authenticated_encryption_tag = bytes_of("no, not this tag");
        status = kmip_agility_reencrypt(client, guard, "dek", "orders", &kept, NULL,
                                        KMIP_AGILITY_OPTION_THROUGH_THE_CLIENT, &moved, &why,
                                        &error);
        CHECK(status == KMIP_STATUS_SERVER && why == NULL);
        CHECK(kmip_error_status(error) == status);
        kmip_error_free(error);
        error = NULL;
    }

    /* What the caller got wrong. */
    CHECK(kmip_agility_reencrypt(client, guard, "dek", "orders", NULL, NULL, 0, &moved, NULL, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_agility_reencrypt(client, guard, "dek", "orders", &kept, NULL,
                                 KMIP_AGILITY_OPTION_ACCEPT_DENIED, &moved, NULL, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_agility_reencrypt_with_old_keys(client, guard, "dek", "orders", &kept, NULL, 0, NULL,
                                               1, &moved, NULL, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    known.unique_identifier.text = NULL;
    CHECK(kmip_agility_reencrypt_with_old_keys(client, guard, "dek", "orders", &kept, NULL, 0, keys,
                                               1, &moved, NULL, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    kept.cryptographic_parameters = bytes_of("not TTLV");
    CHECK(kmip_agility_reencrypt(client, guard, "dek", "orders", &kept, NULL, 0, &moved, NULL, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    kept.size = 8;
    CHECK(kmip_agility_reencrypt(client, guard, "dek", "orders", &kept, NULL, 0, &moved, NULL, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_item_free(parameters);
    kmip_response_free(&response);
    kmip_agility_created_free(&old);
}

static void compromise(const char *id)
{
    kmip_item *reason = kmip_item_revocation_reason(KMIP_REVOCATION_REASON_CODE_KEY_COMPROMISE, NULL);
    kmip_revoke_request request = KMIP_REVOKE_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.revocation_reason = reason;
    kmip_revoke_response response = KMIP_REVOKE_RESPONSE_INIT;
    CHECK(kmip_revoke(client, &request, &response, NULL) == KMIP_STATUS_OK);
    kmip_response_free(&response);
    kmip_item_free(reason);
}

static kmip_status verify(const char *text, const kmip_agility_signature *one,
                          const kmip_agility_signature *other, uint32_t options, uint32_t checks[2],
                          kmip_agility_error **why)
{
    kmip_agility_step checked = KMIP_AGILITY_STEP_INIT;
    kmip_error *error = NULL;
    const kmip_status status = kmip_agility_verify_dual(client, guard, bytes_of(text), one, other,
                                                        options, &checked, why, &error);
    CHECK(error == NULL);
    checks[0] = checked.checks[0];
    checks[1] = checked.checks[1];
    CHECK(status == KMIP_STATUS_OK || (checks[0] == 0 && checks[1] == 0));
    kmip_agility_step_free(&checked);
    return status;
}

/* Null is not signed, nor taken for a good signature; empty is, and so is
 * more than a TTLV message has by default. What a reused step said is not
 * left in it. */
static void nothing_and_too_much(const kmip_agility_sign_with keys[2],
                                 const kmip_agility_signature *first,
                                 const kmip_agility_signature *second)
{
    const size_t large = ((size_t)16 << 20) + 1;
    uint8_t *data = (uint8_t *)calloc(large, 1);
    if (data == NULL) {
        CHECK(!"out of memory");
        return;
    }
    const kmip_bytes null = {NULL, 0};
    const kmip_bytes given[2] = {{data, 0}, {data, large}};
    kmip_agility_step done = KMIP_AGILITY_STEP_INIT;
    for (size_t index = 0; index < 2; index++) {
        kmip_agility_step signed_ = KMIP_AGILITY_STEP_INIT;
        kmip_error *error = NULL;
        kmip_agility_error *why = NULL;
        CHECK(kmip_agility_sign_dual(client, guard, &keys[0], &keys[1], given[index], &signed_, &why,
                                     &error) == KMIP_STATUS_OK);
        CHECK(error == NULL && why == NULL);
        CHECK(kmip_agility_verify_dual(client, guard, given[index], signed_.signatures[0],
                                       signed_.signatures[1], 0, &done, NULL, NULL) == KMIP_STATUS_OK);
        CHECK(done.checks[0] == KMIP_AGILITY_CHECK_VALID);
        kmip_agility_step_free(&done);
        kmip_agility_step_free(&signed_);
    }
    const int before = requests;
    done.checks[0] = done.checks[1] = KMIP_AGILITY_CHECK_VALID;
    CHECK(kmip_agility_verify_dual(client, guard, null, first, second, 0, &done, NULL, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(done.checks[0] == 0 && done.checks[1] == 0 && done.size == sizeof done);
    CHECK(kmip_agility_sign_dual(client, guard, &keys[0], &keys[1], null, &done, NULL, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_agility_signature unsigned_ = *second;
    unsigned_.signature = null;
    CHECK(kmip_agility_verify_dual(client, guard, given[1], first, &unsigned_, 0, &done, NULL, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_agility_encrypted nothing = KMIP_AGILITY_ENCRYPTED_INIT;
    nothing.unique_identifier = first->public_key;
    CHECK(kmip_agility_reencrypt(client, guard, "dek", "k", &nothing, NULL, 0, &done, NULL, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(requests == before);
    free(data);
}

/* What `task` asks about first, of a connection of KMIP 3.0. */
static uint32_t first_kind(const kmip_agility_task *task, const char *id)
{
    kmip_agility_steps *steps = NULL;
    CHECK(kmip_agility_guard_start(guard, task, KMIP_VERSION_3_0, &steps, NULL) == KMIP_STATUS_OK);
    kmip_agility_step step = KMIP_AGILITY_STEP_INIT;
    CHECK(kmip_agility_steps_next(steps, &step, NULL) == KMIP_STATUS_OK);
    CHECK(step.operation == KMIP_OPERATION_GET_ATTRIBUTES);
    CHECK(step.unique_identifier.text != NULL && strcmp(step.unique_identifier.text, id) == 0);
    const uint32_t kind = step.unique_identifier.kind;
    kmip_agility_step_free(&step);
    kmip_agility_steps_free(steps);
    return kind;
}

/* The key to verify, decrypt or renew with, as a reference of KMIP 3.0. */
static void by_reference(void)
{
    kmip_agility_signature one = KMIP_AGILITY_SIGNATURE_INIT, other = KMIP_AGILITY_SIGNATURE_INIT;
    one.public_key.text = "7";
    one.signature = bytes_of("one");
    other.public_key.text = "9";
    other.signature = bytes_of("other");
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_VERIFY_DUAL;
    task.data = bytes_of("contract");
    task.signatures[0] = &one;
    task.signatures[1] = &other;
    CHECK(first_kind(&task, "7") == KMIP_ID_TEXT);
    one.public_key.kind = KMIP_ID_REFERENCE;
    CHECK(first_kind(&task, "7") == KMIP_ID_REFERENCE);
    one.public_key.kind = KMIP_ID_NAME;
    kmip_agility_steps *steps = NULL;
    CHECK(kmip_agility_guard_start(guard, &task, KMIP_VERSION_3_0, &steps, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);

    kmip_agility_renewal renewal = KMIP_AGILITY_RENEWAL_INIT;
    renewal.certificate.text = "5";
    renewal.certificate.kind = KMIP_ID_REFERENCE;
    CHECK(kmip_agility_renewal_start(&renewal, KMIP_VERSION_3_0, &steps, NULL) == KMIP_STATUS_OK);
    kmip_agility_step step = KMIP_AGILITY_STEP_INIT;
    CHECK(kmip_agility_steps_next(steps, &step, NULL) == KMIP_STATUS_OK);
    CHECK(step.unique_identifier.kind == KMIP_ID_REFERENCE);
    kmip_agility_step_free(&step);
    kmip_agility_steps_free(steps);
}

static void signatures(void)
{
    change(true);
    kmip_agility_created one = make("signing", "signer");
    kmip_agility_created two = make("classic", "classic");
    kmip_agility_sign_with keys[2] = {KMIP_AGILITY_SIGN_WITH_INIT, KMIP_AGILITY_SIGN_WITH_INIT};
    keys[0].recipe = "signing";
    keys[0].name = "signer";
    keys[1].recipe = "classic";
    keys[1].name = "classic";
    kmip_buffer parameters = KMIP_BUFFER_INIT;
    kmip_cryptographic_parameters fields = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    fields.hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256;
    kmip_item *sha256 = kmip_item_cryptographic_parameters(&fields);
    CHECK(kmip_item_encode(sha256, KMIP_ENCODING_TTLV, NULL, &parameters, NULL) == KMIP_STATUS_OK);
    kmip_item_free(sha256);
    keys[1].cryptographic_parameters.data = parameters.data;
    keys[1].cryptographic_parameters.len = parameters.len;

    const char *text = "contract 1";
    kmip_agility_step signed_ = KMIP_AGILITY_STEP_INIT;
    kmip_agility_error *why = NULL;
    kmip_error *error = NULL;
    CHECK(kmip_agility_sign_dual(client, guard, &keys[0], &keys[0], bytes_of(text), &signed_, &why,
                                 &error) == KMIP_STATUS_REFUSED);
    CHECK(signed_.signatures[0] == NULL && error == NULL);
    kmip_agility_error_free(why);
    why = NULL;
    CHECK(kmip_agility_sign_dual(client, guard, &keys[0], &keys[1], bytes_of(text), &signed_, &why,
                                 &error) == KMIP_STATUS_OK);
    const kmip_agility_signature *first = signed_.signatures[0];
    const kmip_agility_signature *second = signed_.signatures[1];
    if (first == NULL || second == NULL) {
        CHECK(!"there are no signatures");
        return;
    }
    CHECK(strcmp(first->public_key.text, one.public_key.text) == 0);
    CHECK(strcmp(second->public_key.text, two.public_key.text) == 0);
    CHECK(first->size == sizeof *first);
    CHECK(first->cryptographic_parameters.data == NULL);
    CHECK(second->cryptographic_parameters.len == parameters.len);

    uint32_t checks[2] = {9, 9};
    CHECK(verify(text, first, second, 0, checks, &why) == KMIP_STATUS_OK);
    CHECK(checks[0] == KMIP_AGILITY_CHECK_VALID && checks[1] == KMIP_AGILITY_CHECK_VALID);

    /* One altered: refused, and which. */
    uint8_t wrong[256] = {0};
    kmip_agility_signature altered = *second;
    CHECK(altered.signature.len > 0 && altered.signature.len <= sizeof wrong);
    memcpy(wrong, altered.signature.data, altered.signature.len);
    wrong[0] ^= 1;
    altered.signature.data = wrong;
    kmip_status status = verify(text, first, &altered, 0, checks, &why);
    CHECK(kmip_agility_error_check(why, 0) == KMIP_AGILITY_CHECK_VALID);
    CHECK(kmip_agility_error_check(why, 1) == KMIP_AGILITY_CHECK_INVALID);
    CHECK(kmip_agility_error_check(why, 2) == 0 && kmip_agility_error_check(NULL, 0) == 0);
    CHECK(strcmp(kmip_agility_error_check_why(why, 1), "") == 0);
    CHECK(kmip_agility_error_named(why) == NULL && kmip_agility_error_waiting(why, 0) == NULL);
    refused(status, KMIP_AGILITY_STATUS_NOT_VERIFIED, why, NULL);
    why = NULL;
    CHECK(verify(text, first, &altered, KMIP_AGILITY_OPTION_ONE_IS_ENOUGH, checks, &why)
          == KMIP_STATUS_OK);
    CHECK(checks[0] == KMIP_AGILITY_CHECK_VALID && checks[1] == KMIP_AGILITY_CHECK_INVALID);

    /* The same twice: none is looked at. */
    status = verify(text, first, first, KMIP_AGILITY_OPTION_ONE_IS_ENOUGH, checks, &why);
    CHECK(kmip_agility_error_check(why, 0) == 0 && kmip_agility_error_check(why, 1) == 0);
    CHECK(kmip_agility_error_check_why(why, 0) == NULL);
    refused(status, KMIP_AGILITY_STATUS_NOT_VERIFIED, why, NULL);
    why = NULL;

    /* A kind of key the policy refuses now. */
    kmip_agility_policy *strict = NULL;
    CHECK(kmip_agility_policy_from_yaml("format: 1\nname: strict\nrules:\n  - rule: no-rsa\n"
                                        "    field: Cryptographic Algorithm\n    deny: [RSA]\n",
                                        &strict, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_guard_set_policy(guard, strict, NULL) == KMIP_STATUS_OK);
    kmip_agility_policy_free(strict);
    status = verify(text, first, second, 0, checks, &why);
    CHECK(kmip_agility_error_check(why, 1) == KMIP_AGILITY_CHECK_DENIED);
    CHECK(strstr(kmip_agility_error_check_why(why, 1), "no-rsa") != NULL);
    refused(status, KMIP_AGILITY_STATUS_NOT_VERIFIED, why, NULL);
    why = NULL;
    CHECK(verify(text, first, second, KMIP_AGILITY_OPTION_ACCEPT_DENIED, checks, &why)
          == KMIP_STATUS_OK);

    change(true);
    nothing_and_too_much(keys, first, second);

    /* A private key that was compromised, alone: whatever is accepted. */
    compromise(one.unique_identifier.text);
    const uint32_t lax = KMIP_AGILITY_OPTION_ACCEPT_DENIED | KMIP_AGILITY_OPTION_WITHOUT_PRIVATE_KEY;
    status = verify(text, first, second, lax, checks, &why);
    CHECK(kmip_agility_error_check(why, 0) == KMIP_AGILITY_CHECK_UNKNOWN);
    CHECK(strstr(kmip_agility_error_check_why(why, 0), "Compromised") != NULL);
    CHECK(kmip_agility_error_check(why, 1) == KMIP_AGILITY_CHECK_VALID);
    refused(status, KMIP_AGILITY_STATUS_NOT_VERIFIED, why, NULL);

    CHECK(verify(text, first, second, KMIP_AGILITY_OPTION_THROUGH_THE_CLIENT, checks, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(verify(text, first, NULL, 0, checks, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_agility_step_free(&signed_);
    kmip_buffer_free(&parameters);
    kmip_agility_created_free(&one);
    kmip_agility_created_free(&two);
}

/* Who sends the requests itself: several go in one message. */
static void together(void)
{
    change(true);
    kmip_agility_created key = make("dek", "together");
    kmip_agility_created before = make("dek", "together-before");
    kmip_agility_encrypted old = KMIP_AGILITY_ENCRYPTED_INIT;
    old.unique_identifier = before.unique_identifier;
    old.data = bytes_of("what the old key encrypted");
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_REENCRYPT;
    task.recipe = "dek";
    task.name = "together";
    task.encrypted = &old;
    kmip_agility_old_key known = KMIP_AGILITY_OLD_KEY_INIT;
    known.unique_identifier = old.unique_identifier;
    const kmip_agility_old_key *const keys[] = {&known};
    task.old_keys = keys;
    task.old_keys_count = 1;
    kmip_item *parameters = gcm();
    kmip_buffer encoded = KMIP_BUFFER_INIT;
    CHECK(kmip_item_encode(parameters, KMIP_ENCODING_TTLV, NULL, &encoded, NULL)
          == KMIP_STATUS_OK);
    task.cryptographic_parameters.data = encoded.data;
    task.cryptographic_parameters.len = encoded.len;
    kmip_agility_steps *steps = NULL;
    CHECK(kmip_agility_guard_start(guard, &task, kmip_client_version(client), &steps, NULL)
          == KMIP_STATUS_OK);
    kmip_buffer_free(&encoded);
    kmip_item_free(parameters);
    kmip_agility_step step = KMIP_AGILITY_STEP_INIT;
    /* A program of a later header, whose step is larger: it keeps its size,
     * and those the library makes have their own. */
    step.size += 8;
    CHECK(kmip_agility_steps_next(steps, &step, NULL) == KMIP_STATUS_OK);
    while (step.operation != 0 && step.next == NULL) {
        kmip_error *why = NULL;
        CHECK(kmip_agility_exchange_(client, steps, &step, &why) == KMIP_STATUS_OK);
        kmip_agility_step_free(&step);
        CHECK(kmip_agility_steps_next(steps, &step, NULL) == KMIP_STATUS_OK);
    }
    CHECK(step.operation == KMIP_OPERATION_DECRYPT && step.ephemeral);
    CHECK(step.next != NULL && step.next->operation == KMIP_OPERATION_ENCRYPT);
    CHECK(!step.next->ephemeral && step.next->next == NULL);
    CHECK(step.size == sizeof step + 8 && step.next->size == sizeof step);
    CHECK(strcmp(step.next->unique_identifier.text, key.unique_identifier.text) == 0);
    kmip_agility_step_free(&step);
    CHECK(step.next == NULL);
    /* Not one answer for two, nor three; one failure is enough. */
    const uint8_t empty[8] = {0x42, 0x00, 0x7c, 0x01, 0, 0, 0, 0};
    kmip_agility_steps_answer(steps, empty, sizeof empty, NULL);
    CHECK(kmip_agility_steps_next(steps, &step, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    for (int given = 0; given < 3; given++) {
        kmip_agility_steps_answer(steps, empty, sizeof empty, NULL);
    }
    CHECK(kmip_agility_steps_next(steps, &step, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_agility_failure down = KMIP_AGILITY_FAILURE_INIT;
    down.message = "the line is down";
    down.connection_lost = true;
    kmip_agility_steps_answer(steps, NULL, 0, &down);
    CHECK(kmip_agility_steps_next(steps, &step, NULL) == KMIP_AGILITY_STATUS_SENDING);
    kmip_agility_steps_free(steps);

    /* A request of a later library, with a field this header does not know. */
    static const uint32_t operations[] = {
        KMIP_OPERATION_CREATE, KMIP_OPERATION_CREATE_KEY_PAIR, KMIP_OPERATION_ENCRYPT,
        KMIP_OPERATION_DECRYPT, KMIP_OPERATION_SIGN, KMIP_OPERATION_SIGNATURE_VERIFY,
        KMIP_OPERATION_LOCATE, KMIP_OPERATION_GET_ATTRIBUTES, KMIP_OPERATION_ACTIVATE,
        KMIP_OPERATION_RE_KEY, KMIP_OPERATION_RE_KEY_KEY_PAIR, KMIP_OPERATION_ADD_ATTRIBUTE,
        KMIP_OPERATION_MODIFY_ATTRIBUTE, KMIP_OPERATION_DELETE_ATTRIBUTE,
        KMIP_OPERATION_DESTROY};
    kmip_item *fields = kmip_item_structure(KMIP_TAG_REQUEST_PAYLOAD);
    kmip_item_add(fields, kmip_item_enumeration(KMIP_TAG_OBJECT_TYPE, 2));
    kmip_item_add(fields, kmip_item_text(KMIP_TAG_COMMENT, "new"));
    const int sent = requests;
    step.unique_identifier = key.unique_identifier;
    kmip_agility_way_ way = {client, NULL, 0, NULL};
    for (size_t index = 0; index < sizeof operations / sizeof operations[0]; index++) {
        step.operation = operations[index];
        CHECK(kmip_agility_send_(&way, &step, NULL, fields, NULL) == KMIP_STATUS_INTERNAL);
    }
    /* Nor attributes where it knows none, nor more of them than it knows. */
    for (size_t index = 0; index < sizeof operations / sizeof operations[0]; index++) {
        step.operation = operations[index];
        if (step.operation != KMIP_OPERATION_LOCATE && step.operation != KMIP_OPERATION_CREATE &&
            step.operation != KMIP_OPERATION_GET_ATTRIBUTES) {
            kmip_item *items = kmip_item_structure(KMIP_TAG_ATTRIBUTES);
            for (int given = 0; given < 3; given++) {
                kmip_item_add(items, kmip_item_text(KMIP_TAG_COMMENT, "new"));
            }
            CHECK(kmip_agility_send_(&way, &step, items, NULL, NULL) == KMIP_STATUS_INTERNAL);
            kmip_item_free(items);
        }
    }
    kmip_item_free(fields);
    /* Nor one it knows, of a type it does not. */
    static const uint32_t tags[] = {KMIP_TAG_DATA, KMIP_TAG_IV_COUNTER_NONCE,
                                    KMIP_TAG_AUTHENTICATED_ENCRYPTION_TAG};
    step.operation = KMIP_OPERATION_DECRYPT;
    for (size_t index = 0; index < sizeof tags / sizeof tags[0]; index++) {
        fields = kmip_item_structure(KMIP_TAG_REQUEST_PAYLOAD);
        kmip_item_add(fields, kmip_item_integer(tags[index], 1));
        CHECK(kmip_agility_send_(&way, &step, NULL, fields, NULL) == KMIP_STATUS_INTERNAL);
        kmip_item_free(fields);
    }
    CHECK(requests == sent && way.payload == NULL);

    /* Without a policy or a place for the report: an error, and no Query. */
    kmip_agility_error *missing = NULL;
    kmip_error *error = NULL;
    char *json = NULL;
    kmip_status status = kmip_agility_policy_check(client, NULL, &json, &missing, &error);
    refused(status, KMIP_STATUS_INVALID_ARGUMENT, missing, error);
    missing = NULL;
    kmip_agility_policy *any = policy(false);
    status = kmip_agility_policy_check(client, any, NULL, &missing, &error);
    refused(status, KMIP_STATUS_INVALID_ARGUMENT, missing, error);
    kmip_agility_policy_free(any);
    CHECK(requests == sent && json == NULL);
    kmip_agility_created_free(&key);
    kmip_agility_created_free(&before);
}

int main(void)
{
    const bool forgets = strcmp(getenv("KMIP_TEST_RUN"), "migration-forgets") == 0;
    kmip_agility_policy *first = policy(false);
    CHECK(kmip_agility_guard_new(first, KMIP_AGILITY_MODE_ENFORCE, &guard, NULL)
          == KMIP_STATUS_OK);
    kmip_agility_policy_free(first);
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = (uint16_t)atoi(getenv("KMIP_TEST_PORT"));
    options.ca_file = getenv("KMIP_TEST_CA");
    options.certificate_file = getenv("KMIP_TEST_CERT");
    options.key_file = getenv("KMIP_TEST_KEY");
    options.request_hook = hook;
    options.request_hook_user = guard;
    if (kmip_connect(&options, &client, NULL) != KMIP_STATUS_OK) {
        fprintf(stderr, "cannot connect\n");
        return 1;
    }
    requests = 0; /* those of the connection itself */
    reencryption(forgets);
    if (!forgets) {
        stopped("dek");
        stopped("signing");
        signatures();
    by_reference();
        together();
    }
    kmip_client_free(client);
    kmip_agility_guard_free(guard);
    if (failures != 0) {
        fprintf(stderr, "%d checks failed\n", failures);
        return 1;
    }
    printf("%d requests\n", requests);
    return 0;
}
