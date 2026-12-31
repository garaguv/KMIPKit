/*
 * The policy changes, and the program follows it: a key of 128 bits is
 * replaced by one of 256, what it encrypted is encrypted again, and a
 * document gets two signatures, of two algorithms. It destroys at the end
 * only the keys it made. The server is named as for every example
 * (common.h).
 *
 *     make -C crates/kmipkit-agility-ffi/examples
 *     crates/kmipkit-agility-ffi/examples/policy_migrate
 */

#include "common.h"

#include "kmipkit_agility.h"

/* The policy, with the length of its data keys. */
static const char *ARCHIVE =
    "format: 1\n"
    "name: archive\n"
    "recipes:\n"
    "  archive-dek:\n"
    "    object_type: Symmetric Key\n"
    "    attributes:\n"
    "      Cryptographic Algorithm: AES\n"
    "      Cryptographic Length: %d\n"
    "      Cryptographic Usage Mask: [Encrypt, Decrypt]\n"
    "  archive-rsa:\n"
    "    object_type: Key Pair\n"
    "    attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 3072}\n"
    "    private_key_attributes: {Cryptographic Usage Mask: [Sign]}\n"
    "    public_key_attributes: {Cryptographic Usage Mask: [Verify]}\n"
    "  archive-ed25519:\n"
    "    object_type: Key Pair\n"
    "    attributes: {Cryptographic Algorithm: Ed25519, Cryptographic Length: 256}\n"
    "    private_key_attributes: {Cryptographic Usage Mask: [Sign]}\n"
    "    public_key_attributes: {Cryptographic Usage Mask: [Verify]}\n";

static kmip_status policy(int length, kmip_agility_policy **out, kmip_agility_error **refused)
{
    char text[1024];
    snprintf(text, sizeof text, ARCHIVE, length);
    return kmip_agility_policy_from_yaml(text, out, refused);
}

/* An Active key, or a pair, by recipe. */
static kmip_status make(kmip_client *client, const kmip_agility_guard *guard, const char *recipe,
                        const char *name, kmip_agility_created *made,
                        kmip_agility_error **refused, kmip_error **error)
{
    kmip_status status =
        kmip_agility_create_key(client, guard, recipe, name, made, refused, error);
    if (status == KMIP_STATUS_OK) {
        status = common_activate(client, made->unique_identifier, error);
    }
    if (status == KMIP_STATUS_OK && made->public_key.text != NULL) {
        status = common_activate(client, made->public_key, error);
    }
    return status;
}

static const char *const LETTER = "letter 1: dear all";

static kmip_bytes bytes_of(const char *text)
{
    const kmip_bytes bytes = {(const uint8_t *)text, strlen(text)};
    return bytes;
}

/* Whether the data is read with the key it names. */
static kmip_status read_letter(kmip_client *client, const kmip_agility_encrypted *moved,
                               const kmip_item *gcm, kmip_error **error)
{
    kmip_decrypt_request decrypt = KMIP_DECRYPT_REQUEST_INIT;
    decrypt.unique_identifier = moved->unique_identifier;
    decrypt.cryptographic_parameters = gcm;
    decrypt.data.data = moved->data.data;
    decrypt.data.len = moved->data.len;
    decrypt.iv_counter_nonce = moved->iv_counter_nonce;
    decrypt.authenticated_encryption_tag = moved->authenticated_encryption_tag;
    decrypt.authenticated_encryption_additional_data =
        moved->authenticated_encryption_additional_data;
    kmip_decrypt_response read = KMIP_DECRYPT_RESPONSE_INIT;
    const kmip_status status = kmip_decrypt(client, &decrypt, &read, error);
    if (status == KMIP_STATUS_OK) {
        const bool same = read.data.len == strlen(LETTER) &&
                          memcmp(read.data.data, LETTER, read.data.len) == 0;
        printf("the letter is read with the new key: %s\n", same ? "yes" : "no");
    }
    kmip_response_free(&read);
    return status;
}

/* `old` is the key of 128 bits, and `migrated` receives the new one. */
static kmip_status data(kmip_client *client, const kmip_agility_guard *guard, const char *name,
                        kmip_id old, kmip_agility_step *migrated,
                        kmip_agility_error **refused, kmip_error **error)
{
    /* What the program keeps: all that Decrypt needs. */
    kmip_cryptographic_parameters fields = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    fields.cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_AES;
    fields.block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_GCM;
    const int32_t iv_length = 96; /* in bits */
    const int32_t tag_length = 16; /* in bytes: GCM needs both */
    fields.iv_length = &iv_length;
    fields.tag_length = &tag_length;
    kmip_item *gcm = kmip_item_cryptographic_parameters(&fields);
    /* To encrypt, the server makes the IV, and returns it. */
    const bool yes = true;
    fields.random_iv = &yes;
    kmip_item *gcm_random = kmip_item_cryptographic_parameters(&fields);
    kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
    encrypt.unique_identifier = old;
    encrypt.cryptographic_parameters = gcm_random;
    encrypt.data.data = (const uint8_t *)LETTER;
    encrypt.data.len = strlen(LETTER);
    encrypt.authenticated_encryption_additional_data = bytes_of("shelf 7");
    kmip_encrypt_response answer = KMIP_ENCRYPT_RESPONSE_INIT;
    kmip_status status = kmip_encrypt(client, &encrypt, &answer, error);
    kmip_buffer parameters = KMIP_BUFFER_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_item_encode(gcm, KMIP_ENCODING_TTLV, NULL, &parameters, error);
    }
    kmip_agility_encrypted kept = KMIP_AGILITY_ENCRYPTED_INIT;
    kept.unique_identifier = old;
    kept.data = answer.data;
    kept.iv_counter_nonce = answer.iv_counter_nonce;
    kept.authenticated_encryption_tag = answer.authenticated_encryption_tag;
    kept.authenticated_encryption_additional_data =
        encrypt.authenticated_encryption_additional_data;
    kept.cryptographic_parameters.data = parameters.data;
    kept.cryptographic_parameters.len = parameters.len;

    /* The policy asks for 256 bits from now on. */
    kmip_agility_policy *after = NULL;
    if (status == KMIP_STATUS_OK) {
        status = policy(256, &after, refused);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_guard_set_policy(guard, after, refused);
    }
    kmip_agility_policy_free(after);
    /* [migrate] */
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_migrate(client, guard, "archive-dek", name, migrated, refused, error);
    }
    if (status == KMIP_STATUS_OK) {
        /* The new key was made all the same: with a problem that the name
         * did not move, migrate again goes on with it. */
        printf("migrated: %s, with problems: %s\n",
               migrated->unique_identifier.text != NULL ? "yes" : "no",
               migrated->problems != 0 ? "yes" : "no");
        kmip_agility_step again = KMIP_AGILITY_STEP_INIT;
        status = kmip_agility_migrate(client, guard, "archive-dek", name, &again, refused, error);
        printf("there is nothing more to migrate: %s\n",
               status == KMIP_STATUS_OK && again.unique_identifier.text == NULL ? "yes" : "no");
        kmip_agility_step_free(&again);
    }
    /* [/migrate] */

    /* [reencrypt] */
    /* First without the plaintext leaving the server; if it cannot, this
     * program accepts that it comes and goes back. */
    kmip_agility_step moved = KMIP_AGILITY_STEP_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_reencrypt(client, guard, "archive-dek", name, &kept, gcm_random, 0,
                                        &moved, refused, error);
    }
    if (status == KMIP_AGILITY_STATUS_PLAINTEXT_NEEDED) {
        printf("the server needs the plaintext to come to the program\n");
        kmip_agility_error_free(*refused);
        *refused = NULL;
        status = kmip_agility_reencrypt(client, guard, "archive-dek", name, &kept, gcm_random,
                                        KMIP_AGILITY_OPTION_THROUGH_THE_CLIENT, &moved, refused,
                                        error);
    }
    if (status == KMIP_STATUS_OK && moved.encrypted != NULL) {
        /* Here a program stores all of `moved.encrypted`, and only then
         * drops `kept`. */
        status = read_letter(client, moved.encrypted, gcm, error);
    }
    kmip_agility_step_free(&moved);
    /* [/reencrypt] */
    kmip_buffer_free(&parameters);
    kmip_response_free(&answer);
    kmip_item_free(gcm);
    kmip_item_free(gcm_random);
    return status;
}

static const char *check(uint32_t check)
{
    return check == KMIP_AGILITY_CHECK_VALID     ? "valid"
           : check == KMIP_AGILITY_CHECK_INVALID ? "not valid"
           : check == KMIP_AGILITY_CHECK_DENIED  ? "denied"
                                                 : "not known";
}

static kmip_status signatures(kmip_client *client, const kmip_agility_guard *guard,
                              const char *rsa, const char *ed25519, kmip_agility_error **refused,
                              kmip_error **error)
{
    /* [sign] */
    kmip_agility_sign_with one = KMIP_AGILITY_SIGN_WITH_INIT;
    one.recipe = "archive-rsa";
    one.name = rsa;
    /* An RSA key has to be told how it signs; Ed25519 has one way. */
    const int32_t salt = 32; /* that of the digest */
    kmip_cryptographic_parameters fields = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    fields.cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA;
    fields.padding_method = KMIP_PADDING_METHOD_PSS;
    fields.hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256;
    fields.salt_length = &salt;
    fields.mask_generator = KMIP_MASK_GENERATOR_MGF1;
    fields.mask_generator_hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256;
    kmip_item *pss = kmip_item_cryptographic_parameters(&fields);
    kmip_buffer parameters = KMIP_BUFFER_INIT;
    kmip_status status = kmip_item_encode(pss, KMIP_ENCODING_TTLV, NULL, &parameters, error);
    kmip_item_free(pss);
    one.cryptographic_parameters = (kmip_bytes){parameters.data, parameters.len};
    kmip_agility_sign_with other = KMIP_AGILITY_SIGN_WITH_INIT;
    other.recipe = "archive-ed25519";
    other.name = ed25519;
    const kmip_bytes contract = bytes_of("contract 1");
    kmip_agility_step dual = KMIP_AGILITY_STEP_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_sign_dual(client, guard, &one, &other, contract, &dual, refused,
                                        error);
    }
    kmip_buffer_free(&parameters);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    kmip_agility_step checked = KMIP_AGILITY_STEP_INIT;
    status = kmip_agility_verify_dual(client, guard, contract, dual.signatures[0],
                                      dual.signatures[1], 0, &checked, refused, error);
    /* Only KMIP_STATUS_OK means that both are good. */
    if (status == KMIP_STATUS_OK) {
        printf("the two signatures: %s, %s\n", check(checked.checks[0]), check(checked.checks[1]));
    }
    kmip_agility_step_free(&checked);
    /* [/sign] */

    /* One that is not right is enough to refuse both, by default. */
    kmip_agility_signature altered = *dual.signatures[0];
    uint8_t *wrong = (uint8_t *)malloc(altered.signature.len);
    if (status == KMIP_STATUS_OK && wrong == NULL) {
        status = KMIP_STATUS_INTERNAL;
    } else if (status == KMIP_STATUS_OK) {
        memcpy(wrong, altered.signature.data, altered.signature.len);
        wrong[0] ^= 1;
        altered.signature.data = wrong;
        status = kmip_agility_verify_dual(client, guard, contract, &altered, dual.signatures[1], 0,
                                          &checked, refused, error);
        kmip_agility_step_free(&checked);
        if (status == KMIP_STATUS_OK) {
            fprintf(stderr, "an altered signature was taken for a good one\n");
            status = KMIP_STATUS_INTERNAL;
        } else if (status == KMIP_AGILITY_STATUS_NOT_VERIFIED) {
            printf("with one altered, refused: %s, %s\n",
                   check(kmip_agility_error_check(*refused, 0)),
                   check(kmip_agility_error_check(*refused, 1)));
            kmip_agility_error_free(*refused);
            *refused = NULL;
            status = kmip_agility_verify_dual(client, guard, contract, &altered,
                                              dual.signatures[1],
                                              KMIP_AGILITY_OPTION_ONE_IS_ENOUGH, &checked, refused,
                                              error);
        }
        if (status == KMIP_STATUS_OK) {
            printf("if one is enough: %s, %s\n", check(checked.checks[0]),
                   check(checked.checks[1]));
        }
        kmip_agility_step_free(&checked);
    }
    free(wrong);
    kmip_agility_step_free(&dual);
    return status;
}

int main(void)
{
    kmip_agility_policy *before = NULL;
    kmip_agility_guard *guard = NULL;
    kmip_agility_error *refused = NULL;
    kmip_status status = policy(128, &before, &refused);
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_guard_new(before, KMIP_AGILITY_MODE_ENFORCE, &guard, &refused);
    }
    kmip_agility_policy_free(before); /* the guard has its own copy */

    kmip_options options = common_options();
    options.request_hook = kmip_agility_hook;
    options.request_hook_user = guard;
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    if (status == KMIP_STATUS_OK) {
        status = kmip_connect(&options, &client, &error);
    }
    char name[96];
    char rsa[96];
    char ed25519[96];
    common_unique_name(name, sizeof name, "archive");
    common_unique_name(rsa, sizeof rsa, "rsa");
    common_unique_name(ed25519, sizeof ed25519, "ed25519");
    kmip_agility_created made[3] = {0};
    kmip_agility_step migrated = KMIP_AGILITY_STEP_INIT;
    if (status == KMIP_STATUS_OK) {
        status = make(client, guard, "archive-dek", name, &made[0], &refused, &error);
    }
    if (status == KMIP_STATUS_OK) {
        status = data(client, guard, name, made[0].unique_identifier, &migrated, &refused, &error);
    }
    if (status == KMIP_STATUS_OK) {
        status = make(client, guard, "archive-rsa", rsa, &made[1], &refused, &error);
    }
    if (status == KMIP_STATUS_OK) {
        status = make(client, guard, "archive-ed25519", ed25519, &made[2], &refused, &error);
    }
    if (status == KMIP_STATUS_OK) {
        status = signatures(client, guard, rsa, ed25519, &refused, &error);
    }
    common_retire(client, migrated.unique_identifier);
    for (size_t index = 0; index < 3; index++) {
        common_retire(client, made[index].unique_identifier);
        common_retire(client, made[index].public_key);
        kmip_agility_created_free(&made[index]);
    }
    kmip_agility_step_free(&migrated);
    kmip_client_free(client);
    kmip_agility_guard_free(guard);
    if (refused != NULL) {
        fprintf(stderr, "error: %s\n", kmip_agility_error_message(refused));
        kmip_agility_error_free(refused);
        return EXIT_FAILURE;
    }
    return status == KMIP_STATUS_OK ? EXIT_SUCCESS : common_report(status, error);
}
