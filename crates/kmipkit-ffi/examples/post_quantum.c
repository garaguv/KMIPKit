/*
 * Post-quantum keys that never leave the server: sign and verify with
 * ML-DSA, and agree on an AES key with ML-KEM.
 *
 * It needs a KMIP 3.0 server: KMIP 2.x has neither these algorithms nor
 * *Encapsulate* and *Decapsulate*, and the library then refuses the first
 * request without sending it. From 1.2.0 on.
 *
 *   ./post_quantum
 */

#include "common.h"

#include <time.h>

/* What was made, to remove it at the end whatever happens. */
static kmip_id made[8];
static size_t made_count;

/* Keeps a copy of the identifier of an object just made. */
static kmip_id keep(kmip_id id)
{
    made[made_count] = common_copy_id(id);
    return made[made_count++];
}

/* Ends the program if something could not be built: only without memory. */
static void require(bool built)
{
    if (!built) {
        fprintf(stderr, "could not build the request\n");
        exit(EXIT_FAILURE);
    }
}

static kmip_attributes *for_usage(uint32_t usage)
{
    kmip_attributes *attributes = kmip_attributes_new();
    require(kmip_attributes_add_usage(attributes, usage));
    return attributes;
}

static kmip_item *parameters_of(kmip_cryptographic_parameters fields)
{
    kmip_item *parameters = kmip_item_cryptographic_parameters(&fields);
    require(parameters != NULL);
    return parameters;
}

static kmip_data data_of(const char *text)
{
    const kmip_data data = {.data = (const uint8_t *)text, .len = strlen(text)};
    return data;
}

/*
 * A new key pair, Active: its private key and its public key. The algorithm
 * says the parameter set, which fixes the sizes: there is no *Cryptographic
 * Length* to give, so kmip_create_key_pair_request_set_algorithm, which takes
 * one, is not used.
 */
static kmip_status active_pair(kmip_client *client, uint32_t algorithm, uint32_t private_usage,
                               uint32_t public_usage, kmip_id *private_key,
                               kmip_id *public_key, kmip_error **error)
{
    kmip_attributes *common = kmip_attributes_new();
    require(kmip_attributes_add_enumeration(common, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM, algorithm));
    kmip_attributes *of_private = for_usage(private_usage);
    kmip_attributes *of_public = for_usage(public_usage);
    kmip_create_key_pair_request request = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
    request.common_attributes = common;
    request.private_key_attributes = of_private;
    request.public_key_attributes = of_public;
    kmip_create_key_pair_response pair = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
    kmip_status status = kmip_create_key_pair(client, &request, &pair, error);
    if (status == KMIP_STATUS_OK) {
        *private_key = keep(pair.private_key_unique_identifier);
        *public_key = keep(pair.public_key_unique_identifier);
        status = common_activate(client, *private_key, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = common_activate(client, *public_key, error);
    }
    kmip_response_free(&pair);
    kmip_attributes_free(of_public);
    kmip_attributes_free(of_private);
    kmip_attributes_free(common);
    return status;
}

static kmip_status verify(kmip_client *client, kmip_id public_key, const char *what,
                          const char *text, kmip_bytes signature, kmip_error **error)
{
    kmip_signature_verify_request request = KMIP_SIGNATURE_VERIFY_REQUEST_INIT;
    request.unique_identifier = public_key;
    request.data = data_of(text);
    request.signature_data = signature;
    kmip_signature_verify_response verified = KMIP_SIGNATURE_VERIFY_RESPONSE_INIT;
    const kmip_status status = kmip_signature_verify(client, &request, &verified, error);
    if (status == KMIP_STATUS_OK) {
        const bool valid = verified.validity_indicator == KMIP_VALIDITY_INDICATOR_VALID;
        printf("%s: valid = %s\n", what, valid ? "true" : "false");
    }
    kmip_response_free(&verified);
    return status;
}

/* ML-DSA (FIPS 204): the private key signs, the public key verifies. */
static kmip_status signatures(kmip_client *client, kmip_error **error)
{
    kmip_id private_key = {0};
    kmip_id public_key = {0};
    kmip_status status = active_pair(client, KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_DSA_65,
                                     KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN,
                                     KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY, &private_key,
                                     &public_key, error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    kmip_sign_request request = KMIP_SIGN_REQUEST_INIT;
    request.unique_identifier = private_key;
    request.data = data_of("pay 100 to Ana");
    kmip_sign_response with = KMIP_SIGN_RESPONSE_INIT;
    status = kmip_sign(client, &request, &with, error);
    if (status == KMIP_STATUS_OK) {
        printf("ML-DSA-65: a signature of %zu bytes\n", with.signature_data.len);
        status = verify(client, public_key, "the document", "pay 100 to Ana", with.signature_data,
                        error);
    }
    if (status == KMIP_STATUS_OK) {
        status = verify(client, public_key, "an altered document", "pay 900 to Ana",
                        with.signature_data, error);
    }
    kmip_response_free(&with);
    return status;
}

/*
 * How the AES key comes from the secret: HKDF (RFC 5869), as is usual with
 * ML-KEM. For a server without it, another that derives from a *Secret Data*,
 * such as HMAC: both sides use the same one.
 */
#define DERIVATION KMIP_DERIVATION_METHOD_HKDF

/*
 * An AES-256 key derived from a shared secret with DERIVATION and SHA-256. The
 * same secret and the same *Derivation Data* give the same key on both sides.
 */
static kmip_status aes_key(kmip_client *client, kmip_id secret, kmip_id *key, kmip_error **error)
{
    static const char label[] = "kmipkit example, messages";
    kmip_cryptographic_parameters sha256 = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    sha256.hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256;
    kmip_item *parameters = kmip_item_structure(KMIP_TAG_DERIVATION_PARAMETERS);
    require(kmip_item_add(parameters, parameters_of(sha256)));
    require(kmip_item_add(parameters, kmip_item_bytes(KMIP_TAG_DERIVATION_DATA,
                                                      (const uint8_t *)label, sizeof label - 1)));
    kmip_attributes *attributes = for_usage(KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                            KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);
    require(kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                            KMIP_CRYPTOGRAPHIC_ALGORITHM_AES));
    require(kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256));
    require(kmip_attributes_add_date_time(attributes, KMIP_TAG_ACTIVATION_DATE,
                                          (int64_t)time(NULL)));

    kmip_derive_key_request request = KMIP_DERIVE_KEY_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.unique_identifiers.items = &secret;
    request.unique_identifiers.count = 1;
    request.derivation_method = DERIVATION;
    request.derivation_parameters = parameters;
    request.attributes = attributes;
    kmip_derive_key_response derived = KMIP_DERIVE_KEY_RESPONSE_INIT;
    const kmip_status status = kmip_derive_key(client, &request, &derived, error);
    if (status == KMIP_STATUS_OK) {
        *key = keep(derived.unique_identifier);
    }
    kmip_response_free(&derived);
    kmip_attributes_free(attributes);
    kmip_item_free(parameters);
    return status;
}

/*
 * The two shared secrets of one encapsulation: the one the sender gets with
 * the public key, and the one the receiver gets with the private key. Each is
 * a *Secret Data* object that other keys are derived from.
 */
static kmip_status share(kmip_client *client, kmip_id private_key, kmip_id public_key,
                         kmip_id *sender, kmip_id *receiver, kmip_error **error)
{
    kmip_cryptographic_parameters mlkem = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    mlkem.kem_algorithm = KMIP_KEM_ALGORITHM_MLKEM;
    kmip_item *kem = parameters_of(mlkem);
    kmip_attributes *attributes = for_usage(KMIP_CRYPTOGRAPHIC_USAGE_MASK_DERIVE_KEY);
    require(kmip_attributes_add_date_time(attributes, KMIP_TAG_ACTIVATION_DATE,
                                          (int64_t)time(NULL)));

    kmip_encapsulate_request encapsulate = KMIP_ENCAPSULATE_REQUEST_INIT;
    encapsulate.unique_identifier = public_key;
    encapsulate.cryptographic_parameters = kem;
    encapsulate.attributes = attributes;
    kmip_encapsulate_response sent = KMIP_ENCAPSULATE_RESPONSE_INIT;
    kmip_status status = kmip_encapsulate(client, &encapsulate, &sent, error);
    if (status == KMIP_STATUS_OK) {
        *sender = keep(sent.unique_identifier);
        printf("ML-KEM-768: %zu bytes to send\n", sent.data.len);

        /* Only `sent.data` travels from one to the other. */
        kmip_decapsulate_request decapsulate = KMIP_DECAPSULATE_REQUEST_INIT;
        decapsulate.unique_identifier = private_key;
        decapsulate.cryptographic_parameters = kem;
        decapsulate.data = sent.data;
        decapsulate.attributes = attributes;
        kmip_decapsulate_response received = KMIP_DECAPSULATE_RESPONSE_INIT;
        status = kmip_decapsulate(client, &decapsulate, &received, error);
        if (status == KMIP_STATUS_OK) {
            *receiver = keep(received.unique_identifier);
        }
        kmip_response_free(&received);
    }
    kmip_response_free(&sent);
    kmip_attributes_free(attributes);
    kmip_item_free(kem);
    return status;
}

/*
 * AES-GCM decrypts only with the key it was encrypted with. That is also the
 * check that both have the same secret: ML-KEM gives no error, but another
 * secret, when what was sent arrives changed.
 */
static kmip_status talk(kmip_client *client, kmip_id sender_key, kmip_id receiver_key,
                        kmip_error **error)
{
    kmip_cryptographic_parameters fields = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    fields.cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_AES;
    fields.block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_GCM;
    const int32_t iv_length = 96; /* in bits */
    const int32_t tag_length = 16; /* in bytes: GCM needs both */
    fields.iv_length = &iv_length;
    fields.tag_length = &tag_length;
    const bool random_iv = true; /* the server makes the IV */
    fields.random_iv = &random_iv;
    kmip_item *gcm = parameters_of(fields);

    kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
    encrypt.unique_identifier = sender_key;
    encrypt.cryptographic_parameters = gcm;
    encrypt.data = data_of("hello, receiver");
    kmip_encrypt_response encrypted = KMIP_ENCRYPT_RESPONSE_INIT;
    kmip_status status = kmip_encrypt(client, &encrypt, &encrypted, error);
    if (status == KMIP_STATUS_OK) {
        kmip_decrypt_request decrypt = KMIP_DECRYPT_REQUEST_INIT;
        decrypt.unique_identifier = receiver_key;
        decrypt.cryptographic_parameters = gcm;
        decrypt.data.data = encrypted.data.data;
        decrypt.data.len = encrypted.data.len;
        decrypt.iv_counter_nonce = encrypted.iv_counter_nonce;
        decrypt.authenticated_encryption_tag = encrypted.authenticated_encryption_tag;
        kmip_decrypt_response decrypted = KMIP_DECRYPT_RESPONSE_INIT;
        status = kmip_decrypt(client, &decrypt, &decrypted, error);
        if (status == KMIP_STATUS_OK) {
            printf("the receiver reads: %.*s\n", (int)decrypted.data.len,
                   (const char *)decrypted.data.data);
        }
        kmip_response_free(&decrypted);
    }
    kmip_response_free(&encrypted);
    kmip_item_free(gcm);
    return status;
}

/*
 * ML-KEM (FIPS 203): the sender, with the public key, and the receiver, with
 * the private key, end with the same secret, and an AES key from it. Here one
 * program is both.
 */
static kmip_status key_agreement(kmip_client *client, kmip_error **error)
{
    kmip_id private_key = {0};
    kmip_id public_key = {0};
    kmip_id secrets[2] = {0};
    kmip_id keys[2] = {0};
    kmip_status status = active_pair(client, KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_KEM_768,
                                     KMIP_CRYPTOGRAPHIC_USAGE_MASK_KEY_AGREEMENT,
                                     KMIP_CRYPTOGRAPHIC_USAGE_MASK_KEY_AGREEMENT, &private_key,
                                     &public_key, error);
    if (status == KMIP_STATUS_OK) {
        status = share(client, private_key, public_key, &secrets[0], &secrets[1], error);
    }
    for (size_t side = 0; side < 2 && status == KMIP_STATUS_OK; side++) {
        status = aes_key(client, secrets[side], &keys[side], error);
    }
    if (status == KMIP_STATUS_OK) {
        status = talk(client, keys[0], keys[1], error);
    }
    return status;
}

static kmip_status example(kmip_client *client, kmip_error **error)
{
    kmip_status status = signatures(client, error);
    if (status == KMIP_STATUS_OK) {
        status = key_agreement(client, error);
    }
    while (made_count > 0) {
        made_count--;
        common_retire(client, made[made_count]);
        common_free_id(made[made_count]);
    }
    return status;
}

int main(void)
{
    return common_run(example);
}
