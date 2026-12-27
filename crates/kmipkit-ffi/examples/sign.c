/*
 * Sign with a private key that never leaves the server, and verify the
 * signature.
 *
 *   ./sign
 */

#include "common.h"

/*
 * RSASSA-PSS with SHA-256. Saying it in every request, instead of relying
 * on what the server does by default, gives the same signature scheme on
 * every server. *Cryptographic Parameters* is an item made from named
 * fields; the caller frees it.
 */
static kmip_item *pss(void)
{
    static const int32_t salt = 32; /* that of the digest */
    kmip_cryptographic_parameters fields = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    fields.padding_method = KMIP_PADDING_METHOD_PSS;
    fields.hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256;
    fields.salt_length = &salt;
    fields.mask_generator = KMIP_MASK_GENERATOR_MGF1;
    fields.mask_generator_hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256;
    fields.cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA;
    kmip_item *parameters = kmip_item_cryptographic_parameters(&fields);
    if (parameters == NULL) {
        fprintf(stderr, "could not build the cryptographic parameters\n");
        exit(EXIT_FAILURE);
    }
    return parameters;
}

/* Whether `signature` is the signature of `data`, as the server says. */
static kmip_status verify(kmip_client *client, const char *public_key,
                          const kmip_item *parameters, const char *data, kmip_bytes signature,
                          bool *valid, kmip_error **error)
{
    kmip_signature_verify_request request = KMIP_SIGNATURE_VERIFY_REQUEST_INIT;
    request.unique_identifier.text = public_key;
    request.cryptographic_parameters = parameters;
    request.data.data = (const uint8_t *)data;
    request.data.len = strlen(data);
    request.signature_data = signature;
    kmip_signature_verify_response verified = KMIP_SIGNATURE_VERIFY_RESPONSE_INIT;
    kmip_status status = kmip_signature_verify(client, &request, &verified, error);
    if (status == KMIP_STATUS_OK) {
        *valid = verified.validity_indicator == KMIP_VALIDITY_INDICATOR_VALID;
    }
    kmip_response_free(&verified);
    return status;
}

static kmip_status example(kmip_client *client, const char *private_key, const char *public_key,
                           kmip_error **error)
{
    kmip_status status = common_activate(client, private_key, error);
    if (status == KMIP_STATUS_OK) {
        status = common_activate(client, public_key, error);
    }
    if (status != KMIP_STATUS_OK) {
        return status;
    }

    kmip_item *parameters = pss();
    const char document[] = "pay 100 to Ana";

    kmip_sign_request sign = KMIP_SIGN_REQUEST_INIT;
    sign.unique_identifier.text = private_key;
    sign.cryptographic_parameters = parameters;
    sign.data.data = (const uint8_t *)document;
    sign.data.len = strlen(document);
    kmip_sign_response signed_ = KMIP_SIGN_RESPONSE_INIT;
    status = kmip_sign(client, &sign, &signed_, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    if (signed_.signature_data.data == NULL) {
        fprintf(stderr, "the server did not return the signature\n");
        status = KMIP_STATUS_INVALID_RESPONSE;
        goto done;
    }
    printf("signature of %zu bytes\n", signed_.signature_data.len);

    /*
     * Anyone with the public key can verify: here the server does. (The
     * public key can also be fetched with kmip_get and used locally.)
     */
    bool valid = false;
    status = verify(client, public_key, parameters, document, signed_.signature_data, &valid,
                    error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    printf("the document: valid = %s\n", valid ? "true" : "false");
    status = verify(client, public_key, parameters, "pay 900 to Ana", signed_.signature_data,
                    &valid, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    printf("another document: valid = %s\n", valid ? "true" : "false");

done:
    kmip_response_free(&signed_);
    kmip_item_free(parameters);
    return status;
}

static kmip_status with_key_pair(kmip_client *client, kmip_error **error)
{
    /*
     * A key pair is two objects: the private key signs, the public key
     * verifies. Each gets its own usage mask; what both share goes in the
     * common attributes.
     */
    kmip_attributes *common = kmip_attributes_new();
    kmip_attributes *for_private = kmip_attributes_new();
    kmip_attributes *for_public = kmip_attributes_new();
    bool added = true;
    added &= kmip_attributes_add_enumeration(common, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                             KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA);
    added &= kmip_attributes_add_integer(common, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 2048);
    added &= kmip_attributes_add_mask(for_private, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                                         KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN);
    added &= kmip_attributes_add_mask(for_public, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                                         KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY);
    if (!added) {
        fprintf(stderr, "could not build the attributes of the key pair\n");
        exit(EXIT_FAILURE);
    }
    kmip_create_key_pair_request request = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
    request.common_attributes = common;
    request.private_key_attributes = for_private;
    request.public_key_attributes = for_public;
    kmip_create_key_pair_response pair = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
    kmip_status status = kmip_create_key_pair(client, &request, &pair, error);
    kmip_attributes_free(common);
    kmip_attributes_free(for_private);
    kmip_attributes_free(for_public);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    /* The identifiers live in the response: it is freed after their last use. */
    const char *private_key = pair.private_key_unique_identifier.text;
    const char *public_key = pair.public_key_unique_identifier.text;

    status = example(client, private_key, public_key, error);
    common_retire(client, private_key);
    common_retire(client, public_key);
    kmip_response_free(&pair);
    return status;
}

int main(void)
{
    return common_run(with_key_pair);
}
