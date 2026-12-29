/*
 * Encrypt and decrypt with a key that never leaves the server.
 *
 * The program sends the data and gets the ciphertext back; it never sees
 * the key. This is what a KMS is for: nothing that runs the program can
 * leak the key, and the server decides who may use it.
 *
 *   ./encrypt
 */

#include "common.h"

/*
 * How to encrypt: AES in GCM mode, which also authenticates the data.
 * *Cryptographic Parameters* is an item made from named fields; a field
 * left at 0 (or null) is not sent. The caller frees it.
 */
static kmip_item *gcm(void)
{
    kmip_cryptographic_parameters fields = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    fields.block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_GCM;
    const int32_t iv_length = 96; /* in bits */
    const int32_t tag_length = 16; /* in bytes: GCM needs both */
    fields.iv_length = &iv_length;
    fields.tag_length = &tag_length;
    fields.cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_AES;
    const bool random_iv = true; /* the server makes the IV */
    fields.random_iv = &random_iv;
    kmip_item *parameters = kmip_item_cryptographic_parameters(&fields);
    if (parameters == NULL) {
        fprintf(stderr, "could not build the cryptographic parameters\n");
        exit(EXIT_FAILURE);
    }
    return parameters;
}

static kmip_status example(kmip_client *client, kmip_id key, kmip_error **error)
{
    kmip_item *parameters = gcm();
    const char plaintext[] = "the invoice of March";
    const size_t plaintext_len = sizeof plaintext - 1;
    /*
     * Data that is authenticated but not encrypted: decrypting with other
     * additional data fails.
     */
    const char context[] = "customer 42";
    const char other_context[] = "customer 43";

    kmip_encrypt_response encrypted = KMIP_ENCRYPT_RESPONSE_INIT;
    kmip_decrypt_response decrypted = KMIP_DECRYPT_RESPONSE_INIT;

    kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
    encrypt.unique_identifier = key;
    encrypt.cryptographic_parameters = parameters;
    encrypt.data.data = (const uint8_t *)plaintext;
    encrypt.data.len = plaintext_len;
    encrypt.authenticated_encryption_additional_data.data = (const uint8_t *)context;
    encrypt.authenticated_encryption_additional_data.len = sizeof context - 1;
    kmip_status status = kmip_encrypt(client, &encrypt, &encrypted, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    /*
     * Three things come back, and all three are needed to decrypt: store
     * them together. None of them is secret. Here they stay in the
     * response, which is freed at the end.
     */
    if (encrypted.data.data == NULL || encrypted.iv_counter_nonce.data == NULL ||
        encrypted.authenticated_encryption_tag.data == NULL) {
        fprintf(stderr, "the server did not return the ciphertext, an IV and a tag\n");
        status = KMIP_STATUS_INVALID_RESPONSE;
        goto done;
    }
    printf("%zu bytes encrypted to %zu (IV %zu bytes, tag %zu bytes)\n", plaintext_len,
           encrypted.data.len, encrypted.iv_counter_nonce.len,
           encrypted.authenticated_encryption_tag.len);

    kmip_decrypt_request decrypt = KMIP_DECRYPT_REQUEST_INIT;
    decrypt.unique_identifier = key;
    decrypt.cryptographic_parameters = parameters;
    decrypt.data.data = encrypted.data.data;
    decrypt.data.len = encrypted.data.len;
    decrypt.iv_counter_nonce = encrypted.iv_counter_nonce;
    decrypt.authenticated_encryption_tag = encrypted.authenticated_encryption_tag;
    decrypt.authenticated_encryption_additional_data.data = (const uint8_t *)context;
    decrypt.authenticated_encryption_additional_data.len = sizeof context - 1;
    status = kmip_decrypt(client, &decrypt, &decrypted, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    /*
     * The plaintext is a secret: the library erases it from memory when the
     * response is freed.
     */
    if (decrypted.data.len != plaintext_len ||
        memcmp(decrypted.data.data, plaintext, plaintext_len) != 0) {
        fprintf(stderr, "the server did not return the plaintext\n");
        status = KMIP_STATUS_INVALID_RESPONSE;
        goto done;
    }
    printf("decrypted: %.*s\n", (int)decrypted.data.len, (const char *)decrypted.data.data);
    kmip_response_free(&decrypted);

    /* With another context the server refuses: the data was tampered with. */
    decrypt.authenticated_encryption_additional_data.data = (const uint8_t *)other_context;
    decrypt.authenticated_encryption_additional_data.len = sizeof other_context - 1;
    kmip_error *refusal = NULL;
    kmip_status tampered = kmip_decrypt(client, &decrypt, &decrypted, &refusal);
    if (tampered == KMIP_STATUS_OK) {
        fprintf(stderr, "with another context: accepted\n");
        status = KMIP_STATUS_INVALID_RESPONSE;
        goto done;
    }
    printf("with another context: refused (%s)\n",
           refusal != NULL ? kmip_error_message(refusal) : kmip_status_name(tampered));
    kmip_error_free(refusal);

done:
    kmip_response_free(&decrypted);
    kmip_response_free(&encrypted);
    kmip_item_free(parameters);
    return status;
}

static kmip_status with_key(kmip_client *client, kmip_error **error)
{
    char name[64];
    common_unique_name(name, sizeof name, "encrypt");
    kmip_id key = {0};
    kmip_status status = common_create_aes_key(
        client, name, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT | KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT,
        &key, error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    status = common_activate(client, key, error);
    if (status == KMIP_STATUS_OK) {
        status = example(client, key, error);
    }
    common_retire(client, key);
    common_free_id(key);
    return status;
}

int main(void)
{
    return common_run(with_key);
}
