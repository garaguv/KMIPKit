/*
 * Change the key under encrypted data without the plaintext reaching the
 * program: one batch that decrypts with the old key and encrypts with the
 * new one, on the server.
 *
 * The *Decrypt* is marked *Ephemeral* (kmip_batch_set_ephemeral): the
 * server keeps its output instead of returning it, and the *Encrypt* after
 * it in the batch names that output instead of bytes (KMIP_DATA_OUTPUT_OF).
 * What comes back is only the new ciphertext. This is how data moves to a
 * new key, or a new algorithm, without the plaintext ever travelling.
 *
 *   ./reencrypt
 */

#include "common.h"

static kmip_status example(kmip_client *client, kmip_id old_key, kmip_id new_key,
                           const kmip_item *gcm, kmip_error **error)
{
    /* 1. Data encrypted some time ago with the old key: what a program has stored. */
    const char plaintext[] = "the payroll of December";
    const size_t plaintext_len = sizeof plaintext - 1;
    kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
    encrypt.unique_identifier = old_key;
    encrypt.cryptographic_parameters = gcm;
    encrypt.data.data = (const uint8_t *)plaintext;
    encrypt.data.len = plaintext_len;
    kmip_encrypt_response stored = KMIP_ENCRYPT_RESPONSE_INIT;
    kmip_status status = kmip_encrypt(client, &encrypt, &stored, error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }

    /*
     * 2. One message: decrypt with the old key, and encrypt with the new one
     *    what that decrypt produced. KMIP_DATA_OUTPUT_OF with
     *    KMIP_DATA_DECRYPT names the output of the last Decrypt of the batch
     *    instead of bytes. The IV and the tag the server chose (AES-GCM has
     *    both) go back with the ciphertext.
     */
    /* [batch] */
    kmip_decrypt_request decrypt = KMIP_DECRYPT_REQUEST_INIT;
    decrypt.unique_identifier = old_key;
    decrypt.cryptographic_parameters = gcm;
    decrypt.data.data = stored.data.data;
    decrypt.data.len = stored.data.len;
    decrypt.iv_counter_nonce = stored.iv_counter_nonce;
    decrypt.authenticated_encryption_tag = stored.authenticated_encryption_tag;
    kmip_encrypt_request again = KMIP_ENCRYPT_REQUEST_INIT;
    again.unique_identifier = new_key;
    again.cryptographic_parameters = gcm;
    again.data.kind = KMIP_DATA_OUTPUT_OF;
    again.data.number = (int32_t)KMIP_DATA_DECRYPT;

    kmip_batch *batch = kmip_batch_new(client);
    kmip_batch_results *results = NULL;
    size_t decrypted = 0, encrypted = 0;
    status = kmip_batch_add_decrypt(batch, &decrypt, &decrypted, error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_add_encrypt(batch, &again, &encrypted, error);
    }
    /* The plaintext stays on the server: the answer to the decrypt has no data. */
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_set_ephemeral(batch, decrypted, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_send(batch, &results, error);
    }
    kmip_batch_free(batch);
    /* [/batch] */
    kmip_response_free(&stored);
    if (status != KMIP_STATUS_OK) {
        return status;
    }

    kmip_decrypt_response kept = KMIP_DECRYPT_RESPONSE_INIT;
    kmip_encrypt_response rewrapped = KMIP_ENCRYPT_RESPONSE_INIT;
    status = kmip_batch_get_decrypt(results, decrypted, &kept, error);
    if (status == KMIP_STATUS_OK) {
        printf("the plaintext came back: %s\n", kept.data.data != NULL ? "true" : "false");
        status = kmip_batch_get_encrypt(results, encrypted, &rewrapped, error);
    }
    kmip_response_free(&kept);
    kmip_batch_results_free(results);
    if (status != KMIP_STATUS_OK) {
        kmip_response_free(&rewrapped);
        return status;
    }
    /* What decrypting it needs is kept: the ciphertext, its IV and its tag. */
    printf("encrypted again with the new key: %zu bytes\n", rewrapped.data.len);

    /* 3. The new ciphertext opens with the new key; the old key can now be retired. */
    kmip_decrypt_request open = KMIP_DECRYPT_REQUEST_INIT;
    open.unique_identifier = new_key;
    open.cryptographic_parameters = gcm;
    open.data.data = rewrapped.data.data;
    open.data.len = rewrapped.data.len;
    open.iv_counter_nonce = rewrapped.iv_counter_nonce;
    open.authenticated_encryption_tag = rewrapped.authenticated_encryption_tag;
    kmip_decrypt_response opened = KMIP_DECRYPT_RESPONSE_INIT;
    status = kmip_decrypt(client, &open, &opened, error);
    if (status == KMIP_STATUS_OK) {
        if (opened.data.len != plaintext_len ||
            memcmp(opened.data.data, plaintext, plaintext_len) != 0) {
            fprintf(stderr, "the new key did not open it\n");
            status = KMIP_STATUS_INVALID_RESPONSE;
        } else {
            printf("the new key opens it: %.*s\n", (int)opened.data.len,
                   (const char *)opened.data.data);
        }
    }
    kmip_response_free(&opened);
    kmip_response_free(&rewrapped);
    return status;
}

/* An active AES key that encrypts and decrypts, called after `what`. */
static kmip_status new_key(kmip_client *client, const char *what, kmip_id *id, kmip_error **error)
{
    char name[64];
    common_unique_name(name, sizeof name, what);
    kmip_status status = common_create_aes_key(
        client, name, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT | KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT,
        id, error);
    if (status == KMIP_STATUS_OK) {
        status = common_activate(client, *id, error);
    }
    return status;
}

static kmip_status with_keys(kmip_client *client, kmip_error **error)
{
    kmip_id old_key = {0}, new_key_id = {0};
    kmip_status status = new_key(client, "reencrypt-old", &old_key, error);
    if (status == KMIP_STATUS_OK) {
        status = new_key(client, "reencrypt-new", &new_key_id, error);
    }
    kmip_cryptographic_parameters fields = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    fields.block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_GCM;
    const int32_t iv_length = 96; /* in bits */
    const int32_t tag_length = 16; /* in bytes: GCM needs both */
    fields.iv_length = &iv_length;
    fields.tag_length = &tag_length;
    const bool random_iv = true; /* the server makes the IV */
    fields.random_iv = &random_iv;
    kmip_item *gcm = kmip_item_cryptographic_parameters(&fields);
    if (status == KMIP_STATUS_OK) {
        status = example(client, old_key, new_key_id, gcm, error);
    }
    kmip_item_free(gcm);
    common_retire(client, old_key);
    common_retire(client, new_key_id);
    common_free_id(old_key);
    common_free_id(new_key_id);
    return status;
}

int main(void)
{
    return common_run(with_keys);
}
