/*
 * Take a key out of the server safely: wrapped (encrypted) with another
 * key, so that it never travels or rests in the clear.
 *
 * The usual reason is moving a key to another system that holds the same
 * wrapping key, or keeping a backup that is useless without the server.
 *
 *   ./wrap_export
 */

#include "common.h"

/*
 * How to wrap: encrypt the key bytes with the wrapping key, using AES Key
 * Wrap (RFC 3394), the algorithm made for this. The caller frees the item.
 */
static kmip_status specification(const char *wrapping_key, kmip_item **wrapping,
                                 kmip_error **error)
{
    kmip_cryptographic_parameters key_wrap = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    key_wrap.block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_NISTKEYWRAP;
    key_wrap.cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_AES;

    kmip_key_information information = KMIP_KEY_INFORMATION_INIT;
    information.unique_identifier.text = wrapping_key;
    information.cryptographic_parameters = &key_wrap;

    kmip_key_wrapping_specification how = KMIP_KEY_WRAPPING_SPECIFICATION_INIT;
    how.wrapping_method = KMIP_WRAPPING_METHOD_ENCRYPT;
    how.encryption_key_information = &information;
    /*
     * Wrap the key bytes alone, not a TTLV structure around them: what any
     * other implementation of RFC 3394 unwraps.
     */
    how.encoding_option = KMIP_ENCODING_OPTION_NO_ENCODING;
    return kmip_key_wrapping_specification_to_item(&how, wrapping, error);
}

static kmip_status example(kmip_client *client, const char *wrapping_key, const char *data_key,
                           kmip_error **error)
{
    kmip_status status = common_activate(client, wrapping_key, error);
    if (status == KMIP_STATUS_OK) {
        status = common_activate(client, data_key, error);
    }
    if (status != KMIP_STATUS_OK) {
        return status;
    }

    kmip_item *wrapping = NULL;
    status = specification(wrapping_key, &wrapping, error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    kmip_symmetric_key key = KMIP_SYMMETRIC_KEY_INIT;
    kmip_get_response wrapped = KMIP_GET_RESPONSE_INIT;
    kmip_get_response plain = KMIP_GET_RESPONSE_INIT;

    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier.text = data_key;
    get.key_wrapping_specification = wrapping;
    status = kmip_get(client, &get, &wrapped, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    /* The key block says how it was wrapped, for whoever unwraps it. */
    status = kmip_symmetric_key_from_item(wrapped.object, &key, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    const kmip_key_wrapping_data *how = key.key_block->key_wrapping_data;
    if (how == NULL) {
        fprintf(stderr, "the server returned the key unwrapped\n");
        status = KMIP_STATUS_INVALID_RESPONSE;
        goto done;
    }
    /* 32 bytes of key become 40: RFC 3394 adds 8 of integrity check. */
    printf("the key, wrapped: %zu bytes\n", key.key_block->wrapped_key_value.len);
    printf("wrapping method: %s\n",
           common_value_name(KMIP_TAG_WRAPPING_METHOD, how->wrapping_method));

    /*
     * For comparison, the same key in the clear. A server lets a key out
     * like this only if it is extractable and not sensitive; many keys
     * should be neither.
     */
    get.key_wrapping_specification = NULL;
    status = kmip_get(client, &get, &plain, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    /* The bytes of the key, whatever the format the server sent it in. */
    kmip_buffer bytes = KMIP_BUFFER_INIT;
    status = kmip_object_key_bytes(plain.object, kmip_client_version(client), &bytes, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    printf("the key, in the clear: %zu bytes\n", bytes.len);
    /* A buffer is erased when freed: do it as soon as the key is not needed. */
    kmip_buffer_free(&bytes);

done:
    kmip_symmetric_key_free(&key);
    kmip_response_free(&plain);
    kmip_response_free(&wrapped);
    kmip_item_free(wrapping);
    return status;
}

static kmip_status with_keys(kmip_client *client, kmip_error **error)
{
    char name[64];
    char *wrapping_key = NULL;
    char *data_key = NULL;

    /* The wrapping key: it may wrap and unwrap other keys, nothing else. */
    common_unique_name(name, sizeof name, "wrapping");
    kmip_status status = common_create_aes_key(
        client, name,
        KMIP_CRYPTOGRAPHIC_USAGE_MASK_WRAP_KEY | KMIP_CRYPTOGRAPHIC_USAGE_MASK_UNWRAP_KEY,
        &wrapping_key, error);
    if (status == KMIP_STATUS_OK) {
        /* The key to take out. */
        common_unique_name(name, sizeof name, "data");
        status = common_create_aes_key(
            client, name,
            KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT | KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT,
            &data_key, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = example(client, wrapping_key, data_key, error);
    }
    common_retire(client, data_key);
    common_retire(client, wrapping_key);
    free(data_key);
    free(wrapping_key);
    return status;
}

int main(void)
{
    return common_run(with_keys);
}
