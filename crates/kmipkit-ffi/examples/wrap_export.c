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

/* AES Key Wrap (RFC 3394), the algorithm made for wrapping keys. */
static kmip_cryptographic_parameters aes_key_wrap(void)
{
    kmip_cryptographic_parameters key_wrap = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    key_wrap.block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_NISTKEYWRAP;
    key_wrap.cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_AES;
    return key_wrap;
}

/*
 * The wrapping key: it may wrap and unwrap other keys, nothing else. A server
 * wraps only as the *Cryptographic Parameters* of the wrapping key say (KMIP
 * 2.1, *Key Wrapping Specification*), so the key is made with them.
 */
static kmip_status create_wrapping_key(kmip_client *client, kmip_id *key, kmip_error **error)
{
    char name[64];
    common_unique_name(name, sizeof name, "wrapping");
    const kmip_cryptographic_parameters key_wrap = aes_key_wrap();
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    kmip_status status = kmip_create_request_set_aes_key(&request, attributes, 256, KMIP_KEY_PURPOSE_ENCRYPT, error);
    if (status == KMIP_STATUS_OK) {
        if (!kmip_attributes_add_name(attributes, name, 0) ||
            !kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_WRAP_KEY |
                                                       KMIP_CRYPTOGRAPHIC_USAGE_MASK_UNWRAP_KEY) ||
            !kmip_attributes_add_item(attributes, kmip_item_cryptographic_parameters(&key_wrap))) {
            fprintf(stderr, "could not build the attributes of the key\n");
            exit(EXIT_FAILURE);
        }
        status = kmip_create(client, &request, &created, error);
    }
    if (status == KMIP_STATUS_OK) {
        *key = common_copy_id(created.unique_identifier);
    }
    kmip_response_free(&created);
    kmip_attributes_free(attributes);
    return status;
}

/* How to wrap: encrypt the key bytes with the wrapping key. The caller frees the item. */
static kmip_status specification(kmip_id wrapping_key, kmip_item **wrapping,
                                 kmip_error **error)
{
    const kmip_cryptographic_parameters key_wrap = aes_key_wrap();
    kmip_key_information information = KMIP_KEY_INFORMATION_INIT;
    information.unique_identifier = wrapping_key;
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

static kmip_status example(kmip_client *client, kmip_id wrapping_key, kmip_id data_key,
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
    get.unique_identifier = data_key;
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
    kmip_id wrapping_key = {0};
    kmip_id data_key = {0};

    kmip_status status = create_wrapping_key(client, &wrapping_key, error);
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
    common_free_id(data_key);
    common_free_id(wrapping_key);
    return status;
}

int main(void)
{
    return common_run(with_keys);
}
