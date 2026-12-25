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
 * Wrap (RFC 3394), the algorithm made for this. *Key Wrapping
 * Specification* is a structure built as an item, with two more inside.
 * The caller frees it.
 */
static kmip_item *specification(kmip_client *client, const char *wrapping_key)
{
    bool added = true;

    kmip_cryptographic_parameters key_wrap = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    key_wrap.block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_NISTKEYWRAP;
    key_wrap.cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_AES;
    kmip_item *parameters = kmip_item_cryptographic_parameters(&key_wrap);
    added &= parameters != NULL;

    /*
     * Inside an item, an identifier has the type the version of KMIP of the
     * connection gives it; this function chooses it.
     */
    kmip_item *identifier = kmip_item_unique_identifier(KMIP_TAG_UNIQUE_IDENTIFIER, wrapping_key,
                                                        kmip_client_version(client));
    kmip_item *key_information = kmip_item_structure(KMIP_TAG_ENCRYPTION_KEY_INFORMATION);
    added &= kmip_item_add(key_information, identifier);
    /* An item added to a structure belongs to it from then on. */
    added &= kmip_item_add(key_information, parameters);

    kmip_item *wrapping = kmip_item_structure(KMIP_TAG_KEY_WRAPPING_SPECIFICATION);
    added &= kmip_item_add(wrapping, kmip_item_enumeration(KMIP_TAG_WRAPPING_METHOD,
                                                           KMIP_WRAPPING_METHOD_ENCRYPT));
    added &= kmip_item_add(wrapping, key_information);
    /*
     * Wrap the key bytes alone, not a TTLV structure around them: what any
     * other implementation of RFC 3394 unwraps.
     */
    added &= kmip_item_add(wrapping, kmip_item_enumeration(KMIP_TAG_ENCODING_OPTION,
                                                           KMIP_ENCODING_OPTION_NO_ENCODING));
    if (!added) {
        fprintf(stderr, "could not build the key wrapping specification\n");
        exit(EXIT_FAILURE);
    }
    return wrapping;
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

    kmip_item *wrapping = specification(client, wrapping_key);
    kmip_get_response wrapped = KMIP_GET_RESPONSE_INIT;
    kmip_get_response plain = KMIP_GET_RESPONSE_INIT;

    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier.text = data_key;
    get.key_wrapping_specification = wrapping;
    status = kmip_get(client, &get, &wrapped, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    /*
     * The object is an item: a Symmetric Key, with a Key Block inside. The
     * *Key Value* of a wrapped key is a Byte String; of one in the clear, a
     * structure with the Key Material in it.
     */
    const kmip_item *block = kmip_item_child(wrapped.object, KMIP_TAG_KEY_BLOCK);
    const kmip_item *value = kmip_item_child(block, KMIP_TAG_KEY_VALUE);
    if (kmip_item_type(value) != KMIP_ITEM_TYPE_BYTE_STRING) {
        fprintf(stderr, "the server returned the key unwrapped\n");
        status = KMIP_STATUS_INVALID_RESPONSE;
        goto done;
    }
    /* 32 bytes of key become 40: RFC 3394 adds 8 of integrity check. */
    printf("the key, wrapped: %zu bytes\n", kmip_item_get_bytes(value).len);

    /* The key block says how it was wrapped, for whoever unwraps it. */
    const kmip_item *how = kmip_item_child(block, KMIP_TAG_KEY_WRAPPING_DATA);
    uint32_t method = 0;
    if (!kmip_item_get_enumeration(kmip_item_child(how, KMIP_TAG_WRAPPING_METHOD), &method)) {
        fprintf(stderr, "the wrapped key does not say how it was wrapped\n");
        status = KMIP_STATUS_INVALID_RESPONSE;
        goto done;
    }
    printf("wrapping method: %s\n", common_value_name(KMIP_TAG_WRAPPING_METHOD, method));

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
