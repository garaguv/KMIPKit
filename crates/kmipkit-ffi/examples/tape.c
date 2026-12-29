/*
 * The key of a tape, as the *Tape Library Client* profile of KMIP asks: made
 * with the barcode of the cartridge and with the bytes (the KAD) by which the
 * tape names it, and found again with what the tape says (docs/tape.md). From
 * 1.6.0 on.
 *
 *   ./tape
 */

#include "common.h"

/* Makes the key of the tape: `key` receives its identifier, to free with common_free_id(). */
static kmip_status create(kmip_client *client, const uint8_t *kad, size_t length, kmip_id *key,
                          kmip_error **error)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    kmip_status status = kmip_create_request_set_aes_key(&request, attributes, 256, error);
    kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                              KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);
    if (status == KMIP_STATUS_OK) {
        /* The unauthenticated KAD, no authenticated one, and the barcode. */
        status = kmip_tape_attributes_to_create(KMIP_TAPE_FORMAT_LTO6, kad, length, NULL, 0,
                                                "XXA012L6", attributes, error);
    }
    if (status == KMIP_STATUS_OK) {
        kmip_create_response response = KMIP_CREATE_RESPONSE_INIT;
        status = kmip_create(client, &request, &response, error);
        if (status == KMIP_STATUS_OK) {
            *key = common_copy_id(response.unique_identifier);
        }
        kmip_response_free(&response);
    }
    kmip_attributes_free(attributes);
    return status;
}

/* The tape is back in the drive: which is its key? By the KAD, never by the
 * barcode: two keys can have the same. */
static kmip_status find(kmip_client *client, const uint8_t *kad, size_t length, kmip_error **error)
{
    char *identifier = NULL;
    kmip_status status =
        kmip_tape_key_identifier(KMIP_TAPE_FORMAT_LTO6, kad, length, NULL, 0, &identifier, error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    printf("key identifier: %s\n", identifier);
    kmip_string_free(identifier);

    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_OBJECT_TYPE,
                                    KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
    status = kmip_tape_attributes_to_locate(KMIP_TAPE_FORMAT_LTO6, kad, length, NULL, 0,
                                            attributes, error);
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        kmip_locate_request locate = KMIP_LOCATE_REQUEST_INIT;
        locate.attributes = attributes;
        status = kmip_locate(client, &locate, &found, error);
    }
    kmip_attributes_free(attributes);
    if (status == KMIP_STATUS_OK && found.unique_identifiers.count != 1) {
        fprintf(stderr, "%zu keys for this tape, and not one\n", found.unique_identifiers.count);
        status = KMIP_STATUS_INVALID_RESPONSE;
    }
    if (status == KMIP_STATUS_OK) {
        kmip_get_request get = KMIP_GET_REQUEST_INIT;
        get.unique_identifier = found.unique_identifiers.items[0];
        kmip_get_response got = KMIP_GET_RESPONSE_INIT;
        status = kmip_get(client, &get, &got, error);
        if (status == KMIP_STATUS_OK) {
            kmip_buffer key = KMIP_BUFFER_INIT;
            status = kmip_object_key_bytes(got.object, kmip_client_version(client), &key, error);
            if (status == KMIP_STATUS_OK) {
                printf("found the key of the tape: %zu bits\n", key.len * 8);
            }
            kmip_buffer_free(&key);
        }
        kmip_response_free(&got);
    }
    kmip_response_free(&found);
    return status;
}

static kmip_status example(kmip_client *client, kmip_error **error)
{
    /* The program chooses it, writes it on the tape and never repeats it: at
     * most 32 bytes of unauthenticated KAD and 60 of authenticated in LTO-6. This one
     * is new for each process only: enough here, where its key is destroyed. */
    char kad[33];
    common_unique_name(kad, sizeof kad, "tape");
    kmip_id key = {0};
    kmip_status status = create(client, (const uint8_t *)kad, strlen(kad), &key, error);
    if (status == KMIP_STATUS_OK) {
        status = find(client, (const uint8_t *)kad, strlen(kad), error);
    }
    common_retire(client, key);
    common_free_id(key);
    return status;
}

int main(void)
{
    return common_run(example);
}
