/*
 * A rule for the keys the program asks the server to create, in one place: a
 * function that sees each request before it leaves (kmip_options.request_hook).
 * This one refuses a Create of any algorithm but AES, or of none, and every
 * Create Key Pair, and puts the key of a Create in a group when the program did
 * not name one. Register, Import, Derive Key, Re-key, Re-key Key Pair, Create
 * Split Key and Join Split Key also make keys, and it lets them through: a rule
 * that has to be complete looks at them too.
 *
 *   ./request_hook
 */

#include "common.h"

/* The group the rule puts new keys in. */
#define GROUP "kmipkit-example-by-policy"

/*
 * The rule: asked about every request message, as TTLV without the
 * credentials of its header. Left alone, the verdict sends the message as
 * it is; kmip_verdict_refuse refuses it, kmip_verdict_fill sends another.
 * The message and the verdict live only during the call.
 */
static void policy(void *user, const uint8_t *message, size_t len, kmip_verdict *verdict)
{
    (void)user;
    kmip_item *request = NULL;
    if (kmip_item_decode(KMIP_ENCODING_TTLV, message, len, NULL, &request, NULL) != KMIP_STATUS_OK) {
        kmip_verdict_refuse(verdict, "a request this policy cannot read", NULL);
        return;
    }
    bool added = false;
    bool refused = false;
    /* A batch is one message: every request in it is looked at. */
    for (size_t i = 0; i < kmip_item_count(request) && !refused; i++) {
        kmip_item *item = kmip_item_at_mut(request, i);
        uint32_t operation = 0;
        if (kmip_item_tag(item) != KMIP_TAG_BATCH_ITEM ||
            !kmip_item_get_enumeration(kmip_item_child(item, KMIP_TAG_OPERATION), &operation)) {
            continue;
        }
        if (operation == KMIP_OPERATION_CREATE_KEY_PAIR) {
            kmip_verdict_refuse(verdict, "key pairs are not allowed, only AES keys", NULL);
            refused = true;
        }
        if (operation != KMIP_OPERATION_CREATE) {
            continue;
        }
        kmip_item *attributes = kmip_item_find_mut(item, KMIP_TAG_ATTRIBUTES);
        uint32_t algorithm = 0;
        if (!kmip_item_get_enumeration(
                kmip_item_child(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM), &algorithm)) {
            kmip_verdict_refuse(verdict, "the request does not say the algorithm, only AES is allowed",
                                NULL);
            refused = true;
        } else if (algorithm != KMIP_CRYPTOGRAPHIC_ALGORITHM_AES) {
            /* Refused, not changed: the program asked for this algorithm. */
            char reason[128];
            snprintf(reason, sizeof reason, "%s keys are not allowed, only AES",
                     common_value_name(KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM, algorithm));
            kmip_verdict_refuse(verdict, reason, NULL);
            refused = true;
        } else if (kmip_item_child(attributes, KMIP_TAG_OBJECT_GROUP) == NULL) {
            added |= kmip_item_add(attributes, kmip_item_text(KMIP_TAG_OBJECT_GROUP, GROUP));
        }
    }
    if (added && !refused) {
        kmip_buffer filled = KMIP_BUFFER_INIT;
        kmip_error *error = NULL;
        if (kmip_item_encode(request, KMIP_ENCODING_TTLV, NULL, &filled, &error) == KMIP_STATUS_OK) {
            /* Read before this returns: the buffer can be freed right after. */
            kmip_verdict_fill(verdict, filled.data, filled.len, NULL);
        } else {
            kmip_verdict_refuse(verdict, kmip_error_message(error), NULL);
            kmip_error_free(error);
        }
        kmip_buffer_free(&filled);
    }
    kmip_item_free(request);
}

static kmip_status example(kmip_client *client, kmip_error **error)
{
    /* 1. A key the rule lets through, filled with the group. What would be
     *    sent shows it, without sending anything. */
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
    kmip_status status = kmip_create_request_set_aes_key(&create, attributes, 256, KMIP_KEY_PURPOSE_ENCRYPT, error);
    char *preview = NULL;
    if (status == KMIP_STATUS_OK) {
        status = kmip_request_preview(client, KMIP_OPERATION_CREATE, &create, NULL, &preview,
                                      error);
    }
    if (status == KMIP_STATUS_OK && strstr(preview, GROUP) != NULL) {
        printf("the request carries the group %s, which the program did not write\n", GROUP);
    }
    kmip_string_free(preview);
    kmip_id key = {0};
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_create(client, &create, &created, error);
    }
    if (status == KMIP_STATUS_OK) {
        key = common_copy_id(created.unique_identifier);
        printf("created %s\n", key.text);
    }
    kmip_response_free(&created);
    kmip_attributes_free(attributes);
    if (status != KMIP_STATUS_OK) {
        return status;
    }

    /* 2. A key the rule refuses: nothing reaches the server. */
    attributes = kmip_attributes_new();
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_3DES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 192);
    kmip_create_request des = KMIP_CREATE_REQUEST_INIT;
    des.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    des.attributes = attributes;
    kmip_create_response refused = KMIP_CREATE_RESPONSE_INIT;
    kmip_error *why = NULL;
    status = kmip_create(client, &des, &refused, &why);
    if (status == KMIP_STATUS_REFUSED) {
        printf("refused: %s\n", kmip_error_message(why));
    } else if (status == KMIP_STATUS_OK) {
        fprintf(stderr, "the rule let a Triple DES key through\n");
        common_retire(client, refused.unique_identifier);
    } else {
        common_print_error(status, why);
    }
    kmip_error_free(why);
    kmip_response_free(&refused);
    kmip_attributes_free(attributes);

    /* 3. Without the rule, requests go as the program wrote them. */
    status = kmip_client_set_request_hook(client, NULL, NULL, error);
    common_retire(client, key);
    printf("destroyed %s\n", key.text);
    common_free_id(key);
    return status;
}

int main(void)
{
    kmip_options options = common_options();
    /* Given where the client is made: every request of this client, and of
     * every client of a pool made with these options, passes through it. */
    options.request_hook = policy;
    options.request_hook_user = NULL;
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_connect(&options, &client, &error);
    if (status == KMIP_STATUS_OK) {
        status = example(client, &error);
    }
    kmip_client_free(client);
    return status == KMIP_STATUS_OK ? EXIT_SUCCESS : common_report(status, error);
}
