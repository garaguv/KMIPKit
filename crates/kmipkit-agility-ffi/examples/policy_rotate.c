/*
 * A key asked for by its name, rotated, and the inventory: the program
 * keeps the identifier of the key with what it encrypts, so what was
 * encrypted before the rotation is still read. It destroys at the end only
 * the two keys it made. The server is named as for every example
 * (common.h).
 *
 *     make -C crates/kmipkit-agility-ffi/examples
 *     crates/kmipkit-agility-ffi/examples/policy_rotate
 */

#include "common.h"

#include "kmipkit_agility.h"

static const char *ORDERS =
    "format: 1\n"
    "name: orders\n"
    "recipes:\n"
    "  orders-dek:\n"
    "    object_type: Symmetric Key\n"
    "    rotate_every: 90 days\n"
    "    attributes:\n"
    "      Cryptographic Algorithm: AES\n"
    "      Cryptographic Length: 256\n"
    "      Cryptographic Usage Mask: [Encrypt, Decrypt]\n"
    "rules:\n"
    "  - rule: aes-only\n"
    "    operations: [Create]\n"
    "    object_types: [Symmetric Key]\n"
    "    field: Cryptographic Algorithm\n"
    "    allow: AES\n";

/* A text with what a server wrote in it: only what a terminal prints as it is. */
static void print_escaped(const char *text)
{
    for (; *text != '\0'; text++) {
        const unsigned char byte = (unsigned char)*text;
        if (byte < 0x20 || byte > 0x7e) {
            printf("\\x%02x", byte);
        } else {
            putchar(byte);
        }
    }
    putchar('\n');
}

/* Whether the key `id` is in the inventory. */
static bool listed(const char *inventory, const char *id)
{
    char field[512];
    snprintf(field, sizeof field, "\"unique_identifier\":\"%s\"", id);
    return strstr(inventory, field) != NULL;
}

/* Whether the old key still decrypts what it encrypted. */
static kmip_status read_old(kmip_client *client, kmip_id key, const kmip_item *gcm,
                            const kmip_encrypt_response *encrypted, const char *order,
                            kmip_error **error)
{
    kmip_decrypt_request decrypt = KMIP_DECRYPT_REQUEST_INIT;
    decrypt.unique_identifier = key;
    decrypt.cryptographic_parameters = gcm;
    decrypt.data.data = encrypted->data.data;
    decrypt.data.len = encrypted->data.len;
    decrypt.iv_counter_nonce = encrypted->iv_counter_nonce;
    decrypt.authenticated_encryption_tag = encrypted->authenticated_encryption_tag;
    kmip_decrypt_response decrypted = KMIP_DECRYPT_RESPONSE_INIT;
    kmip_status status = kmip_decrypt(client, &decrypt, &decrypted, error);
    if (status == KMIP_STATUS_OK) {
        const bool same = decrypted.data.len == strlen(order) &&
                          memcmp(decrypted.data.data, order, decrypted.data.len) == 0;
        printf("the old order is read: %s\n", same ? "yes" : "no");
    }
    kmip_response_free(&decrypted);
    return status;
}

/* `rotated` receives the new key, which main destroys. */
static kmip_status example(kmip_client *client, const kmip_agility_guard *guard, const char *name,
                           kmip_agility_step *rotated, kmip_agility_error **refused,
                           kmip_error **error)
{
    /* The key in use, by its name. What is kept is the identifier of the
     * key with the data, not the name: the name will lead to another key. */
    kmip_agility_step old = KMIP_AGILITY_STEP_INIT;
    kmip_status status = kmip_agility_key(client, guard, name, &old, refused, error);
    const char *order = "order 1: 3 pens";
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
    kmip_encrypt_response encrypted = KMIP_ENCRYPT_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
        encrypt.unique_identifier = old.unique_identifier;
        encrypt.cryptographic_parameters = gcm_random;
        encrypt.data.data = (const uint8_t *)order;
        encrypt.data.len = strlen(order);
        status = kmip_encrypt(client, &encrypt, &encrypted, error);
    }

    /* [rotate] */
    /* Just made, it is not due: nothing happens. */
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_rotate_if_due(client, guard, "orders-dek", name, NULL, rotated,
                                            refused, error);
    }
    if (status == KMIP_STATUS_OK) {
        const bool due = rotated->unique_identifier.text != NULL;
        printf("rotated because it was due: %s\n", due ? "yes" : "no");
        /* New material now, whatever its age. */
        if (!due) {
            status = kmip_agility_rotate(client, guard, "orders-dek", name, NULL, rotated,
                                         refused, error);
        }
    }
    if (status == KMIP_STATUS_OK) {
        /* The new key was made all the same: whether the program can go on
         * with it depends on the kind of each problem, a bit. */
        printf("rotated, with problems: %s\n", rotated->problems != 0 ? "yes" : "no");
        if ((rotated->problems & KMIP_AGILITY_PROBLEM_NOT_ACTIVE) != 0) {
            printf("the program has to activate the new key\n");
        }
        printf("the states of both keys, and the problems in words: ");
        print_escaped(rotated->json);
    }
    /* [/rotate] */
    kmip_agility_step in_use = KMIP_AGILITY_STEP_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_key(client, guard, name, &in_use, refused, error);
    }
    if (status == KMIP_STATUS_OK) {
        printf("the name leads to the new key: %s\n",
               strcmp(in_use.unique_identifier.text, rotated->unique_identifier.text) == 0
                   ? "yes"
                   : "no");
        /* With the identifier kept, what the old key encrypted is still read. */
        status = read_old(client, old.unique_identifier, gcm, &encrypted, order, error);
    }

    /* [inventory] */
    /* Every key this client can see: a program reads it with a JSON
     * library. */
    char *inventory = NULL;
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_inventory(client, guard, NULL, &inventory, refused, error);
    }
    if (status == KMIP_STATUS_OK) {
        printf("every page was read: %s\n",
               strstr(inventory, "\"complete\":true") != NULL ? "yes" : "no");
        printf("both keys are in the inventory: %s\n",
               listed(inventory, old.unique_identifier.text) &&
                       listed(inventory, in_use.unique_identifier.text)
                   ? "yes"
                   : "no");
        /* The same inventory as a CycloneDX CBOM, for tools that read one. */
        char *cbom = NULL;
        status = kmip_agility_inventory_export(inventory, KMIP_AGILITY_EXPORT_CBOM, &cbom,
                                               refused);
        if (status == KMIP_STATUS_OK) {
            printf("the CBOM is CycloneDX 1.6: %s\n",
                   strstr(cbom, "\"specVersion\": \"1.6\"") != NULL ? "yes" : "no");
        }
        kmip_agility_string_free(cbom);
    }
    kmip_agility_string_free(inventory);
    /* [/inventory] */
    kmip_agility_step_free(&in_use);
    kmip_agility_step_free(&old);
    kmip_response_free(&encrypted);
    kmip_item_free(gcm);
    kmip_item_free(gcm_random);
    return status;
}

int main(void)
{
    kmip_agility_policy *policy = NULL;
    kmip_agility_guard *guard = NULL;
    kmip_agility_error *refused = NULL;
    kmip_status status = kmip_agility_policy_from_yaml(ORDERS, &policy, &refused);
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_guard_new(policy, KMIP_AGILITY_MODE_ENFORCE, &guard, &refused);
    }
    kmip_agility_policy_free(policy); /* the guard has its own copy */

    kmip_options options = common_options();
    options.request_hook = kmip_agility_hook;
    options.request_hook_user = guard;
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    if (status == KMIP_STATUS_OK) {
        status = kmip_connect(&options, &client, &error);
    }
    char name[96];
    common_unique_name(name, sizeof name, "orders");
    kmip_agility_created made = {0};
    kmip_agility_step rotated = KMIP_AGILITY_STEP_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_create_key(client, guard, "orders-dek", name, &made, &refused, &error);
    }
    /* A key is made Pre-Active: the program activates it, once. */
    if (status == KMIP_STATUS_OK) {
        status = common_activate(client, made.unique_identifier, &error);
    }
    if (status == KMIP_STATUS_OK) {
        status = example(client, guard, name, &rotated, &refused, &error);
    }
    common_retire(client, rotated.unique_identifier);
    common_retire(client, made.unique_identifier);
    kmip_agility_step_free(&rotated);
    kmip_agility_created_free(&made);
    kmip_client_free(client);
    kmip_agility_guard_free(guard);
    if (refused != NULL) {
        fprintf(stderr, "error: %s\n", kmip_agility_error_message(refused));
        kmip_agility_error_free(refused);
        return EXIT_FAILURE;
    }
    return status == KMIP_STATUS_OK ? EXIT_SUCCESS : common_report(status, error);
}
