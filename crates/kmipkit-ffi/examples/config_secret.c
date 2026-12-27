/*
 * A setting of a program that comes from the KMS: the configuration has the
 * name of the secret, and if it cannot be read the program does not start. The
 * function to copy is in config_secret.h; the rest registers a secret to read,
 * and destroys it at the end.
 *
 *   ./config_secret
 *
 * common.h says which variables name the server.
 */

#include "common.h"

#include "config_secret.h"

/* Registers a password called `name`; `id` is for the caller to free. */
static kmip_status register_password(kmip_client *client, const char *name, kmip_id *id,
                                     kmip_error **error)
{
    static const char password[] = "correct horse";
    kmip_item *block = kmip_item_key_block(KMIP_KEY_FORMAT_TYPE_OPAQUE, (const uint8_t *)password,
                                           sizeof password - 1, 0, 0);
    kmip_item *object = kmip_item_secret_data(KMIP_SECRET_DATA_TYPE_PASSWORD, block);
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_name(attributes, name, 0);
    kmip_register_request request = KMIP_REGISTER_REQUEST_INIT;
    kmip_status status = kmip_register_request_set_object(&request, attributes, object, error);
    kmip_register_response registered = KMIP_REGISTER_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_register(client, &request, &registered, error);
    }
    if (status == KMIP_STATUS_OK) {
        *id = common_copy_id(registered.unique_identifier);
    }
    kmip_response_free(&registered);
    kmip_attributes_free(attributes);
    kmip_item_free(object);
    return status;
}

static kmip_status example(kmip_client *client, kmip_error **error)
{
    char name[96], reference[160], why[256];
    common_unique_name(name, sizeof name, "database-password");
    kmip_id id = {0};
    kmip_status status = register_password(client, name, &id, error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }

    snprintf(reference, sizeof reference, "name=%s", name);
    char *password = config_secret(client, reference, why, sizeof why);
    bool read = password != NULL;
    if (read) {
        printf("a password of %zu characters\n", strlen(password));
    } else {
        fprintf(stderr, "%s\n", why);
    }
    config_secret_free(password);

    snprintf(reference, sizeof reference, "name=%s-of-another-program", name);
    char *other = config_secret(client, reference, why, sizeof why);
    if (other == NULL) {
        printf("without the secret, the program would not start\n");
    }
    read = read && other == NULL;
    config_secret_free(other);
    common_retire(client, id);
    common_free_id(id);
    return read ? KMIP_STATUS_OK : KMIP_STATUS_INVALID_RESPONSE;
}

int main(void)
{
    return common_run(example);
}
