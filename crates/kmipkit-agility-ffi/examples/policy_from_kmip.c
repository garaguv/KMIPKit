/*
 * Keep a policy on a KMIP server, as an Opaque Object found by its name,
 * and replace it: the store reads it from there, and puts the new object in
 * force at its next refresh. The program never reads the policy itself. The
 * policy is docs/agility/samples/payments.yaml, with another name. The
 * server is named as for every example (common.h), and keeps the keys too;
 * it needs a client certificate (KMIP_CERT, KMIP_KEY).
 *
 *     make -C crates/kmipkit-agility-ffi/examples
 *     crates/kmipkit-agility-ffi/examples/policy_from_kmip
 */

#include "agility_common.h"

/* The Opaque Data Type the policies are kept with: the specification
 * defines none, so one of the extension range. */
#define POLICY_DATA_TYPE 0x80000001u

/* [publish] */
/* Keeps `text` on the server as an Opaque Object named `name`; `id`
 * receives its identifier, for the caller to free with common_free_id(). */
static kmip_status publish(kmip_client *admin, const char *name, const char *text, kmip_id *id,
                           kmip_error **error)
{
    kmip_item *object = kmip_item_structure(KMIP_TAG_OPAQUE_OBJECT);
    kmip_item_add(object, kmip_item_enumeration(KMIP_TAG_OPAQUE_DATA_TYPE, POLICY_DATA_TYPE));
    kmip_item_add(object,
                  kmip_item_bytes(KMIP_TAG_OPAQUE_DATA_VALUE, (const uint8_t *)text, strlen(text)));
    kmip_attributes *attributes = kmip_attributes_new();
    bool named = kmip_attributes_add_name(attributes, name, 0);
    kmip_register_request request = KMIP_REGISTER_REQUEST_INIT;
    kmip_register_response registered = KMIP_REGISTER_RESPONSE_INIT;
    /* Without its name, nobody would find the policy again, nor remove it. */
    kmip_status status = named
                             ? kmip_register_request_set_object(&request, attributes, object, error)
                             : KMIP_STATUS_INVALID_ARGUMENT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_register(admin, &request, &registered, error);
    }
    if (status == KMIP_STATUS_OK) {
        *id = common_copy_id(registered.unique_identifier);
    }
    kmip_response_free(&registered);
    kmip_attributes_free(attributes);
    kmip_item_free(object);
    return status;
}

/* Removes the object `*id`, once its Get Attributes says it is named
 * `name`: never an object of someone else's. One without text is accepted,
 * and left there. */
static void retire_policy(kmip_client *admin, kmip_id *id, const char *name)
{
    if (id->text == NULL) {
        return;
    }
    kmip_item *wanted = kmip_item_attribute_reference(KMIP_TAG_NAME);
    const kmip_item *const references[] = {wanted};
    kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    request.unique_identifier = *id;
    request.attribute_references.items = references;
    request.attribute_references.count = 1;
    kmip_get_attributes_response read = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    kmip_error *error = NULL;
    if (kmip_get_attributes(admin, &request, &read, &error) != KMIP_STATUS_OK) {
        fprintf(stderr, "could not read the name of %s: %s\n", id->text, kmip_error_message(error));
    } else {
        char *named = kmip_attributes_copy_name(read.attributes);
        if (named != NULL && strcmp(named, name) == 0) {
            common_retire(admin, *id);
        } else {
            fprintf(stderr, "%s is not named \"%s\": left as it is\n", id->text, name);
        }
        kmip_string_free(named);
    }
    kmip_error_free(error);
    kmip_response_free(&read);
    kmip_item_free(wanted);
    common_free_id(*id);
    *id = (kmip_id){0};
}
/* [/publish] */

/* [store] */
/* A store that reads the policy `name` from the server, with a connection
 * of its own; and a guard of it. Without every_ms, the program says when to
 * refresh. */
static kmip_status open_store(const char *name, kmip_agility_store **store,
                              kmip_agility_guard **guard, kmip_agility_error **problem)
{
    const kmip_options server = common_options();
    kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
    connection.host = server.host;
    connection.port = server.port;
    connection.ca_file = server.ca_file;
    connection.certificate_file = server.certificate_file;
    connection.key_file = server.key_file;
    connection.profile_product = server.profile_product;
    connection.profile_version = server.profile_version;
    kmip_agility_source *source = NULL;
    kmip_status status = kmip_agility_source_kmip(&connection, &name, 1, &source, problem);
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_store_new(source, NULL, store, problem);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_store_guard(*store, KMIP_AGILITY_MODE_ENFORCE, guard, problem);
    }
    return status;
}
/* [/store] */

/* A key by recipe, removed at once. */
static int make(kmip_client *client, const kmip_agility_guard *guard)
{
    char name[96];
    common_unique_name(name, sizeof name, "dek");
    kmip_agility_created key = {0};
    kmip_agility_error *problem = NULL;
    kmip_error *error = NULL;
    kmip_status status =
        kmip_agility_create_key(client, guard, "payments-dek", name, &key, &problem, &error);
    if (status != KMIP_STATUS_OK) {
        return problem != NULL ? agility_failed(problem) : common_report(status, error);
    }
    printf("made %s as the recipe payments-dek says\n", key.unique_identifier.text);
    common_retire(client, key.unique_identifier);
    kmip_agility_created_free(&key);
    return EXIT_SUCCESS;
}

/* Asks for a ChaCha20 key, which the new version refuses. */
static int refused(kmip_client *client)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request chacha = KMIP_CREATE_REQUEST_INIT;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    kmip_error *error = NULL;
    kmip_status status = kmip_create_request_set_symmetric_key(
        &chacha, attributes, KMIP_CRYPTOGRAPHIC_ALGORITHM_CHACHA20, 256, KMIP_KEY_PURPOSE_ENCRYPT, &error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_create(client, &chacha, &created, &error);
    }
    int outcome = EXIT_SUCCESS;
    if (status == KMIP_STATUS_REFUSED) {
        printf("refused, as the new version says: %s\n", kmip_error_message(error));
        kmip_error_free(error);
    } else if (status == KMIP_STATUS_OK) {
        fprintf(stderr, "error: the new version did not refuse ChaCha20\n");
        common_retire(client, created.unique_identifier);
        outcome = EXIT_FAILURE;
    } else {
        outcome = common_report(status, error);
    }
    kmip_response_free(&created);
    kmip_attributes_free(attributes);
    return outcome;
}

/* `id` is the object of the policy on the server, which the caller removes. */
static int example(kmip_client *admin, const char *name, const char *first, const char *second,
                   kmip_id *id)
{
    kmip_error *error = NULL;
    kmip_status status = publish(admin, name, first, id, &error);
    if (status != KMIP_STATUS_OK) {
        return common_report(status, error);
    }
    kmip_agility_store *store = NULL;
    kmip_agility_guard *guard = NULL;
    kmip_agility_error *problem = NULL;
    kmip_client *client = NULL;
    int outcome = EXIT_FAILURE;
    if (open_store(name, &store, &guard, &problem) != KMIP_STATUS_OK) {
        agility_failed(problem);
        goto done;
    }
    printf("the store read the policy from the object %s\n", id->text);
    status = agility_connect(guard, &client, &error);
    if (status != KMIP_STATUS_OK) {
        common_report(status, error);
        goto done;
    }
    if (make(client, guard) != EXIT_SUCCESS) {
        goto done;
    }

    /* [replace] */
    /* The new version, which also refuses ChaCha20. Names are unique on a
     * server, so the old object is removed first, then the new one added. A
     * refresh in between finds no policy, and keeps the version in force (or
     * refuses, with KMIP_AGILITY_UNAVAILABLE_REFUSE) until the next. */
    retire_policy(admin, id, name);
    status = publish(admin, name, second, id, &error);
    if (status != KMIP_STATUS_OK) {
        common_report(status, error);
        goto done;
    }
    kmip_agility_changes *changes = NULL;
    if (kmip_agility_store_refresh(store, &changes, &problem) != KMIP_STATUS_OK) {
        agility_failed(problem);
        goto done;
    }
    for (size_t index = 0; index < kmip_agility_changes_count(changes); index++) {
        printf("the store says of the policy: %s\n",
               agility_change_name(kmip_agility_changes_at(changes, index)->kind));
    }
    kmip_agility_changes_free(changes);
    outcome = refused(client);
    /* [/replace] */

done:
    kmip_client_free(client);
    kmip_agility_guard_free(guard);
    kmip_agility_store_free(store);
    return outcome;
}

int main(void)
{
    /* The policy's name is the object's: unique to this run here. */
    char name[96];
    common_unique_name(name, sizeof name, "policy");
    char named[128];
    snprintf(named, sizeof named, "name: %s", name);
    char *sample = agility_read(AGILITY_SAMPLE);
    char *first = agility_replaced(sample, "name: payments", named);
    char *second = agility_replaced(first, "[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
    free(sample);
    if (second == NULL) {
        fprintf(stderr, "error: the sample policy cannot be read: run from the repository\n");
        free(first);
        return EXIT_FAILURE;
    }

    /* The client that keeps the policies on the server: in a real
     * deployment, whoever administers them. An attribute it cannot read is
     * kept as it came, so that the Name of an object can be checked on any
     * server before it is removed. */
    kmip_options options = common_options();
    options.unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP;
    kmip_client *admin = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_connect(&options, &admin, &error);
    int outcome = EXIT_FAILURE;
    if (status == KMIP_STATUS_OK) {
        kmip_id id = {0};
        outcome = example(admin, name, first, second, &id);
        retire_policy(admin, &id, name);
    } else {
        common_report(status, error);
    }
    kmip_client_free(admin);
    free(first);
    free(second);
    return outcome;
}
