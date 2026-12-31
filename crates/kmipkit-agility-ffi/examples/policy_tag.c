/*
 * Which policies each key was made under: the guard writes them in the key
 * (Application Specific Information, namespace "kmipkit-agility"), the
 * program reads them back, and a Locate by the same text finds every key
 * made under the same versions. The policy is
 * docs/agility/samples/payments.yaml. The server is named as for every
 * example (common.h).
 *
 *     make -C crates/kmipkit-agility-ffi/examples
 *     crates/kmipkit-agility-ffi/examples/policy_tag
 */

#include "agility_common.h"

/* [read] */
/* The mark of the key `id`, as the server keeps it, for the caller to free
 * with kmip_string_free; null if it has none. */
static kmip_status read_mark(kmip_client *client, kmip_id id, char **mark, kmip_error **error)
{
    kmip_item *wanted = kmip_item_attribute_reference(KMIP_TAG_APPLICATION_SPECIFIC_INFORMATION);
    const kmip_item *const references[] = {wanted};
    kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    request.unique_identifier = id;
    request.attribute_references.items = references;
    request.attribute_references.count = 1;
    kmip_get_attributes_response read = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    kmip_status status = kmip_get_attributes(client, &request, &read, error);
    /* A key may have several, each of a namespace: the guard's is one. */
    for (size_t index = 0; *mark == NULL && index < kmip_attributes_count(read.attributes); index++) {
        const kmip_item *attribute = kmip_attributes_at(read.attributes, index);
        if (kmip_item_tag(attribute) != KMIP_TAG_APPLICATION_SPECIFIC_INFORMATION) {
            continue;
        }
        char *space = kmip_item_copy_text(kmip_item_child(attribute, KMIP_TAG_APPLICATION_NAMESPACE));
        if (space != NULL && strcmp(space, KMIP_AGILITY_TAG_NAMESPACE) == 0) {
            *mark = kmip_item_copy_text(kmip_item_child(attribute, KMIP_TAG_APPLICATION_DATA));
        }
        kmip_string_free(space);
    }
    kmip_response_free(&read);
    kmip_item_free(wanted);
    return status;
}
/* [/read] */

/* [locate] */
/* Every key made under the same versions, by recipe: those with the same
 * mark. */
static kmip_status find(kmip_client *client, const char *mark, kmip_id id, kmip_error **error)
{
    kmip_item *information = kmip_item_structure(KMIP_TAG_APPLICATION_SPECIFIC_INFORMATION);
    bool built = kmip_item_add(information, kmip_item_text(KMIP_TAG_APPLICATION_NAMESPACE,
                                                           KMIP_AGILITY_TAG_NAMESPACE));
    built &= kmip_item_add(information, kmip_item_text(KMIP_TAG_APPLICATION_DATA, mark));
    kmip_attributes *attributes = kmip_attributes_new();
    built &= kmip_attributes_add_item(attributes, information);
    kmip_locate_request request = KMIP_LOCATE_REQUEST_INIT;
    request.attributes = attributes;
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    /* Without the whole mark, it would find other keys, or every object. */
    kmip_status status =
        built ? kmip_locate(client, &request, &found, error) : KMIP_STATUS_INVALID_ARGUMENT;
    if (status == KMIP_STATUS_OK) {
        bool among = false;
        for (size_t index = 0; index < found.unique_identifiers.count; index++) {
            const char *one = found.unique_identifiers.items[index].text;
            among = among || (one != NULL && strcmp(one, id.text) == 0);
        }
        printf("a Locate by it finds %zu key(s), %s among them: %s\n", found.unique_identifiers.count,
               id.text, among ? "true" : "false");
    }
    kmip_response_free(&found);
    kmip_attributes_free(attributes);
    return status;
}
/* [/locate] */

static int example(kmip_client *client, const kmip_agility_guard *guard)
{
    char name[96];
    common_unique_name(name, sizeof name, "dek");
    kmip_agility_created key = {0};
    kmip_agility_error *problem = NULL;
    kmip_error *error = NULL;
    kmip_status status =
        kmip_agility_create_key(client, guard, "payments-dek", name, &key, &problem, &error);
    if (problem != NULL) {
        return agility_failed(problem);
    }
    char *mark = NULL;
    if (status == KMIP_STATUS_OK) {
        status = read_mark(client, key.unique_identifier, &mark, &error);
    }
    int outcome = EXIT_SUCCESS;
    if (status == KMIP_STATUS_OK && mark == NULL) {
        fprintf(stderr, "error: the key has no mark\n");
        outcome = EXIT_FAILURE;
    } else if (status == KMIP_STATUS_OK) {
        printf("%s was made under %s\n", key.unique_identifier.text, mark);
        status = find(client, mark, key.unique_identifier, &error);
    }
    if (status != KMIP_STATUS_OK) {
        outcome = common_report(status, error);
    }
    kmip_string_free(mark);
    common_retire(client, key.unique_identifier);
    kmip_agility_created_free(&key);
    return outcome;
}

int main(void)
{
    kmip_agility_policy *policy = NULL;
    kmip_agility_error *problem = NULL;
    if (kmip_agility_policy_from_file(AGILITY_SAMPLE, &policy, &problem) != KMIP_STATUS_OK) {
        return agility_failed(problem);
    }
    printf("policy \"%s\", version %s, serial %llu\n", kmip_agility_policy_name(policy),
           kmip_agility_policy_version(policy), (unsigned long long)kmip_agility_policy_serial(policy));
    kmip_agility_guard *guard = NULL;
    kmip_status made = kmip_agility_guard_new(policy, KMIP_AGILITY_MODE_ENFORCE, &guard, &problem);
    kmip_agility_policy_free(policy); /* the guard has its own copy */
    if (made != KMIP_STATUS_OK) {
        return agility_failed(problem);
    }
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    kmip_status status = agility_connect(guard, &client, &error);
    if (status == KMIP_STATUS_OK) {
        /* An attribute the library cannot read, which a server may send with
         * the one asked for, is kept apart: it does not hide the mark. */
        kmip_settings settings = KMIP_SETTINGS_INIT;
        settings.unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP;
        status = kmip_client_set_settings(client, &settings, &error);
    }
    int outcome = status == KMIP_STATUS_OK ? example(client, guard) : common_report(status, error);
    kmip_client_free(client);
    kmip_agility_guard_free(guard);
    return outcome;
}
