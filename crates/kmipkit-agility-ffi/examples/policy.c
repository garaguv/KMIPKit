/*
 * Make keys as a policy kept outside the program says, and see the policy
 * refuse what it forbids. The policy is docs/agility/samples/payments.yaml
 * (or the file given as the first argument): the program asks for a
 * "payments-dek" and names no algorithm; a DES key is refused before the
 * request leaves. The server is named as for every example (common.h).
 *
 *     make -C crates/kmipkit-agility-ffi/examples
 *     crates/kmipkit-agility-ffi/examples/policy
 */

#include "common.h"

#include "kmipkit_agility.h"

/* [example] */
static int example(kmip_client *client, const kmip_agility_guard *guard)
{
    kmip_error *error = NULL;
    kmip_agility_error *refused = NULL;

    /* 1. A key made as the recipe "payments-dek" says: AES, 256 bits, to
     *    encrypt and decrypt. The program names no algorithm. */
    char name[96];
    common_unique_name(name, sizeof name, "dek");
    kmip_agility_created key = {0};
    kmip_status status =
        kmip_agility_create_key(client, guard, "payments-dek", name, &key, &refused, &error);
    if (status != KMIP_STATUS_OK) {
        if (refused != NULL) {
            fprintf(stderr, "error: %s\n", kmip_agility_error_message(refused));
            kmip_agility_error_free(refused);
            return EXIT_FAILURE;
        }
        return common_report(status, error);
    }
    printf("made %s as the recipe payments-dek says\n", key.unique_identifier.text);

    /* 2. A DES key: the rule "no-des" refuses it, and nothing is sent. */
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request legacy = KMIP_CREATE_REQUEST_INIT;
    status = kmip_create_request_set_symmetric_key(&legacy, attributes,
                                                   KMIP_CRYPTOGRAPHIC_ALGORITHM_DES, 64, KMIP_KEY_PURPOSE_ENCRYPT, &error);
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_create(client, &legacy, &created, &error);
    }
    int outcome = EXIT_SUCCESS;
    if (status == KMIP_STATUS_REFUSED) {
        printf("refused, as the policy says: %s\n", kmip_error_message(error));
    } else if (status == KMIP_STATUS_OK) {
        fprintf(stderr, "the policy did not refuse a DES key\n");
        common_retire(client, created.unique_identifier);
        outcome = EXIT_FAILURE;
    } else {
        common_print_error(status, error);
        outcome = EXIT_FAILURE;
    }
    kmip_error_free(error);
    kmip_response_free(&created);
    kmip_attributes_free(attributes);

    common_retire(client, key.unique_identifier);
    kmip_agility_created_free(&key);
    return outcome;
}
/* [/example] */

int main(int argc, char **argv)
{
    /* [guard] */
    const char *path = argc > 1 ? argv[1] : "docs/agility/samples/payments.yaml";
    kmip_agility_policy *policy = NULL;
    kmip_agility_error *problem = NULL;
    if (kmip_agility_policy_from_file(path, &policy, &problem) != KMIP_STATUS_OK) {
        fprintf(stderr, "error: %s\n", kmip_agility_error_message(problem));
        kmip_agility_error_free(problem);
        return EXIT_FAILURE;
    }
    kmip_agility_guard *guard = NULL;
    kmip_status made = kmip_agility_guard_new(policy, KMIP_AGILITY_MODE_ENFORCE, &guard, &problem);
    kmip_agility_policy_free(policy); /* the guard has its own copy */
    if (made != KMIP_STATUS_OK) {
        fprintf(stderr, "error: %s\n", kmip_agility_error_message(problem));
        kmip_agility_error_free(problem);
        return EXIT_FAILURE;
    }

    /* Every request of this client goes through the policy. */
    kmip_options options = common_options();
    options.request_hook = kmip_agility_hook;
    options.request_hook_user = guard;
    /* [/guard] */
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_connect(&options, &client, &error);
    int outcome = status == KMIP_STATUS_OK ? example(client, guard) : common_report(status, error);
    kmip_client_free(client);
    kmip_agility_guard_free(guard);
    return outcome;
}
