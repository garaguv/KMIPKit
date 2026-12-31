/*
 * Keep a policy in a folder and change it while the program runs: a store
 * reads it and puts each valid new version in force in its guards; an
 * invalid one is reported and the previous one stays. The program never
 * reads the policy itself. The first version is
 * docs/agility/samples/payments.yaml (or the file given as the first
 * argument), copied into a folder of the example's own. The server is
 * named as for every example (common.h).
 *
 *     make -C crates/kmipkit-agility-ffi/examples
 *     crates/kmipkit-agility-ffi/examples/store
 */

#include "agility_common.h"

/* [told] */
/* What the store does: a real program logs it. */
static void told(void *user, const kmip_agility_change *change)
{
    (void)user;
    if (change->kind == KMIP_AGILITY_CHANGE_APPLIED) {
        printf("the store put a new version of %s in force\n", change->policy);
    } else {
        printf("the store says of %s: %s\n", change->policy, change->message);
    }
}
/* [/told] */

/* Makes a key as the recipe "payments-dek" of the version in force says,
 * and removes it. */
static kmip_status make(kmip_client *client, const kmip_agility_guard *guard)
{
    char name[96];
    common_unique_name(name, sizeof name, "dek");
    kmip_agility_created key = {0};
    kmip_agility_error *refused = NULL;
    kmip_error *error = NULL;
    kmip_status status =
        kmip_agility_create_key(client, guard, "payments-dek", name, &key, &refused, &error);
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "error: %s\n", refused != NULL ? kmip_agility_error_message(refused)
                                                       : kmip_error_message(error));
        kmip_agility_error_free(refused);
        kmip_error_free(error);
        return status;
    }
    printf("made %s as the recipe payments-dek says\n", key.unique_identifier.text);
    common_retire(client, key.unique_identifier);
    kmip_agility_created_free(&key);
    return KMIP_STATUS_OK;
}

/* Reads the folder again and puts in force what changed: what a store
 * with options.every_ms does on a thread of its own. */
static void refresh(const kmip_agility_store *store)
{
    kmip_agility_changes *changes = NULL;
    if (kmip_agility_store_refresh(store, &changes, NULL) == KMIP_STATUS_OK) {
        kmip_agility_changes_free(changes); /* the listener told them */
    }
}

static int run(const char *folder, const char *first)
{
    /* [store] */
    /* 1. A store of the folder, and a guard that applies every policy in it. */
    kmip_agility_source *source = NULL;
    kmip_agility_store *store = NULL;
    kmip_agility_guard *guard = NULL;
    kmip_agility_error *problem = NULL;
    kmip_status status = kmip_agility_source_folder(folder, &source, &problem);
    if (status == KMIP_STATUS_OK) {
        /* The store takes the source. Options null: no thread of its own,
         * the program calls kmip_agility_store_refresh. */
        status = kmip_agility_store_new(source, NULL, &store, &problem);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_store_on_change(store, told, NULL, &problem);
    }
    if (status == KMIP_STATUS_OK) {
        /* The first guard reads every policy, and fails if one is invalid. */
        status = kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, &problem);
    }
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "error: %s\n", kmip_agility_error_message(problem));
        kmip_agility_error_free(problem);
        kmip_agility_store_free(store);
        return EXIT_FAILURE;
    }
    /* [/store] */

    kmip_options options = common_options();
    options.request_hook = kmip_agility_hook;
    options.request_hook_user = guard;
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    status = kmip_connect(&options, &client, &error);
    if (status == KMIP_STATUS_OK) {
        status = make(client, guard);
    }

    /* 2. A new version, which also refuses ChaCha20: in force at the next
     *    refresh, and the program has not changed. */
    char *stricter = agility_replaced(first, "[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
    if (status == KMIP_STATUS_OK && !agility_write(folder, "payments.yaml", stricter)) {
        status = KMIP_STATUS_INTERNAL;
    }
    if (status == KMIP_STATUS_OK) {
        refresh(store);
        kmip_attributes *attributes = kmip_attributes_new();
        kmip_create_request chacha = KMIP_CREATE_REQUEST_INIT;
        status = kmip_create_request_set_symmetric_key(
            &chacha, attributes, KMIP_CRYPTOGRAPHIC_ALGORITHM_CHACHA20, 256, KMIP_KEY_PURPOSE_ENCRYPT, &error);
        kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
        if (status == KMIP_STATUS_OK) {
            status = kmip_create(client, &chacha, &created, &error);
        }
        if (status == KMIP_STATUS_REFUSED) {
            printf("refused, as the new version says: %s\n", kmip_error_message(error));
            kmip_error_free(error);
            error = NULL;
            status = KMIP_STATUS_OK;
        } else if (status == KMIP_STATUS_OK) {
            fprintf(stderr, "the new version did not refuse ChaCha20\n");
            common_retire(client, created.unique_identifier);
            status = KMIP_STATUS_INTERNAL;
        }
        kmip_response_free(&created);
        kmip_attributes_free(attributes);
    }

    /* 3. A version with a mistake: reported, and the previous one stays. */
    char *mistaken = agility_replaced(first, "[DES, 3DES, RC4]", "[DES, 3DES, Rc4]");
    if (status == KMIP_STATUS_OK && !agility_write(folder, "payments.yaml", mistaken)) {
        status = KMIP_STATUS_INTERNAL;
    }
    if (status == KMIP_STATUS_OK) {
        refresh(store);
        status = make(client, guard);
    }
    free(stricter);
    free(mistaken);

    int outcome = EXIT_SUCCESS;
    if (status != KMIP_STATUS_OK) {
        outcome = error != NULL ? common_report(status, error) : EXIT_FAILURE;
    }
    kmip_client_free(client);
    kmip_agility_guard_free(guard);
    kmip_agility_store_free(store);
    return outcome;
}

int main(int argc, char **argv)
{
    char *first = agility_read(argc > 1 ? argv[1] : AGILITY_SAMPLE);
    if (first == NULL) {
        fprintf(stderr, "error: the sample policy cannot be read: run from the repository\n");
        return EXIT_FAILURE;
    }
    /* The folder the policies are kept in; a real program is given one. */
    char folder[96];
    common_unique_name(folder, sizeof folder, "policies");
    char path[160];
    snprintf(path, sizeof path, "%s/payments.yaml", folder);
    if (portable_mkdir(folder) != 0) {
        fprintf(stderr, "error: the folder %s cannot be made: is it of another run?\n", folder);
        free(first);
        return EXIT_FAILURE;
    }
    int outcome = EXIT_FAILURE;
    if (agility_write(folder, "payments.yaml", first)) {
        outcome = run(folder, first);
    }

    remove(path);
    portable_rmdir(folder);
    free(first);
    return outcome;
}
