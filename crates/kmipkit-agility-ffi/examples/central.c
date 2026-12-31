/*
 * A central server of policies and a program that listens to it: the
 * server reads the policies from its folder and pushes each new version to
 * the program, which puts it in force; the keys are still made on the KMS,
 * as the policy says.
 *
 * The folder is the first argument: the server's own, with the policy
 * payments.yaml and its clients.yaml. The example writes a new version of
 * the policy in it. For instance:
 *
 *     mkdir central && cp docs/agility/samples/payments.yaml central/
 *     printf 'format: 1\nclients:\n  - cn: "*"\n    policies: [payments]\n' > central/clients.yaml
 *     crates/kmipkit-agility-ffi/examples/central central
 *
 * Besides the variables of every example (KMIP_HOST, KMIP_CA, KMIP_CERT,
 * KMIP_KEY...), for the KMS: CENTRAL_CERT and CENTRAL_KEY, the central
 * server's certificate for localhost and its key, signed by the authority
 * of KMIP_CA, which also signed the program's certificate (KMIP_CERT).
 */

#include "agility_common.h"

/* The KMS, through the policies: a key by recipe, then ChaCha20 once the
 * new version is in force. */
static kmip_status use(kmip_client *client, const kmip_agility_guard *guard,
                       const kmip_agility_central *central, const kmip_agility_store *store,
                       const char *folder, kmip_error **error)
{
    char path[4096];
    snprintf(path, sizeof path, "%s/payments.yaml", folder);
    char name[96];
    common_unique_name(name, sizeof name, "dek");
    kmip_agility_created key = {0};
    kmip_agility_error *refused = NULL;
    kmip_status status =
        kmip_agility_create_key(client, guard, "payments-dek", name, &key, &refused, error);
    if (refused != NULL) {
        fprintf(stderr, "error: %s\n", kmip_agility_error_message(refused));
        kmip_agility_error_free(refused);
        return status;
    }
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    printf("made %s as the recipe says\n", key.unique_identifier.text);
    common_retire(client, key.unique_identifier);
    kmip_agility_created_free(&key);

    /* [push] */
    /* 3. Whoever administers the policies writes a new version, which also
     *    refuses ChaCha20, in the server's folder. The server reads it
     *    within a second and pushes it; here it is asked to now. */
    char *first = agility_read(path);
    char *second = agility_replaced(first, "serial: 1", "serial: 2");
    char *next = agility_replaced(second, "[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
    bool written = agility_write(folder, "payments.yaml", next);
    free(first);
    free(second);
    free(next);
    if (!written) {
        fprintf(stderr, "error: the new version of %s was not written\n", path);
        return KMIP_STATUS_INTERNAL;
    }
    kmip_agility_strings *pushed = NULL;
    kmip_agility_error *problem = NULL;
    if (kmip_agility_central_refresh(central, &pushed, &problem) == KMIP_STATUS_OK) {
        printf("the server pushed %zu new version(s)\n", kmip_agility_strings_count(pushed));
        kmip_agility_strings_free(pushed);
        /* The program takes it as it arrives; a refresh makes sure it has. */
        kmip_agility_changes *changes = NULL;
        if (kmip_agility_store_refresh(store, &changes, &problem) == KMIP_STATUS_OK) {
            kmip_agility_changes_free(changes);
        }
    }
    if (problem != NULL) {
        fprintf(stderr, "error: %s\n", kmip_agility_error_message(problem));
        kmip_agility_error_free(problem);
        return KMIP_STATUS_INTERNAL;
    }
    /* [/push] */

    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request chacha = KMIP_CREATE_REQUEST_INIT;
    status = kmip_create_request_set_symmetric_key(
        &chacha, attributes, KMIP_CRYPTOGRAPHIC_ALGORITHM_CHACHA20, 256, KMIP_KEY_PURPOSE_ENCRYPT, error);
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_create(client, &chacha, &created, error);
    }
    if (status == KMIP_STATUS_REFUSED) {
        printf("refused, as the new version says: %s\n", kmip_error_message(*error));
        kmip_error_free(*error);
        *error = NULL;
        status = KMIP_STATUS_OK;
    } else if (status == KMIP_STATUS_OK) {
        fprintf(stderr, "the new version did not refuse ChaCha20\n");
        common_retire(client, created.unique_identifier);
        status = KMIP_STATUS_INTERNAL;
    }
    kmip_response_free(&created);
    kmip_attributes_free(attributes);
    return status;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: central <the server's folder>\n");
        return EXIT_FAILURE;
    }
    const char *folder = argv[1];

    /* [server] */
    /* 1. The central server: its certificate, the authority the programs'
     *    certificates are signed by, and its folder. Port 0 is any free port. */
    kmip_agility_central_options options = KMIP_AGILITY_CENTRAL_OPTIONS_INIT;
    options.folder = folder;
    options.certificate_file = agility_required("CENTRAL_CERT");
    options.key_file = agility_required("CENTRAL_KEY");
    options.ca_file = agility_required("KMIP_CA");
    options.address = "127.0.0.1:0";
    kmip_agility_central *central = NULL;
    kmip_agility_error *problem = NULL;
    if (kmip_agility_central_start(&options, &central, &problem) != KMIP_STATUS_OK) {
        fprintf(stderr, "error: %s\n", kmip_agility_error_message(problem));
        kmip_agility_error_free(problem);
        return EXIT_FAILURE;
    }
    printf("the central server listens on %s\n", kmip_agility_central_address(central));

    /* 2. The program: a store of the central server, which reads each
     *    policy from it and listens to what it pushes, on a connection of
     *    its own. */
    kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
    connection.host = "localhost";
    connection.port = kmip_agility_central_port(central);
    connection.ca_file = agility_required("KMIP_CA");
    connection.certificate_file = agility_required("KMIP_CERT");
    connection.key_file = agility_required("KMIP_KEY");
    kmip_agility_source *source = NULL;
    kmip_agility_store *store = NULL;
    kmip_agility_guard *guard = NULL;
    kmip_status status = kmip_agility_source_central(&connection, &source, &problem);
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_store_new(source, NULL, &store, &problem);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, &problem);
    }
    /* [/server] */
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "error: %s\n", kmip_agility_error_message(problem));
        kmip_agility_error_free(problem);
        kmip_agility_store_free(store);
        kmip_agility_central_free(central);
        return EXIT_FAILURE;
    }

    /* The client of the KMS, which the policies guard. */
    kmip_options kms = common_options();
    kms.request_hook = kmip_agility_hook;
    kms.request_hook_user = guard;
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    status = kmip_connect(&kms, &client, &error);
    if (status == KMIP_STATUS_OK) {
        status = use(client, guard, central, store, folder, &error);
    }
    int outcome = status == KMIP_STATUS_OK ? EXIT_SUCCESS : common_report(status, error);

    /* 4. What the server knows: each program, and the state of each policy
     *    there (status.json in its state folder says the same). */
    char *json = NULL;
    if (kmip_agility_central_status(central, &json, NULL) == KMIP_STATUS_OK) {
        printf("what the server knows:\n%s", json);
        kmip_agility_string_free(json);
    }

    kmip_client_free(client);
    kmip_agility_guard_free(guard);
    kmip_agility_store_free(store);
    kmip_agility_central_free(central);
    return outcome;
}
