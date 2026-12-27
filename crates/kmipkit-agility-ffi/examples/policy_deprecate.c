/*
 * Deprecating a policy, and restoring it: whoever administers the central
 * server writes a new version that says `deprecated: true`
 * (kmip_agility_deprecate, or `kmipkit-agility-server deprecate`); the
 * program stops applying it, its recipes are gone, and the server's status
 * says where the program stands. Nothing is deleted: kmip_agility_restore
 * brings it back as it was.
 *
 * The argument is a folder that does not exist yet: the example makes it,
 * writes the policy in it, and leaves it, as the server does with its state
 * (.state).
 *
 *     make -C crates/kmipkit-agility-ffi/examples
 *     crates/kmipkit-agility-ffi/examples/policy_deprecate deprecate
 *
 * The variables are those of central.c: those of every example, and
 * CENTRAL_CERT and CENTRAL_KEY, the central server's certificate for
 * localhost and its key, signed by the authority of KMIP_CA.
 */

#include "agility_common.h"

/* Waits for the store to tell a change of `kind`. */
static bool expect(struct agility_service *service, uint32_t kind)
{
    struct agility_told_change change;
    if (!agility_next_change(&service->told, &change)) {
        return false;
    }
    printf("the store: \"%s\" %s\n", change.policy, agility_change_name(change.kind));
    if (change.kind != kind) {
        fprintf(stderr, "error: expected %s: %s\n", agility_change_name(kind), change.message);
        return false;
    }
    return true;
}

/* A key as the recipe says, removed at once; `said` follows its identifier.
 * If the guard refuses before anything is sent, `refused` says why. */
static bool make(kmip_client *client, const kmip_agility_guard *guard, const char *said,
                 kmip_agility_error **refused)
{
    char name[96];
    common_unique_name(name, sizeof name, "dek");
    kmip_agility_created key = {0};
    kmip_error *error = NULL;
    kmip_status status =
        kmip_agility_create_key(client, guard, "payments-dek", name, &key, refused, &error);
    if (status != KMIP_STATUS_OK) {
        if (*refused == NULL) {
            common_report(status, error);
        }
        return false;
    }
    printf("made %s %s\n", key.unique_identifier.text, said);
    common_retire(client, key.unique_identifier.text);
    kmip_agility_created_free(&key);
    return true;
}

static bool run(struct agility_service *service, kmip_client *client, const char *folder)
{
    kmip_agility_error *problem = NULL;
    if (!make(client, service->guard, "as the recipe payments-dek says", &problem)) {
        if (problem != NULL) {
            agility_failed(problem);
        }
        return false;
    }

    /* [deprecate] */
    /* Deprecated: a new version of the file, serial raised, with
     * deprecated: true; its rules and recipes stay in it. The file is not
     * signed, so no key to sign it again with. */
    char *written = NULL;
    if (kmip_agility_deprecate(folder, "payments", NULL, &written, &problem) != KMIP_STATUS_OK) {
        agility_failed(problem);
        return false;
    }
    printf("%s: deprecated\n", written);
    kmip_agility_string_free(written);
    if (!expect(service, KMIP_AGILITY_CHANGE_DEPRECATED)) {
        return false;
    }
    if (make(client, service->guard, "of a deprecated policy", &problem)) {
        fprintf(stderr, "error: a recipe of a deprecated policy was used\n");
        return false;
    }
    if (problem == NULL) {
        return false;
    }
    printf("refused: %s\n", kmip_agility_error_message(problem));
    kmip_agility_error_free(problem);
    problem = NULL;
    /* Where the program stands, once its answer is there. */
    portable_sleep(500);
    char *json = NULL;
    if (kmip_agility_central_status(service->central, &json, NULL) == KMIP_STATUS_OK) {
        printf("what the server knows:\n%s", json);
        kmip_agility_string_free(json);
    }

    /* Restored: the next version, as it was. */
    if (kmip_agility_restore(folder, "payments", NULL, NULL, &problem) != KMIP_STATUS_OK) {
        agility_failed(problem);
        return false;
    }
    if (!expect(service, KMIP_AGILITY_CHANGE_APPLIED)) {
        return false;
    }
    if (!make(client, service->guard, "again", &problem)) {
        if (problem != NULL) {
            agility_failed(problem);
        }
        return false;
    }
    /* [/deprecate] */
    return true;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s <a folder to make>\n", argv[0]);
        return 2;
    }
    const char *folder = argv[1];
    if (portable_mkdir(folder) != 0) {
        fprintf(stderr, "error: the folder %s cannot be made: is it there already?\n", folder);
        return EXIT_FAILURE;
    }
    char *payments = agility_read(AGILITY_SAMPLE);
    bool written = agility_write(folder, "payments.yaml", payments)
                   && agility_write(folder, "clients.yaml",
                                    "format: 1\nclients:\n  - cn: \"*\"\n    policies: [payments]\n");
    free(payments);
    if (!written) {
        fprintf(stderr, "error: the policy was not written: run from the repository\n");
        return EXIT_FAILURE;
    }
    struct agility_service service;
    bool good = agility_service_start(&service, folder);
    if (good) {
        kmip_client *client = NULL;
        kmip_error *error = NULL;
        kmip_status status = agility_connect(service.guard, &client, &error);
        if (status == KMIP_STATUS_OK) {
            good = run(&service, client, folder);
        } else {
            common_report(status, error);
            good = false;
        }
        kmip_client_free(client);
    }
    agility_service_stop(&service);
    return good ? EXIT_SUCCESS : EXIT_FAILURE;
}
