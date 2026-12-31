/*
 * Accept only policies signed by whoever administers them: a store given a
 * public key refuses a version that is not signed with its private key, or
 * that was changed after it was signed, or that is older than the one in
 * force, and keeps the previous one. The policy is
 * docs/agility/samples/payments.yaml, copied to a folder of the example's
 * own. The server is named as for every example (common.h).
 *
 * The two keys are PEM files, of any algorithm OpenSSL signs with:
 *
 *     openssl genpkey -algorithm ed25519 -out signing.pem
 *     openssl pkey -in signing.pem -pubout -out trusted.pem
 *     make -C crates/kmipkit-agility-ffi/examples
 *     crates/kmipkit-agility-ffi/examples/policy_signed signing.pem trusted.pem
 *
 * A real program has only the public key; whoever signs the policies has
 * the private one, and signs them elsewhere.
 */

#include "agility_common.h"

/* Signs `text` and writes it as the policy of the folder. */
static kmip_status publish(const kmip_agility_signing_key *signing, const char *folder,
                           const char *text)
{
    char *signed_text = NULL;
    kmip_status status = kmip_agility_signing_key_sign(signing, text, &signed_text, NULL);
    if (status == KMIP_STATUS_OK && !agility_write(folder, "payments.yaml", signed_text)) {
        status = KMIP_STATUS_INTERNAL;
    }
    kmip_agility_string_free(signed_text);
    return status;
}

/* Reads the folder again and says what the store did with what it found;
 * the kind of the last change, 0 if there was none. */
static uint32_t refresh(const kmip_agility_store *store, const char *said)
{
    uint32_t kind = 0;
    kmip_agility_changes *changes = NULL;
    if (kmip_agility_store_refresh(store, &changes, NULL) == KMIP_STATUS_OK) {
        for (size_t index = 0; index < kmip_agility_changes_count(changes); index++) {
            const kmip_agility_change *change = kmip_agility_changes_at(changes, index);
            kind = change->kind;
            if (kind == KMIP_AGILITY_CHANGE_APPLIED) {
                printf("the store put the new signed version in force\n");
            } else {
                printf("%s: %s\n", said, change->message);
            }
        }
        kmip_agility_changes_free(changes);
    }
    return kind;
}

/* Asks for an AES key of 128 bits: the status of the request. */
static kmip_status short_key(kmip_client *client, kmip_error **error)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    kmip_status status = kmip_create_request_set_symmetric_key(
        &request, attributes, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 128, KMIP_KEY_PURPOSE_ENCRYPT, error);
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_create(client, &request, &created, error);
    }
    if (status == KMIP_STATUS_OK) {
        common_retire(client, created.unique_identifier);
    }
    kmip_response_free(&created);
    kmip_attributes_free(attributes);
    return status;
}

static int run(const char *folder, const char *path, const char *first,
               const kmip_agility_signing_key *signing, const kmip_agility_trusted_key *trusted)
{
    /* [signed] */
    /* 1. The policy, signed: its last line is the signature. */
    kmip_status status = publish(signing, folder, first);

    /* 2. A store that takes only what the trusted key signed. */
    kmip_agility_source *source = NULL;
    kmip_agility_store *store = NULL;
    kmip_agility_guard *guard = NULL;
    kmip_agility_error *problem = NULL;
    kmip_agility_store_options how = KMIP_AGILITY_STORE_OPTIONS_INIT;
    how.signed_by = &trusted;
    how.signed_by_count = 1;
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_source_folder(folder, &source, &problem);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_store_new(source, &how, &store, &problem);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, &problem);
    }
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "error: %s\n",
                problem != NULL ? kmip_agility_error_message(problem) : "the policy cannot be signed or written");
        kmip_agility_error_free(problem);
        kmip_agility_store_free(store);
        return EXIT_FAILURE;
    }
    kmip_options options = common_options();
    options.request_hook = kmip_agility_hook;
    options.request_hook_user = guard;
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    status = kmip_connect(&options, &client, &error);
    if (status == KMIP_STATUS_OK) {
        char name[96];
        common_unique_name(name, sizeof name, "dek");
        kmip_agility_created key = {0};
        status = kmip_agility_create_key(client, guard, "payments-dek", name, &key, &problem, &error);
        if (status == KMIP_STATUS_OK) {
            printf("made %s as the signed recipe says\n", key.unique_identifier.text);
            common_retire(client, key.unique_identifier);
        }
        kmip_agility_created_free(&key);
    }

    /* 3. Someone changes the file without the private key, to let 128-bit
     *    AES keys in: refused, and the signed version stays. */
    char *signed_text = agility_read(path);
    char *weaker = agility_replaced(signed_text, "at_least: 256", "at_least: 128");
    if (status == KMIP_STATUS_OK && !agility_write(folder, "payments.yaml", weaker)) {
        status = KMIP_STATUS_INTERNAL;
    }
    if (status == KMIP_STATUS_OK
        && refresh(store, "the store says") != KMIP_AGILITY_CHANGE_INVALID) {
        fprintf(stderr, "an unsigned change was put in force\n");
        status = KMIP_STATUS_INTERNAL;
    }
    if (status == KMIP_STATUS_OK) {
        status = short_key(client, &error);
        if (status == KMIP_STATUS_REFUSED) {
            printf("AES-128 is still refused\n");
            kmip_error_free(error);
            error = NULL;
            status = KMIP_STATUS_OK;
        } else if (status == KMIP_STATUS_OK) {
            fprintf(stderr, "an unsigned change was put in force\n");
            status = KMIP_STATUS_INTERNAL;
        }
    }

    /* 4. A new version, with a higher serial, signed with the private key:
     *    put in force. A signed version is replaced only by a later one. */
    char *second = agility_replaced(first, "serial: 1", "serial: 2");
    char *following = agility_replaced(second, "[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
    if (status == KMIP_STATUS_OK) {
        status = publish(signing, folder, following);
    }
    if (status == KMIP_STATUS_OK) {
        refresh(store, "the store says of the new signed version");
    }

    /* 5. The first version again, as whoever took the folder over would
     *    put it back: its signature is good, its serial is not higher.
     *    Refused. */
    if (status == KMIP_STATUS_OK && !agility_write(folder, "payments.yaml", signed_text)) {
        status = KMIP_STATUS_INTERNAL;
    }
    if (status == KMIP_STATUS_OK) {
        refresh(store, "the store says of the older signed version");
    }
    /* [/signed] */
    free(signed_text);
    free(weaker);
    free(second);
    free(following);

    int outcome = EXIT_SUCCESS;
    if (status != KMIP_STATUS_OK) {
        if (problem != NULL) {
            fprintf(stderr, "error: %s\n", kmip_agility_error_message(problem));
        }
        outcome = error != NULL ? common_report(status, error) : EXIT_FAILURE;
    }
    kmip_agility_error_free(problem);
    kmip_client_free(client);
    kmip_agility_guard_free(guard);
    kmip_agility_store_free(store);
    return outcome;
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s <signing.pem> <trusted.pem>\n", argv[0]);
        return 2;
    }
    char *private_pem = agility_read(argv[1]);
    char *public_pem = agility_read(argv[2]);
    char *first = agility_read(AGILITY_SAMPLE);
    kmip_agility_signing_key *signing = NULL;
    kmip_agility_trusted_key *trusted = NULL;
    kmip_agility_error *problem = NULL;
    int outcome = EXIT_FAILURE;
    if (private_pem == NULL || public_pem == NULL || first == NULL) {
        fprintf(stderr, "error: a key or the sample policy cannot be read: run from the repository\n");
    } else if (kmip_agility_signing_key_from_pem((const uint8_t *)private_pem, strlen(private_pem),
                                                 &signing, &problem) != KMIP_STATUS_OK
               || kmip_agility_trusted_key_from_pem((const uint8_t *)public_pem, strlen(public_pem),
                                                    &trusted, &problem) != KMIP_STATUS_OK) {
        fprintf(stderr, "error: %s\n", kmip_agility_error_message(problem));
    } else {
        /* The folder the policies are kept in; a real program is given one. */
        char folder[96];
        common_unique_name(folder, sizeof folder, "signed");
        char path[160];
        snprintf(path, sizeof path, "%s/payments.yaml", folder);
        if (portable_mkdir(folder) != 0) {
            fprintf(stderr, "error: the folder %s cannot be made: is it of another run?\n", folder);
        } else {
            outcome = run(folder, path, first, signing, trusted);
            remove(path);
            portable_rmdir(folder);
        }
    }
    kmip_agility_error_free(problem);
    kmip_agility_signing_key_free(signing);
    kmip_agility_trusted_key_free(trusted);
    free(private_pem);
    free(public_pem);
    free(first);
    return outcome;
}
