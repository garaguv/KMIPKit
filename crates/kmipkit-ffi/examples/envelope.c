/*
 * Envelope encryption: seal data here with a key of its own, used once,
 * that a key of the KMS protects. The KMS sees 32 bytes per message, never
 * the data, and its key never leaves it.
 *
 * The context ("table=users;column=iban") is not stored: data opens only
 * with the context it was sealed with. Many values then share a data key,
 * for fewer calls to the KMS. Then the KMS key is rotated: a
 * folder of sealed files moves to a new KMS key with
 * kmip_envelope_rewrap_files. docs/envelope.md says when to use this, and
 * how.
 *
 *   ./envelope
 */

#include "common.h"

static kmip_status example(kmip_client *client, const char *key, kmip_error **error)
{
    const char iban[] = "ES91 2100 0418 4502 0005 1332";
    const char context[] = "table=users;column=iban";
    kmip_envelope *envelope = NULL;
    kmip_buffer sealed = KMIP_BUFFER_INIT;
    kmip_buffer opened = KMIP_BUFFER_INIT;
    kmip_sealed_info *info = NULL;

    kmip_status status = kmip_envelope_new(&(kmip_id){.text = key}, &envelope, error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    /* One Encrypt of the KMS: it encrypts the data key, not the data. */
    status = kmip_envelope_seal(envelope, client, (const uint8_t *)iban, sizeof iban - 1,
                                (const uint8_t *)context, sizeof context - 1, &sealed, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    /* What the sealed data says of itself, without the KMS. */
    status = kmip_envelope_info(sealed.data, sealed.len, &info, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    printf("%zu bytes sealed to %zu, under the KMS key %s\n", sizeof iban - 1, sealed.len,
           strcmp(info->key, key) == 0 ? "created here" : info->key);

    /* One Decrypt of the KMS; the data is erased when the buffer is freed. */
    status = kmip_envelope_open(envelope, client, sealed.data, sealed.len,
                                (const uint8_t *)context, sizeof context - 1, &opened, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    printf("opened: %.*s\n", (int)opened.len, (const char *)opened.data);

    /* The suite 2: the nonces are made inside the cryptographic module. The
     * setting is for what this envelope seals from now on; any envelope reads
     * both suites. docs/envelope.md says when to use it. */
    status = kmip_envelope_set_suite(envelope, 2, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    kmip_buffer_free(&sealed);
    status = kmip_envelope_seal(envelope, client, (const uint8_t *)iban, sizeof iban - 1,
                                (const uint8_t *)context, sizeof context - 1, &sealed, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    kmip_buffer_free(&opened);
    status = kmip_envelope_open(envelope, client, sealed.data, sealed.len,
                                (const uint8_t *)context, sizeof context - 1, &opened, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    printf("with suite 2: %zu bytes open too\n", opened.len);

    /* With another context it does not open: KMIP_STATUS_INTEGRITY. */
    const char other[] = "table=users;column=name";
    kmip_buffer refused = KMIP_BUFFER_INIT;
    kmip_error *refusal = NULL;
    kmip_status moved = kmip_envelope_open(envelope, client, sealed.data, sealed.len,
                                           (const uint8_t *)other, sizeof other - 1, &refused,
                                           &refusal);
    printf("with another context: %s\n", kmip_status_name(moved));
    kmip_error_free(refusal);
    kmip_buffer_free(&refused);
    if (moved != KMIP_STATUS_INTEGRITY) {
        fprintf(stderr, "sealed data opened with another context\n");
        exit(EXIT_FAILURE);
    }

done:
    kmip_sealed_info_free(info);
    kmip_buffer_free(&opened);
    kmip_buffer_free(&sealed);
    kmip_envelope_free(envelope);
    return status;
}

static void count_calls(void *calls, const kmip_event *event)
{
    if (event->kind == KMIP_EVENT_CALL) {
        ++*(int *)calls;
    }
}

/* A program that seals many values: they share a data key for up to 1000
 * values, 16 MiB or 5 minutes, and the keys it opened are kept as long. What
 * that costs in safety is in docs/envelope.md. */
static kmip_status many_values(kmip_client *client, const char *key, kmip_error **error)
{
    const uint8_t iban[] = "ES91 2100 0418";
    const uint64_t minutes = 5 * 60 * 1000;
    kmip_envelope *envelope = NULL;
    int calls = 0;

    kmip_status status = kmip_envelope_new(&(kmip_id){.text = key}, &envelope, error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_envelope_set_reuse_data_key(envelope, 1000, minutes, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_envelope_set_reuse_data_key_bytes(envelope, 16 * 1024 * 1024, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_envelope_set_cache_data_keys(envelope, 100, minutes, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_client_set_trace(client, count_calls, &calls, error);
    }
    for (int row = 0; row < 100 && status == KMIP_STATUS_OK; row++) {
        /* Each value still has its own context, and a key derived for it. */
        char context[32];
        size_t length = (size_t)snprintf(context, sizeof context, "users.iban.%d", row);
        kmip_buffer sealed = KMIP_BUFFER_INIT, opened = KMIP_BUFFER_INIT;
        status = kmip_envelope_seal(envelope, client, iban, sizeof iban - 1,
                                    (const uint8_t *)context, length, &sealed, error);
        if (status == KMIP_STATUS_OK) {
            status = kmip_envelope_open(envelope, client, sealed.data, sealed.len,
                                        (const uint8_t *)context, length, &opened, error);
        }
        kmip_buffer_free(&opened);
        kmip_buffer_free(&sealed);
    }
    /* `calls` ends with this function. */
    kmip_client_set_trace(client, NULL, NULL, NULL);
    if (status == KMIP_STATUS_OK) {
        printf("100 values sealed and opened with %d calls to the KMS\n", calls);
        /* When the KMS key is revoked, do not wait the 5 minutes. */
        status = kmip_envelope_clear_data_keys(envelope, error);
    }
    kmip_envelope_free(envelope);
    return status;
}

/* Writes `files`, each sealed with the KMS key `old`. */
static kmip_status seal_files(kmip_client *client, const char *old, char files[2][160],
                              kmip_error **error)
{
    const char backup[] = "a backup";
    const char context[] = "backups";
    kmip_envelope *envelope = NULL;
    kmip_status status = kmip_envelope_new(&(kmip_id){.text = old}, &envelope, error);
    for (int index = 0; status == KMIP_STATUS_OK && index < 2; index++) {
        kmip_buffer sealed = KMIP_BUFFER_INIT;
        status = kmip_envelope_seal(envelope, client, (const uint8_t *)backup, sizeof backup - 1,
                                    (const uint8_t *)context, sizeof context - 1, &sealed, error);
        if (status == KMIP_STATUS_OK) {
            FILE *file = fopen(files[index], "wb");
            if (file == NULL || fwrite(sealed.data, 1, sealed.len, file) != sealed.len) {
                fprintf(stderr, "error: %s cannot be written\n", files[index]);
                exit(EXIT_FAILURE);
            }
            fclose(file);
        }
        kmip_buffer_free(&sealed);
    }
    kmip_envelope_free(envelope);
    return status;
}

/* After a rotation of the KMS key: sealed files move from the `old` key to
 * the `new_key`, in place. Only the data keys are encrypted again. */
static kmip_status rotate_files(kmip_client *client, const char *old, const char *new_key,
                                kmip_error **error)
{
    /* The folder of the files; a real program has its own. */
    char folder[96];
    common_unique_name(folder, sizeof folder, "envelope-files");
    if (portable_mkdir(folder) != 0) {
        fprintf(stderr, "error: the folder %s cannot be made\n", folder);
        exit(EXIT_FAILURE);
    }
    char files[2][160];
    snprintf(files[0], sizeof files[0], "%s/a.sealed", folder);
    snprintf(files[1], sizeof files[1], "%s/b.sealed", folder);
    const char *paths[2] = {files[0], files[1]};

    kmip_envelope *envelope = NULL;
    kmip_rewrap_report *report = NULL;
    kmip_status status = seal_files(client, old, files, error);
    /* The new key seals; the old one is still accepted, to open what it sealed. */
    if (status == KMIP_STATUS_OK) {
        status = kmip_envelope_new(&(kmip_id){.text = new_key}, &envelope, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_envelope_accept(envelope, &(kmip_id){.text = old}, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_envelope_rewrap_files(envelope, client, paths, 2, &report, error);
    }
    if (status == KMIP_STATUS_OK) {
        printf("rewrap_files: %zu rewrapped, %zu failed\n", kmip_rewrap_report_rewrapped(report),
               kmip_rewrap_report_failed_count(report));
        kmip_rewrap_report_free(report);
        report = NULL;
        /* A second run (as after a stop) finds by their header that they are done. */
        status = kmip_envelope_rewrap_files(envelope, client, paths, 2, &report, error);
    }
    if (status == KMIP_STATUS_OK) {
        printf("again: %zu rewrapped, %zu already done\n", kmip_rewrap_report_rewrapped(report),
               kmip_rewrap_report_already(report));
    }
    kmip_rewrap_report_free(report);
    kmip_envelope_free(envelope);
    remove(files[0]);
    remove(files[1]);
    portable_rmdir(folder);
    return status;
}

/* An Active AES key that may Encrypt and Decrypt: a KMS key. */
static kmip_status kms_key(kmip_client *client, const char *what, char **key, kmip_error **error)
{
    char name[64];
    common_unique_name(name, sizeof name, what);
    kmip_status status = common_create_aes_key(
        client, name, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT | KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT,
        key, error);
    if (status == KMIP_STATUS_OK) {
        status = common_activate(client, *key, error);
    }
    return status;
}

static kmip_status with_key(kmip_client *client, kmip_error **error)
{
    char *key = NULL;
    char *new_key = NULL;
    kmip_status status = kms_key(client, "envelope", &key, error);
    if (status == KMIP_STATUS_OK) {
        status = example(client, key, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = many_values(client, key, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kms_key(client, "envelope-new", &new_key, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = rotate_files(client, key, new_key, error);
    }
    if (new_key != NULL) {
        common_retire(client, new_key);
    }
    if (key != NULL) {
        common_retire(client, key);
    }
    free(new_key);
    free(key);
    return status;
}

int main(void)
{
    return common_run(with_key);
}
