/*
 * Take a key of the KMS to AWS KMS without having it in clear: the KMS wraps it
 * with the public key AWS gives, and the program writes the file that
 * `aws kms import-key-material` takes. For Azure and Google it is the same call
 * with another KMIP_CLOUD_* (docs/byok.md has the commands of each). From 1.3.0
 * on.
 *
 *   WRAPPING_KEY=WrappingPublicKey.bin ./byok
 *
 * It writes beside that file another, with `.wrapped` after its name.
 */

#include "common.h"

/* The public key the cloud gave: some hundreds of bytes. */
static size_t read_wrapping_key(const char *path, uint8_t *bytes, size_t size)
{
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        perror(path);
        exit(EXIT_FAILURE);
    }
    const size_t length = fread(bytes, 1, size, file);
    fclose(file);
    return length;
}

static void write_wrapped(const char *path, const kmip_buffer *wrapped)
{
    char name[4096];
    snprintf(name, sizeof name, "%s.wrapped", path);
    FILE *file = fopen(name, "wb");
    if (file == NULL || fwrite(wrapped->data, 1, wrapped->len, file) != wrapped->len ||
        fclose(file) != 0) {
        perror(name);
        exit(EXIT_FAILURE);
    }
    printf("wrote %zu bytes for AWS KMS\n", wrapped->len);
}

static kmip_status example(kmip_client *client, kmip_error **error)
{
    const char *path = common_variable("WRAPPING_KEY");
    if (path == NULL) {
        fprintf(stderr, "WRAPPING_KEY is not set: the file with the public key the cloud gave\n");
        exit(EXIT_FAILURE);
    }
    uint8_t wrapping_key[4096];
    const size_t length = read_wrapping_key(path, wrapping_key, sizeof wrapping_key);

    /* The key to take to the cloud; yours is there already. */
    char name[128];
    common_unique_name(name, sizeof name, "byok");
    char *key = NULL;
    kmip_status status = common_create_aes_key(client, name,
                                               KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                                   KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT,
                                               &key, error);
    if (status == KMIP_STATUS_OK) {
        kmip_buffer wrapped = KMIP_BUFFER_INIT;
        status = kmip_byok_wrap(client, &(kmip_id){.text = key}, KMIP_CLOUD_AWS, wrapping_key,
                                length, NULL, &wrapped, error);
        if (status == KMIP_STATUS_OK) {
            write_wrapped(path, &wrapped);
        }
        kmip_buffer_free(&wrapped);
    }
    common_retire(client, key);
    free(key);
    return status;
}

int main(void)
{
    return common_run(example);
}
