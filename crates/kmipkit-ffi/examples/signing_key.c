/*
 * A private key that never leaves the KMS, for a library that signs with a
 * callback of the program: `sign_with_kms` is that callback.
 *
 * GnuTLS (gnutls_privkey_import_ext4), Mbed TLS, BoringSSL and AWS-LC
 * (SSL_PRIVATE_KEY_METHOD) and s2n take one. OpenSSL takes none:
 * docs/c/platform-keys.md says what to use with it. From 1.3.0 on.
 *
 *   ./signing_key > signed.txt
 *
 * It prints the public key in PEM and the signature of "hello" in base64: any
 * tool verifies them.
 */

#include "common.h"

/* What the callback is given back by the library: the key, and connections for
 * the threads that sign at once. */
struct kms_key {
    kmip_pool *pool;
    kmip_signing_key *key;
};

/*
 * The signature of `message` with ECDSA and SHA-256, in DER. Any thread calls
 * it. A library that gives the digest and not the message passes true.
 */
static kmip_status sign_with_kms(const struct kms_key *kms, bool digested, const uint8_t *message,
                                 size_t size, kmip_buffer *signature, kmip_error **error)
{
    kmip_client *client = NULL;
    kmip_status status = kmip_pool_get(kms->pool, &client, error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_signing_key_sign(kms->key, client, KMIP_HASHING_ALGORITHM_SHA_256, 0,
                                       digested, message, size, signature, error);
    }
    kmip_client_free(client); /* back to the pool */
    return status;
}

static void print_base64(const uint8_t *bytes, size_t size)
{
    static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (size_t at = 0; at < size; at += 3) {
        const size_t left = size - at;
        const unsigned group = (unsigned)bytes[at] << 16 |
                               (left > 1 ? (unsigned)bytes[at + 1] << 8 : 0u) |
                               (left > 2 ? (unsigned)bytes[at + 2] : 0u);
        putchar(digits[group >> 18]);
        putchar(digits[group >> 12 & 63]);
        putchar(left > 1 ? digits[group >> 6 & 63] : '=');
        putchar(left > 2 ? digits[group & 63] : '=');
        if (at % 48 == 45 && left > 3) {
            putchar('\n');
        }
    }
    putchar('\n');
}

/* A new P-256 pair, whose private key is Active. A real program has the
 * identifiers of its key in its settings. */
static kmip_status new_pair(kmip_client *client, char *ids[2], kmip_error **error)
{
    kmip_attributes *common = kmip_attributes_new();
    kmip_attributes *of_private = kmip_attributes_new();
    kmip_attributes *of_public = kmip_attributes_new();
    kmip_create_key_pair_request request = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
    kmip_create_key_pair_response pair = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
    kmip_status status = kmip_create_key_pair_request_set_algorithm(
        &request, common, KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256, error);
    if (status == KMIP_STATUS_OK) {
        if (!kmip_attributes_add_item(common, kmip_item_cryptographic_domain_parameters(
                                              KMIP_RECOMMENDED_CURVE_P_256, 0)) ||
            !kmip_attributes_add_usage(of_private, KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN) ||
            !kmip_attributes_add_usage(of_public, KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY)) {
            fprintf(stderr, "could not build the attributes of the keys\n");
            exit(EXIT_FAILURE);
        }
        request.private_key_attributes = of_private;
        request.public_key_attributes = of_public;
        status = kmip_create_key_pair(client, &request, &pair, error);
    }
    if (status == KMIP_STATUS_OK) {
        ids[0] = common_copy(pair.private_key_unique_identifier.text);
        ids[1] = common_copy(pair.public_key_unique_identifier.text);
        status = common_activate(client, ids[0], error);
    }
    kmip_response_free(&pair);
    kmip_attributes_free(of_public);
    kmip_attributes_free(of_private);
    kmip_attributes_free(common);
    return status;
}

static kmip_status example(kmip_client *client, kmip_error **error)
{
    static const char message[] = "hello";
    struct kms_key kms = {0};
    char *ids[2] = {0};
    kmip_buffer signature = KMIP_BUFFER_INIT;
    const kmip_options options = common_options();
    kmip_status status = new_pair(client, ids, error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_signing_key_read(client, ids[0], ids[1], &kms.key, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_pool_new(&options, 4, &kms.pool, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = sign_with_kms(&kms, false, (const uint8_t *)message, strlen(message), &signature,
                               error);
    }
    if (status == KMIP_STATUS_OK) {
        size_t size = 0;
        const uint8_t *public_key = kmip_signing_key_public_key(kms.key, &size);
        printf("-----BEGIN PUBLIC KEY-----\n");
        print_base64(public_key, size);
        printf("-----END PUBLIC KEY-----\n");
        print_base64(signature.data, signature.len);
    }
    kmip_buffer_free(&signature);
    kmip_pool_free(kms.pool);
    kmip_signing_key_free(kms.key);
    for (size_t at = 0; at < 2; at++) {
        if (ids[at] != NULL) {
            common_retire(client, ids[at]);
        }
        free(ids[at]);
    }
    return status;
}

int main(void)
{
    return common_run(example);
}
