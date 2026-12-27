/*
 * JSON Web Tokens signed with a private key that never leaves the KMS, and
 * the JWK Set with which others verify them, through the change of the key.
 *
 * The library gives the signature and the public key; the token is written
 * here. docs/jwt.md says how long to wait at each step of the change. From
 * 1.3.0 on.
 *
 *   ./jwt
 *
 * It prints the sets and the tokens: any JOSE library verifies them.
 */

#include "common.h"

/* What signs the tokens of this program: a private key of the KMS, and its
 * public key, read once. */
struct signer {
    char *private_key;
    char *public_key;
    kmip_jws_key *key;
};

/* `size` bytes of `bytes` in base64url without padding (RFC 7515, appendix
 * C), and the byte 0 that ends them, written at `out`. Gives where it is. */
static char *base64url(char *out, const uint8_t *bytes, size_t size)
{
    static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    unsigned held = 0;
    unsigned bits = 0;
    for (size_t index = 0; index < size; index++) {
        held = (held << 8 | bytes[index]) & 0xFFFF;
        for (bits += 8; bits >= 6; bits -= 6) {
            *out++ = digits[held >> (bits - 6) & 63];
        }
    }
    if (bits > 0) {
        *out++ = digits[held << (6 - bits) & 63];
    }
    *out = '\0';
    return out;
}

/*
 * A new P-256 pair, whose private key is Active. A real program has the
 * identifiers of its keys in its settings.
 */
static kmip_status new_signer(kmip_client *client, struct signer *signer, kmip_error **error)
{
    kmip_attributes *common = kmip_attributes_new();
    kmip_attributes *of_private = kmip_attributes_new();
    kmip_attributes *of_public = kmip_attributes_new();
    kmip_create_key_pair_request request = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
    kmip_status status = kmip_create_key_pair_request_set_algorithm(
        &request, common, KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    if (!kmip_attributes_add_item(common, kmip_item_cryptographic_domain_parameters(
                                              KMIP_RECOMMENDED_CURVE_P_256, 0)) ||
        !kmip_attributes_add_usage(of_private, KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN) ||
        !kmip_attributes_add_usage(of_public, KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY)) {
        fprintf(stderr, "could not build the attributes of the keys\n");
        exit(EXIT_FAILURE);
    }
    request.private_key_attributes = of_private;
    request.public_key_attributes = of_public;
    kmip_create_key_pair_response pair = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
    status = kmip_create_key_pair(client, &request, &pair, error);
    if (status == KMIP_STATUS_OK) {
        signer->private_key = common_copy(pair.private_key_unique_identifier.text);
        signer->public_key = common_copy(pair.public_key_unique_identifier.text);
        status = common_activate(client, signer->private_key, error);
    }
    kmip_response_free(&pair);
    if (status == KMIP_STATUS_OK) {
        status = kmip_jws_key_read(client, &(kmip_id){.text = signer->public_key}, NULL,
                                   &signer->key, error);
    }
done:
    kmip_attributes_free(of_public);
    kmip_attributes_free(of_private);
    kmip_attributes_free(common);
    return status;
}

/* The token of `claims`, a short JSON object: one *Sign* of the KMS. */
static kmip_status print_token(kmip_client *client, const struct signer *signer,
                               const char *claims, kmip_error **error)
{
    char header[160];
    snprintf(header, sizeof header, "{\"alg\":\"%s\",\"typ\":\"JWT\",\"kid\":\"%s\"}",
             kmip_jws_key_algorithm(signer->key), kmip_jws_key_kid(signer->key));
    if (strlen(claims) > 512) {
        fprintf(stderr, "this example signs claims of up to 512 bytes\n");
        exit(EXIT_FAILURE);
    }
    char input[1024];
    char *end = base64url(input, (const uint8_t *)header, strlen(header));
    *end++ = '.';
    end = base64url(end, (const uint8_t *)claims, strlen(claims));

    kmip_buffer signature = KMIP_BUFFER_INIT;
    const kmip_status status =
        kmip_jws_key_sign(signer->key, client, &(kmip_id){.text = signer->private_key},
                          (const uint8_t *)input, (size_t)(end - input), &signature, error);
    if (status == KMIP_STATUS_OK) {
        /* Of 64 bytes with ES256. The longest there is, of ML-DSA-87, has 4627. */
        char text[8192];
        base64url(text, signature.data, signature.len);
        printf("token: %s.%s\n", input, text);
    }
    kmip_buffer_free(&signature);
    return status;
}

/* What the program answers at /.well-known/jwks.json. */
static kmip_status print_jwks(const kmip_jws_key *const *keys, size_t count, kmip_error **error)
{
    char *jwks = NULL;
    const kmip_status status = kmip_jws_jwk_set(keys, count, &jwks, error);
    if (status == KMIP_STATUS_OK) {
        printf("jwks: %s\n", jwks);
    }
    kmip_string_free(jwks);
    return status;
}

static kmip_status example(kmip_client *client, kmip_error **error)
{
    struct signer current = {0};
    struct signer next = {0};
    kmip_status status = new_signer(client, &current, error);
    if (status == KMIP_STATUS_OK) {
        printf("signs with %s\n", kmip_jws_key_algorithm(current.key));
        status = print_jwks((const kmip_jws_key *const[]){current.key}, 1, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = print_token(client, &current, "{\"sub\":\"ana\"}", error);
    }
    /* Another key: first it is published, and it does not sign until every
     * receiver has read the set again. */
    if (status == KMIP_STATUS_OK) {
        status = new_signer(client, &next, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = print_jwks((const kmip_jws_key *const[]){current.key, next.key}, 2, error);
    }
    /* Then it signs, and the old key stays there until its last token expires. */
    if (status == KMIP_STATUS_OK) {
        status = print_token(client, &next, "{\"sub\":\"luis\"}", error);
    }
    if (status == KMIP_STATUS_OK) {
        status = print_jwks((const kmip_jws_key *const[]){next.key}, 1, error);
    }
    struct signer *signers[] = {&current, &next};
    for (size_t index = 0; index < 2; index++) {
        kmip_jws_key_free(signers[index]->key);
        common_retire(client, signers[index]->private_key);
        common_retire(client, signers[index]->public_key);
        free(signers[index]->private_key);
        free(signers[index]->public_key);
    }
    return status;
}

int main(void)
{
    return common_run(example);
}
