/*
 * Have the server issue an X.509 certificate for a key pair it holds, and
 * write it as PEM.
 *
 *   ./certificate
 *   KMIP_PROFILE="Cosmian KMS 5.30.0" ./certificate
 *
 * The first form is KMIP and nothing else. With the profile of Cosmian KMS,
 * which reads the subject only from a structure of its own, the example
 * sends that structure instead: it shows how a
 * vendor's extension is used with the same functions as everything else
 * (kmip_item_cosmian_certificate_attributes builds that structure; any other
 * is built with kmip_vendor_tag and kmip_item_*).
 */

#include "common.h"

/* Whether the profile the environment names (KMIP_PROFILE) is Cosmian KMS's. */
static bool for_cosmian(void)
{
    kmip_options options = common_options();
    return options.profile_product != NULL && strcmp(options.profile_product, "Cosmian KMS") == 0;
}

/*
 * The subject as Cosmian KMS 5.30.0 reads it: its *Certificate Attributes*
 * structure, with a tag of the vendor's. The library writes every field of
 * it, the empty ones too, as that server requires. The caller frees the
 * item, or gives it to a list.
 */
static kmip_item *cosmian_subject(const char *common_name)
{
    kmip_cosmian_certificate_attributes fields = KMIP_COSMIAN_CERTIFICATE_ATTRIBUTES_INIT;
    fields.subject_cn = common_name;
    fields.subject_o = "Example";
    fields.subject_c = "ES";
    kmip_item *subject = kmip_item_cosmian_certificate_attributes(&fields);
    if (subject == NULL) {
        fprintf(stderr, "could not build the subject of the certificate\n");
        exit(EXIT_FAILURE);
    }
    return subject;
}

/* Writes DER bytes as a PEM certificate. */
static void print_pem(kmip_bytes der)
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    printf("-----BEGIN CERTIFICATE-----\n");
    size_t written = 0;
    for (size_t i = 0; i < der.len; i += 3) {
        size_t have = der.len - i < 3 ? der.len - i : 3;
        uint32_t group = (uint32_t)der.data[i] << 16;
        if (have > 1) {
            group |= (uint32_t)der.data[i + 1] << 8;
        }
        if (have > 2) {
            group |= der.data[i + 2];
        }
        for (size_t position = 0; position < 4; position++) {
            char letter = position <= have ? alphabet[(group >> (18 - 6 * position)) & 0x3F] : '=';
            putchar(letter);
            if (++written % 64 == 0) {
                putchar('\n');
            }
        }
    }
    if (written % 64 != 0) {
        putchar('\n');
    }
    printf("-----END CERTIFICATE-----\n");
}

/* `certificate` receives the identifier of what was issued, to free with free(). */
static kmip_status example(kmip_client *client, const char *private_key, const char *public_key,
                           char **certificate, kmip_error **error)
{
    kmip_status status = common_activate(client, private_key, error);
    if (status == KMIP_STATUS_OK) {
        status = common_activate(client, public_key, error);
    }
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    char common_name[64];
    common_unique_name(common_name, sizeof common_name, "certificate");

    /*
     * Certify the public key. The request names no authority, and KMIP
     * leaves to the server which one signs then. Cosmian KMS 5.30.0 signs
     * with the private key of the same pair (self-signed), which is why that
     * key was made with Certificate Sign.
     */
    kmip_attributes *attributes = kmip_attributes_new();
    bool added = true;
    if (for_cosmian()) {
        /* A vendor's attribute goes in the list as the item it is. */
        added &= kmip_attributes_add_item(attributes, cosmian_subject(common_name));
    } else {
        /* KMIP 2.x: the subject is one attribute per field. */
        added &= kmip_attributes_add_enumeration(attributes, KMIP_TAG_CERTIFICATE_TYPE,
                                                 KMIP_CERTIFICATE_TYPE_X_509);
        added &= kmip_attributes_add_text(attributes, KMIP_TAG_CERTIFICATE_SUBJECT_CN,
                                          common_name);
        added &= kmip_attributes_add_text(attributes, KMIP_TAG_CERTIFICATE_SUBJECT_O, "Example");
        added &= kmip_attributes_add_text(attributes, KMIP_TAG_CERTIFICATE_SUBJECT_C, "ES");
    }
    if (!added) {
        fprintf(stderr, "could not build the attributes of the certificate\n");
        exit(EXIT_FAILURE);
    }
    kmip_certify_request certify = KMIP_CERTIFY_REQUEST_INIT;
    certify.unique_identifier.text = public_key;
    certify.attributes = attributes;
    kmip_certify_response certified = KMIP_CERTIFY_RESPONSE_INIT;
    status = kmip_certify(client, &certify, &certified, error);
    kmip_attributes_free(attributes);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    *certificate = common_copy(certified.unique_identifier.text);
    kmip_response_free(&certified);
    printf("issued certificate %s\n", *certificate);

    /* A certificate is a managed object like a key: Get returns it, in DER. */
    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier.text = *certificate;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    status = kmip_get(client, &get, &got, error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    if (got.object_type != KMIP_OBJECT_TYPE_CERTIFICATE) {
        fprintf(stderr, "%s is not a certificate\n", *certificate);
        status = KMIP_STATUS_INVALID_RESPONSE;
    } else {
        print_pem(kmip_item_get_bytes(kmip_item_child(got.object, KMIP_TAG_CERTIFICATE_VALUE)));
    }
    kmip_response_free(&got);
    return status;
}

static kmip_status with_key_pair(kmip_client *client, kmip_error **error)
{
    kmip_attributes *common = kmip_attributes_new();
    kmip_attributes *for_private = kmip_attributes_new();
    kmip_attributes *for_public = kmip_attributes_new();
    bool added = true;
    added &= kmip_attributes_add_enumeration(common, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                             KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA);
    added &= kmip_attributes_add_integer(common, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 2048);
    added &= kmip_attributes_add_mask(
        for_private, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
        KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN | KMIP_CRYPTOGRAPHIC_USAGE_MASK_CERTIFICATE_SIGN);
    added &= kmip_attributes_add_mask(for_public, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                                         KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY);
    if (!added) {
        fprintf(stderr, "could not build the attributes of the key pair\n");
        exit(EXIT_FAILURE);
    }
    kmip_create_key_pair_request request = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
    request.common_attributes = common;
    request.private_key_attributes = for_private;
    request.public_key_attributes = for_public;
    kmip_create_key_pair_response pair = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
    kmip_status status = kmip_create_key_pair(client, &request, &pair, error);
    kmip_attributes_free(common);
    kmip_attributes_free(for_private);
    kmip_attributes_free(for_public);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    /* The identifiers live in the response: it is freed after their last use. */
    const char *private_key = pair.private_key_unique_identifier.text;
    const char *public_key = pair.public_key_unique_identifier.text;

    char *certificate = NULL;
    status = example(client, private_key, public_key, &certificate, error);
    common_retire(client, certificate);
    common_retire(client, private_key);
    common_retire(client, public_key);
    free(certificate);
    kmip_response_free(&pair);
    return status;
}

int main(void)
{
    return common_run(with_key_pair);
}
