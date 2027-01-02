/*
 * Managed objects, base objects, transparent key structures and key format
 * types. The counterpart of verifications/runners/rust/src/checks/objects.rs: the
 * same checks, in the same order.
 */

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>

#include "checks.h"

#define SIGN KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN
#define VERIFY KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY

/* What a private key that is registered to be used may do, and its public
 * key. */
#define PRIVATE_USAGE \
    (SIGN | KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT | KMIP_CRYPTOGRAPHIC_USAGE_MASK_UNWRAP_KEY)
#define PUBLIC_USAGE \
    (VERIFY | KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT | KMIP_CRYPTOGRAPHIC_USAGE_MASK_WRAP_KEY)

/* The curve of the EC keys these checks register. */
#define CURVE NID_X9_62_prime256v1

/* For the optional booleans of a request, which are pointers. */
static const bool YES = true;

/* ---- Small things ------------------------------------------------------------- */

/* The number in the Big Integer `tag` of a transparent key structure, for
 * the caller to free; NULL if the structure does not have it. */
static BIGNUM *number_of(const kmip_item *material, uint32_t tag)
{
    kmip_bytes bytes = child_bytes(material, tag);
    return bytes.data != NULL ? BN_bin2bn(bytes.data, (int)bytes.len, NULL) : NULL;
}

/* `first` followed by `second`, kept by the session. */
static kmip_bytes joined(session *s, kmip_bytes first, kmip_bytes second)
{
    uint8_t *bytes = keep_new(s, first.len + second.len + 1);
    if (first.len > 0) {
        memcpy(bytes, first.data, first.len);
    }
    if (second.len > 0) {
        memcpy(bytes + first.len, second.data, second.len);
    }
    return bytes_of(bytes, first.len + second.len);
}

/* Bytes as the Data of a request. */
static kmip_data data_of(kmip_bytes bytes)
{
    kmip_data data = {0};
    data.data = bytes.data;
    data.len = bytes.len;
    data.kind = KMIP_DATA_BYTES;
    return data;
}

/* Fails unless Get returned the kind of object `tag` is the item of. */
static bool expect_object(session *s, const kmip_item *object, uint32_t tag)
{
    return ensure(s, kmip_item_tag(object) == tag, "Get returned a %s", kit_describe(s, object));
}

static const char *format_name(session *s, uint32_t format)
{
    return enum_name(s, KMIP_TAG_KEY_FORMAT_TYPE, format);
}

static uint32_t format_of(const kmip_item *block)
{
    return child_enumeration(block, KMIP_TAG_KEY_FORMAT_TYPE);
}

static bool expect_format(session *s, const kmip_item *block, uint32_t format)
{
    return ensure(s, format_of(block) == format, "the key came in the format %s, expected %s",
                  format_name(s, format_of(block)), format_name(s, format));
}

/* The OpenSSL curve of a Recommended Curve; false, failing the check, for
 * one this suite does not use. */
static bool curve_nid(session *s, uint32_t curve, int *nid)
{
    switch (curve) {
    case KMIP_RECOMMENDED_CURVE_P_256:
        *nid = NID_X9_62_prime256v1;
        return true;
    case KMIP_RECOMMENDED_CURVE_P_384:
        *nid = NID_secp384r1;
        return true;
    case KMIP_RECOMMENDED_CURVE_P_521:
        *nid = NID_secp521r1;
        return true;
    case KMIP_RECOMMENDED_CURVE_SECP256K1:
        *nid = NID_secp256k1;
        return true;
    case KMIP_RECOMMENDED_CURVE_P_224:
        *nid = NID_secp224r1;
        return true;
    case KMIP_RECOMMENDED_CURVE_P_192:
        *nid = NID_X9_62_prime192v1;
        return true;
    case KMIP_RECOMMENDED_CURVE_BRAINPOOLP256R1:
        *nid = NID_brainpoolP256r1;
        return true;
    default:
        return fail_wrong(s, "the key is on the curve %s",
                          enum_name(s, KMIP_TAG_RECOMMENDED_CURVE, curve));
    }
}

/* ---- Keys out of key blocks ------------------------------------------------------ */

/* The private key in a key block, read as its format says. */
static EVP_PKEY *read_private(session *s, const kmip_item *block)
{
    uint32_t format = format_of(block);
    const kmip_item *material = kit_key_material(block);
    if (kmip_item_type(material) == KMIP_ITEM_TYPE_BYTE_STRING) {
        EVP_PKEY *key = local_private_key_from_der(s, format, kmip_item_get_bytes(material));
        if (key == NULL) {
            fail_wrong(s, "OpenSSL cannot read the %s private key: %s", format_name(s, format),
                       local_reason(s));
            return NULL;
        }
        ERR_clear_error();
        return key;
    }
    if (kmip_item_type(material) == KMIP_ITEM_TYPE_STRUCTURE &&
        format == KMIP_KEY_FORMAT_TYPE_TRANSPARENT_RSA_PRIVATE_KEY &&
        kmip_item_child(material, KMIP_TAG_MODULUS) != NULL &&
        kmip_item_child(material, KMIP_TAG_PRIVATE_EXPONENT) != NULL &&
        kmip_item_child(material, KMIP_TAG_PUBLIC_EXPONENT) != NULL) {
        /* In the order local_rsa_private() takes them. */
        static const uint32_t tags[LOCAL_RSA_NUMBERS] = {
            KMIP_TAG_MODULUS,          KMIP_TAG_PUBLIC_EXPONENT, KMIP_TAG_PRIVATE_EXPONENT,
            KMIP_TAG_P,                KMIP_TAG_Q,               KMIP_TAG_PRIME_EXPONENT_P,
            KMIP_TAG_PRIME_EXPONENT_Q, KMIP_TAG_CRT_COEFFICIENT,
        };
        kmip_bytes numbers[LOCAL_RSA_NUMBERS];
        for (size_t i = 0; i < LOCAL_RSA_NUMBERS; i++) {
            numbers[i] = child_bytes(material, tags[i]);
        }
        EVP_PKEY *key = local_rsa_private(s, numbers);
        return local_ok(s, key != NULL) ? key : NULL;
    }
    if (kmip_item_type(material) == KMIP_ITEM_TYPE_STRUCTURE &&
        format == KMIP_KEY_FORMAT_TYPE_TRANSPARENT_EC_PRIVATE_KEY &&
        kmip_item_child(material, KMIP_TAG_D) != NULL) {
        int nid = 0;
        if (!curve_nid(s, child_enumeration(material, KMIP_TAG_RECOMMENDED_CURVE), &nid)) {
            return NULL;
        }
        EVP_PKEY *key = local_ec_private(s, nid, child_bytes(material, KMIP_TAG_D));
        return local_ok(s, key != NULL) ? key : NULL;
    }
    fail_wrong(s, "the %s key block does not hold a private key this suite can read",
               format_name(s, format));
    return NULL;
}

EVP_PKEY *private_of(session *s, const kmip_item *block)
{
    EVP_PKEY *key = read_private(s, block);
    bool works = false;
    if (key == NULL || !local_ok(s, local_private_key_works(s, key, &works)) ||
        !ensure(s, works, "the private key does not belong to its public key")) {
        return NULL;
    }
    return key;
}

EVP_PKEY *public_of(session *s, const kmip_item *block)
{
    uint32_t format = format_of(block);
    const kmip_item *material = kit_key_material(block);
    if (kmip_item_type(material) == KMIP_ITEM_TYPE_BYTE_STRING) {
        kmip_bytes der = kmip_item_get_bytes(material);
        const unsigned char *cursor = der.data;
        EVP_PKEY *key =
            format == KMIP_KEY_FORMAT_TYPE_PKCS_1
                ? local_keep_key(s, d2i_PublicKey(EVP_PKEY_RSA, NULL, &cursor, (long)der.len))
                : local_public_key_from_der(s, der); /* a SubjectPublicKeyInfo */
        if (key == NULL) {
            fail_wrong(s, "OpenSSL cannot read the %s public key: %s", format_name(s, format),
                       local_reason(s));
            return NULL;
        }
        ERR_clear_error();
        return key;
    }
    if (kmip_item_type(material) == KMIP_ITEM_TYPE_STRUCTURE &&
        format == KMIP_KEY_FORMAT_TYPE_TRANSPARENT_RSA_PUBLIC_KEY &&
        kmip_item_child(material, KMIP_TAG_MODULUS) != NULL &&
        kmip_item_child(material, KMIP_TAG_PUBLIC_EXPONENT) != NULL) {
        EVP_PKEY *key = local_rsa_public(s, child_bytes(material, KMIP_TAG_MODULUS),
                                         child_bytes(material, KMIP_TAG_PUBLIC_EXPONENT));
        return local_ok(s, key != NULL) ? key : NULL;
    }
    if (kmip_item_type(material) == KMIP_ITEM_TYPE_STRUCTURE &&
        format == KMIP_KEY_FORMAT_TYPE_TRANSPARENT_EC_PUBLIC_KEY &&
        kmip_item_child(material, KMIP_TAG_Q_STRING) != NULL) {
        int nid = 0;
        if (!curve_nid(s, child_enumeration(material, KMIP_TAG_RECOMMENDED_CURVE), &nid)) {
            return NULL;
        }
        EVP_PKEY *key = local_ec_public(s, nid, child_bytes(material, KMIP_TAG_Q_STRING));
        return local_ok(s, key != NULL) ? key : NULL;
    }
    fail_wrong(s, "the %s key block does not hold a public key this suite can read",
               format_name(s, format));
    return NULL;
}

/* Fails unless both are the same key: their public parts are compared, so
 * one may be private and the other public. `found` NULL is a key that could
 * not be read, whose failure is already recorded. */
static bool same_key(session *s, EVP_PKEY *found, EVP_PKEY *expected)
{
    if (found == NULL || expected == NULL) {
        return false;
    }
    return ensure(s, EVP_PKEY_eq(found, expected) == 1,
                  "the key returned is not the key that was stored");
}

/* The key in a key block: the private one, or the public one. */
static EVP_PKEY *key_of(session *s, const kmip_item *block, bool private)
{
    return private ? private_of(s, block) : public_of(s, block);
}

/* Get in the format `asked` (0: the server's choice) and fail unless the
 * key block comes in the format `expected` (0: whichever) and holds the key
 * `key`. */
static bool get_is_key(session *s, const char *id, uint32_t asked, uint32_t expected,
                       bool private, EVP_PKEY *key)
{
    const kmip_item *block = NULL;
    if (!kit_get_block(s, id, asked, &block)) {
        return false;
    }
    if (expected != 0 && !expect_format(s, block, expected)) {
        return false;
    }
    return same_key(s, key_of(s, block, private), key);
}

/* Fails unless the public key `id` of the server is `key`. */
static bool public_is_key(session *s, const char *id, EVP_PKEY *key)
{
    kmip_bytes der;
    if (!kit_public_key_info(s, id, &der)) {
        return false;
    }
    EVP_PKEY *found = local_public_key_from_der(s, der);
    if (found == NULL) {
        return fail_wrong(s, "OpenSSL cannot read the public key: %s", local_reason(s));
    }
    return same_key(s, found, key);
}

/* Registers a local key pair (PKCS#8 and SubjectPublicKeyInfo) and
 * activates both keys. */
static bool register_pair(session *s, EVP_PKEY *key, uint32_t algorithm, int32_t bits,
                          const char **private_id, const char **public_id)
{
    kmip_bytes der;
    if (!local_ok(s, local_private_key_to_pkcs8(s, key, &der))) {
        return false;
    }
    const kmip_item *object = keep_item(
        s, make_key(KMIP_TAG_PRIVATE_KEY,
                    make_key_block(KMIP_KEY_FORMAT_TYPE_PKCS_8, der, algorithm, bits)));
    if (!kit_register(s, object, kit_key_attributes(s, algorithm, bits, PRIVATE_USAGE),
                      private_id)) {
        return false;
    }
    if (!local_ok(s, local_public_key_to_der(s, key, &der))) {
        return false;
    }
    object = keep_item(s, make_key(KMIP_TAG_PUBLIC_KEY,
                                   make_key_block(KMIP_KEY_FORMAT_TYPE_X_509, der, algorithm,
                                                  bits)));
    if (!kit_register(s, object, kit_key_attributes(s, algorithm, bits, PUBLIC_USAGE),
                      public_id)) {
        return false;
    }
    return kit_activate(s, *private_id) && kit_activate(s, *public_id);
}

bool register_rsa(session *s, const char **private_id, const char **public_id)
{
    return register_pair(s, local_rsa(), KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, private_id,
                         public_id);
}

bool register_rsa_public(session *s, const crypto_parameters *parameters, const char **id)
{
    kmip_bytes der;
    if (!local_ok(s, local_public_key_to_der(s, local_rsa(), &der))) {
        return false;
    }
    const uint32_t algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA;
    const kmip_item *object =
        keep_item(s, make_key(KMIP_TAG_PUBLIC_KEY, make_key_block(KMIP_KEY_FORMAT_TYPE_X_509, der,
                                                                  algorithm, 2048)));
    kmip_attributes *attributes = kit_key_attributes(s, algorithm, 2048, PUBLIC_USAGE);
    kmip_attributes_add_item(attributes, make_parameters(parameters));
    return kit_register(s, object, attributes, id) && kit_activate(s, *id);
}

/* The KMIP length of a local EC key on `curve`. */
static int32_t ec_bits(int curve)
{
    switch (curve) {
    case NID_secp384r1:
        return 384;
    case NID_secp521r1:
        return 521;
    default:
        return 256;
    }
}

bool register_ec(session *s, int curve, const char **private_id, const char **public_id)
{
    return register_pair(s, local_ec(curve), KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, ec_bits(curve),
                         private_id, public_id);
}

/* ---- Managed objects -------------------------------------------------------------- */

static bool symmetric_create_and_get(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    const kmip_item *object = NULL;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &id) || !kit_get(s, id, &object)) {
        return false;
    }
    return expect_object(s, object, KMIP_TAG_SYMMETRIC_KEY);
}

static bool symmetric_register_and_get(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes material = kit_bytes(s, 20, 32);
    const char *id = NULL;
    kmip_bytes got;
    if (!kit_register_symmetric(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, material, CIPHER_USAGE,
                                &id) ||
        !kit_get_bytes(s, id, &got)) {
        return false;
    }
    return ensure(s, bytes_equal(got, material), "Get returned other key material");
}

/* A Secret Data that is a password in a key block of `format`, with neither
 * algorithm nor length; kept by the session. */
static const kmip_item *password_object(session *s, uint32_t format, kmip_bytes secret)
{
    kmip_item *object = kmip_item_structure(KMIP_TAG_SECRET_DATA);
    kmip_item_add(object,
                  kmip_item_enumeration(KMIP_TAG_SECRET_DATA_TYPE, KMIP_SECRET_DATA_TYPE_PASSWORD));
    kmip_item_add(object, make_key_block(format, secret, 0, 0));
    return keep_item(s, object);
}

static bool secret_register_and_get(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes secret = text_bytes("a secret that is not a key");
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                             KMIP_CRYPTOGRAPHIC_USAGE_MASK_DERIVE_KEY);
    const char *id = NULL;
    const kmip_item *got = NULL;
    if (!kit_register(s, password_object(s, KMIP_KEY_FORMAT_TYPE_RAW, secret), attributes,
                      &id) ||
        !kit_get(s, id, &got) || !expect_object(s, got, KMIP_TAG_SECRET_DATA)) {
        return false;
    }
    uint32_t type = child_enumeration(got, KMIP_TAG_SECRET_DATA_TYPE);
    if (!ensure(s, type == KMIP_SECRET_DATA_TYPE_PASSWORD, "the Secret Data Type is %s",
                enum_name(s, KMIP_TAG_SECRET_DATA_TYPE, type))) {
        return false;
    }
    kmip_bytes bytes;
    if (!kit_block_bytes(s, kmip_item_child(got, KMIP_TAG_KEY_BLOCK), &bytes)) {
        return false;
    }
    return ensure(s, bytes_equal(bytes, secret), "Get returned another secret");
}

static bool secret_create_and_get(session *s, const void *argument)
{
    (void)argument;
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                             KMIP_CRYPTOGRAPHIC_USAGE_MASK_DERIVE_KEY);
    kmip_attributes_add_name(attributes, new_name(s), 0);
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SECRET_DATA;
    request.attributes = attributes;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    if (!GO(s, "Create", kmip_create, &request, &created)) {
        return false;
    }
    const char *id = created.unique_identifier.text;
    track(s, id);
    const kmip_item *got = NULL;
    if (!kit_get(s, id, &got) || !expect_object(s, got, KMIP_TAG_SECRET_DATA)) {
        return false;
    }
    kmip_bytes bytes;
    if (!kit_block_bytes(s, kmip_item_child(got, KMIP_TAG_KEY_BLOCK), &bytes)) {
        return false;
    }
    return ensure(s, bytes.len == 32, "the secret has %zu bytes, expected 32", bytes.len);
}

static bool private_create_and_get(session *s, const void *argument)
{
    (void)argument;
    const char *private_id = NULL, *public_id = NULL;
    const kmip_item *private_block = NULL, *public_block = NULL;
    if (!kit_create_key_pair(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, 0, SIGN, VERIFY,
                             &private_id, &public_id) ||
        !kit_get_block(s, private_id, 0, &private_block)) {
        return false;
    }
    EVP_PKEY *private_key = private_of(s, private_block);
    if (private_key == NULL || !kit_get_block(s, public_id, 0, &public_block)) {
        return false;
    }
    return same_key(s, private_key, public_of(s, public_block));
}

static bool private_register_and_get(session *s, const void *argument)
{
    (void)argument;
    const char *private_id = NULL, *public_id = NULL;
    const kmip_item *object = NULL;
    if (!register_rsa(s, &private_id, &public_id) || !kit_get(s, private_id, &object) ||
        !expect_object(s, object, KMIP_TAG_PRIVATE_KEY)) {
        return false;
    }
    return same_key(s, private_of(s, kit_key_block(object)), local_rsa());
}

static bool public_register_and_get(session *s, const void *argument)
{
    (void)argument;
    const char *private_id = NULL, *public_id = NULL;
    const kmip_item *object = NULL;
    if (!register_rsa(s, &private_id, &public_id) || !kit_get(s, public_id, &object) ||
        !expect_object(s, object, KMIP_TAG_PUBLIC_KEY)) {
        return false;
    }
    return same_key(s, public_of(s, kit_key_block(object)), local_rsa());
}

const kmip_item *certificate_object(session *s, kmip_bytes der)
{
    kmip_item *object = kmip_item_structure(KMIP_TAG_CERTIFICATE);
    kmip_item_add(object,
                  kmip_item_enumeration(KMIP_TAG_CERTIFICATE_TYPE, KMIP_CERTIFICATE_TYPE_X_509));
    kmip_item_add(object, kmip_item_bytes(KMIP_TAG_CERTIFICATE_VALUE, der.data, der.len));
    return keep_item(s, object);
}

static bool certificate_register_and_get(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes der;
    if (!local_ok(s, local_certificate(s, local_rsa(), "kmipkit-interop-certificate", &der))) {
        return false;
    }
    const char *id = NULL;
    const kmip_item *got = NULL;
    if (!kit_register(s, certificate_object(s, der), NULL, &id) || !kit_get(s, id, &got) ||
        !expect_object(s, got, KMIP_TAG_CERTIFICATE)) {
        return false;
    }
    uint32_t type = child_enumeration(got, KMIP_TAG_CERTIFICATE_TYPE);
    if (!ensure(s, type == KMIP_CERTIFICATE_TYPE_X_509, "the Certificate Type is %s",
                enum_name(s, KMIP_TAG_CERTIFICATE_TYPE, type))) {
        return false;
    }
    return ensure(s, bytes_equal(child_bytes(got, KMIP_TAG_CERTIFICATE_VALUE), der),
                  "Get returned another certificate");
}

static bool request_register_and_get(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes der;
    if (!local_ok(s, local_certificate_request(s, local_rsa(), "kmipkit-interop-request",
                                               &der))) {
        return false;
    }
    kmip_item *object = keep_item(s, kmip_item_structure(KMIP_TAG_CERTIFICATE_REQUEST));
    kmip_item_add(object, kmip_item_enumeration(KMIP_TAG_CERTIFICATE_REQUEST_TYPE,
                                                KMIP_CERTIFICATE_REQUEST_TYPE_PKCS_10));
    kmip_item_add(object, kmip_item_bytes(KMIP_TAG_CERTIFICATE_REQUEST_VALUE, der.data, der.len));
    const char *id = NULL;
    const kmip_item *got = NULL;
    if (!kit_register(s, object, NULL, &id) || !kit_get(s, id, &got) ||
        !expect_object(s, got, KMIP_TAG_CERTIFICATE_REQUEST)) {
        return false;
    }
    uint32_t type = child_enumeration(got, KMIP_TAG_CERTIFICATE_REQUEST_TYPE);
    if (!ensure(s, type == KMIP_CERTIFICATE_REQUEST_TYPE_PKCS_10,
                "the Certificate Request Type is %s",
                enum_name(s, KMIP_TAG_CERTIFICATE_REQUEST_TYPE, type))) {
        return false;
    }
    return ensure(s, bytes_equal(child_bytes(got, KMIP_TAG_CERTIFICATE_REQUEST_VALUE), der),
                  "Get returned another certificate request");
}

/* An extension value: the standard defines no Opaque Data Type. It is not a
 * number of KMIP, so kmipkit_constants.h has no name for it. */
static const uint32_t VENDOR_OPAQUE_DATA_TYPE = 0x80000001u;

static bool opaque_register_and_get(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes value = kit_bytes(s, 21, 100);
    kmip_item *object = keep_item(s, kmip_item_structure(KMIP_TAG_OPAQUE_OBJECT));
    kmip_item_add(object,
                  kmip_item_enumeration(KMIP_TAG_OPAQUE_DATA_TYPE, VENDOR_OPAQUE_DATA_TYPE));
    kmip_item_add(object, kmip_item_bytes(KMIP_TAG_OPAQUE_DATA_VALUE, value.data, value.len));
    const char *id = NULL;
    const kmip_item *got = NULL;
    if (!kit_register(s, object, NULL, &id) || !kit_get(s, id, &got) ||
        !expect_object(s, got, KMIP_TAG_OPAQUE_OBJECT)) {
        return false;
    }
    if (!ensure(s, bytes_equal(child_bytes(got, KMIP_TAG_OPAQUE_DATA_VALUE), value),
                "Get returned other data")) {
        return false;
    }
    uint32_t type = child_enumeration(got, KMIP_TAG_OPAQUE_DATA_TYPE);
    return ensure(s, type == VENDOR_OPAQUE_DATA_TYPE, "the Opaque Data Type is 0x%08X",
                  (unsigned)type);
}

/* The Integer `tag` directly inside `parent`; -1 if there is none. */
static int32_t child_integer(const kmip_item *parent, uint32_t tag)
{
    int32_t value = -1;
    kmip_item_get_integer(kmip_item_child(parent, tag), &value);
    return value;
}

static bool split_register_and_get(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes material = kit_bytes(s, 22, 32);
    kmip_item *object = keep_item(s, kmip_item_structure(KMIP_TAG_SPLIT_KEY));
    kmip_item_add(object, kmip_item_integer(KMIP_TAG_SPLIT_KEY_PARTS, 3));
    kmip_item_add(object, kmip_item_integer(KMIP_TAG_KEY_PART_IDENTIFIER, 1));
    kmip_item_add(object, kmip_item_integer(KMIP_TAG_SPLIT_KEY_THRESHOLD, 3));
    kmip_item_add(object,
                  kmip_item_enumeration(KMIP_TAG_SPLIT_KEY_METHOD, KMIP_SPLIT_KEY_METHOD_XOR));
    kmip_item_add(object, make_key_block(KMIP_KEY_FORMAT_TYPE_RAW, material,
                                         KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 256));
    const char *id = NULL;
    const kmip_item *got = NULL;
    if (!kit_register(s, object,
                      kit_key_attributes(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 256, CIPHER_USAGE),
                      &id) ||
        !kit_get(s, id, &got) || !expect_object(s, got, KMIP_TAG_SPLIT_KEY)) {
        return false;
    }
    int32_t parts = child_integer(got, KMIP_TAG_SPLIT_KEY_PARTS);
    int32_t part = child_integer(got, KMIP_TAG_KEY_PART_IDENTIFIER);
    int32_t threshold = child_integer(got, KMIP_TAG_SPLIT_KEY_THRESHOLD);
    uint32_t method = child_enumeration(got, KMIP_TAG_SPLIT_KEY_METHOD);
    /* The Rust verifier prints the whole Split Key here, with its key
     * material masked; the values compared say the same. */
    if (!ensure(s, parts == 3 && part == 1 && threshold == 3 && method == KMIP_SPLIT_KEY_METHOD_XOR,
                "the split key came back with other values: Split Key Parts %d, Key Part "
                "Identifier %d, Split Key Threshold %d, Split Key Method %s",
                (int)parts, (int)part, (int)threshold,
                enum_name(s, KMIP_TAG_SPLIT_KEY_METHOD, method))) {
        return false;
    }
    kmip_bytes bytes;
    if (!kit_block_bytes(s, kmip_item_child(got, KMIP_TAG_KEY_BLOCK), &bytes)) {
        return false;
    }
    return ensure(s, bytes_equal(bytes, material), "Get returned other key material");
}

static bool pgp_create_get_register(session *s, const void *argument)
{
    (void)argument;
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 2048);
    kmip_attributes_add_name(attributes, new_name(s), 0);
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_PGP_KEY;
    request.attributes = attributes;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    if (!GO(s, "Create", kmip_create, &request, &created)) {
        return false;
    }
    const char *id = created.unique_identifier.text;
    track(s, id);
    const kmip_item *key = NULL;
    if (!kit_get(s, id, &key) || !expect_object(s, key, KMIP_TAG_PGP_KEY)) {
        return false;
    }
    int32_t version = child_integer(key, KMIP_TAG_PGP_KEY_VERSION);
    note(s, "PGP Key Version %d, key block format %s", (int)version,
         format_name(s, format_of(kmip_item_child(key, KMIP_TAG_KEY_BLOCK))));
    const char *copy = NULL;
    const kmip_item *again = NULL;
    if (!kit_register(s, key, NULL, &copy) || !kit_get(s, copy, &again) ||
        !expect_object(s, again, KMIP_TAG_PGP_KEY)) {
        return false;
    }
    int32_t copied = child_integer(again, KMIP_TAG_PGP_KEY_VERSION);
    const kmip_item *material = kit_key_material(kit_key_block(key));
    const kmip_item *copied_material = kit_key_material(kit_key_block(again));
    return ensure(s, copied == version, "the registered copy has PGP Key Version %d",
                  (int)copied) &&
           ensure(s,
                  material == NULL ? copied_material == NULL
                                   : item_equal(copied_material, material),
                  "the registered copy has other key material");
}

/* A public key of RFC 4880, with the name `kmipkit-interop`: a new one, of
 * nobody. */
static const char OPENPGP[] =
    "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"
    "\n"
    "mQENBGs08xkBCAC5XWQtrUWdhRbApIeX+gzKvIuT+95qc7iJ+I2D/vEvbLRwAhTx\n"
    "91y3/4dBs/6m8Na0doB8/MuUOkwK2IpqjcXZF+nYahly7iFCH4dWxe09hKEokgj5\n"
    "pBhcPEi6OLJjmP74A54uzIq8+EwYPoRyVVn+po70d1nzfpMYrweVmbf2zQGZiwRZ\n"
    "rdevS0eAvhWvbYrC+8YkprsR+53BR1quuf0ZYOdTIYoRTn2yWyKHmf92Z2Zo13Ys\n"
    "R1dDDGIhNgNdzVTz0W3xx7JNAexss2cNhOVwFqQKMpxKxoS9wkicJcanHucsblS/\n"
    "vnITE39SwcXW9ksn9ZrovErmrYK/XeQXer8bABEBAAG0D2ttaXBraXQtaW50ZXJv\n"
    "cIkBTgQTAQoAOBYhBK/zfNXaXgikxy6BI6V7fzY34IxYBQJrNPMZAhsDBQsJCAcC\n"
    "BhUKCQgLAgQWAgMBAh4BAheAAAoJEKV7fzY34IxY7j4IAI3QZ5HxgL8Vf4xKR5kQ\n"
    "T1fk5+hXSnYOfZwGki3IkoaWS8skQIeko2B9HA2INBq7lIOlkijG2NPrY4Lm4y4V\n"
    "QjX8YPpKMXXVoYssZqi8u52758xnkizG3cd2RSNy1BXUCXl8BIUc8nxgWciHgkve\n"
    "qm4jafeZqHHkZ95oen61gYxfhHpCEhDT+h9h87jFTBcCNIq8eFXU33INfa0WAgIu\n"
    "pmSws92NvWtrQyTbyFg/qaJQVbFBzN9xOla/v/ZT28BlacFbC/CGUgNxK08iAQzp\n"
    "bhvrrAN3nhWtA15Fms+72Kq4CW9T3Jg0jrLAGYWURSLirvL9Xnt1kwhP007pHWsh\n"
    "8qQ=\n"
    "=1heq\n"
    "-----END PGP PUBLIC KEY BLOCK-----";

/* The packets of an OpenPGP key, armored or not. A server may write the armor
 * again: other lines, other headers, no checksum (RFC 9580, 6.1). */
static kmip_bytes openpgp_packets(session *s, kmip_bytes key)
{
    static const char BEGIN[] = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
    char *copy = keep_new(s, key.len + 1);
    if (key.len > 0) {
        memcpy(copy, key.data, key.len);
    }
    copy[key.len] = '\0';
    const char *text = copy;
    text += strspn(text, " \t\r\n");
    if (strncmp(text, BEGIN, sizeof BEGIN - 1) != 0) {
        return key;
    }
    uint8_t *packets = keep_new(s, strlen(text) + 1);
    int len = 0, more = 0;
    EVP_ENCODE_CTX *decoder = EVP_ENCODE_CTX_new();
    EVP_DecodeInit(decoder);
    while (*text != '\0') {
        text += strspn(text, " \t\r\n");
        const size_t line = strcspn(text, "\r\n");
        if (strncmp(text, "-----", 5) != 0 && *text != '=' && memchr(text, ':', line) == NULL &&
            EVP_DecodeUpdate(decoder, packets + len, &more, (const uint8_t *)text, (int)line) >= 0) {
            len += more;
        }
        text += line;
    }
    if (EVP_DecodeFinal(decoder, packets + len, &more) == 1) {
        len += more;
    }
    EVP_ENCODE_CTX_free(decoder);
    return (kmip_bytes){packets, (size_t)len};
}

static bool pgp_register_made_here(session *s, const void *argument)
{
    (void)argument;
    const uint32_t rsa = KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA;
    const kmip_bytes made = {(const uint8_t *)OPENPGP, sizeof OPENPGP - 1};
    kmip_item *object = keep_item(s, kmip_item_structure(KMIP_TAG_PGP_KEY));
    kmip_item_add(object, kmip_item_integer(KMIP_TAG_PGP_KEY_VERSION, 4));
    kmip_item_add(object, make_key_block(KMIP_KEY_FORMAT_TYPE_RAW, made, rsa, 2048));
    const char *id = NULL;
    const kmip_item *got = NULL;
    kmip_bytes key;
    return kit_register(s, object, kit_key_attributes(s, rsa, 2048, VERIFY), &id) &&
           kit_get(s, id, &got) && expect_object(s, got, KMIP_TAG_PGP_KEY) &&
           ensure(s, child_integer(got, KMIP_TAG_PGP_KEY_VERSION) == 4,
                  "the key returned has PGP Key Version %d",
                  (int)child_integer(got, KMIP_TAG_PGP_KEY_VERSION)) &&
           ensure(s,
                  kit_key_bytes(s, got, &key) &&
                      bytes_equal(openpgp_packets(s, key), openpgp_packets(s, made)),
                  "the key returned is not the key that was stored");
}

static void object_types(session *s)
{
    const area AREA = AREA_OBJECT_TYPE;

    /* [managed-objects/symmetric-key/create-and-get]
     * Get gives a Symmetric Key for a key that the server made.
     * KMIP: Symmetric Key (2.9 in 2.0 and 2.1, 2.2.9 in 3.0); Create (6.1.8).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA, "Symmetric Key", "Create and Get", "Create (Symmetric Key, AES-256); Get",
          symmetric_create_and_get, NULL);
    /* [managed-objects/symmetric-key/register-and-get]
     * Get gives the same bytes that were registered.
     * KMIP: Symmetric Key (2.9 in 2.0 and 2.1, 2.2.9 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in
     * 2.1, 6.1.50 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <SymmetricKey>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="Raw"/>
     *         <KeyValue>
     *           <KeyMaterial type="ByteString" value="(32 bytes)"/>
     *         </KeyValue>
     *         <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *         <CryptographicLength type="Integer" value="256"/>
     *       </KeyBlock>
     *     </SymmetricKey>
     *   </RequestPayload> */
    check(s, AREA, "Symmetric Key", "Register and Get", "Register (Symmetric Key, Raw); Get",
          symmetric_register_and_get, NULL);

    /* [managed-objects/secret-data/register-and-get]
     * Get gives the same Secret Data, a password: its type and its bytes.
     * KMIP: Secret Data (2.7 in 2.0 and 2.1, 2.2.7 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
     * 6.1.50 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SecretData"/>
     *     <Attributes>
     *       <CryptographicUsageMask type="Integer" value="DeriveKey"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <SecretData>
     *       <SecretDataType type="Enumeration" value="Password"/>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="Raw"/>
     *         <KeyValue>
     *           <KeyMaterial type="ByteString" value="(26 bytes)"/>
     *         </KeyValue>
     *       </KeyBlock>
     *     </SecretData>
     *   </RequestPayload> */
    check(s, AREA, "Secret Data", "Register and Get",
          "Register (Secret Data, Password, Raw); Get", secret_register_and_get, NULL);
    /* [managed-objects/secret-data/create-and-get]
     * The server makes a secret of 256 bits, and Get gives it as Secret Data of 32 bytes.
     * It makes 2 checks: Secret Data | Secret Data (Create).
     * KMIP: Secret Data (2.7 in 2.0 and 2.1, 2.2.7 in 3.0); Create (6.1.8).
     * It sends, in KMIP 2.1, for Secret Data:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SecretData"/>
     *     <Attributes>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="DeriveKey"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA, "Secret Data", "Create and Get",
          "Create (Secret Data, Cryptographic Length 256); Get", secret_create_and_get, NULL);
    also(s, AREA_KEY_GENERATION, "Secret Data (Create)");

    /* [managed-objects/private-key/create-key-pair-and-get]
     * Get gives the private key of a pair that the server made, and it is that of its public key.
     * It makes 2 checks: Private Key | Public Key.
     * KMIP: Private Key (2.5 in 2.0 and 2.1, 2.2.5 in 3.0); Create Key Pair (6.1.9 in 2.0 and 2.1,
     * 6.1.11 in 3.0).
     * It sends, in KMIP 2.1, for Private Key:
     *   <Operation type="Enumeration" value="CreateKeyPair"/>
     *   <RequestPayload>
     *     <CommonAttributes>
     *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *       <CryptographicLength type="Integer" value="2048"/>
     *     </CommonAttributes>
     *     <PrivateKeyAttributes>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0-private"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *       <CryptographicUsageMask type="Integer" value="Sign"/>
     *     </PrivateKeyAttributes>
     *     <PublicKeyAttributes>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0-public"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *       <CryptographicUsageMask type="Integer" value="Verify"/>
     *     </PublicKeyAttributes>
     *   </RequestPayload> */
    check(s, AREA, "Private Key", "Create Key Pair and Get",
          "Create Key Pair (RSA 2048); Get the private key", private_create_and_get, NULL);
    also(s, AREA, "Public Key");
    /* [managed-objects/private-key/register-and-get]
     * Get gives the same private key that was registered.
     * KMIP: Private Key (2.5 in 2.0 and 2.1, 2.2.5 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
     * 6.1.50 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="PrivateKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *       <CryptographicLength type="Integer" value="2048"/>
     *       <CryptographicUsageMask type="Integer" value="Sign Decrypt UnwrapKey"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <PrivateKey>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="PKCS_8"/>
     *         <KeyValue>
     *           <KeyMaterial type="ByteString" value="(1217 bytes)"/>
     *         </KeyValue>
     *         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *         <CryptographicLength type="Integer" value="2048"/>
     *       </KeyBlock>
     *     </PrivateKey>
     *   </RequestPayload> */
    check(s, AREA, "Private Key", "Register and Get",
          "Register (Private Key, RSA 2048, PKCS#8); Get", private_register_and_get, NULL);
    /* [managed-objects/public-key]
     * Get gives the same public key that was registered.
     * KMIP: Public Key (2.6 in 2.0 and 2.1, 2.2.6 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
     * 6.1.50 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="PublicKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *       <CryptographicLength type="Integer" value="2048"/>
     *       <CryptographicUsageMask type="Integer" value="Verify Encrypt WrapKey"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <PublicKey>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="X_509"/>
     *         <KeyValue>
     *           <KeyMaterial type="ByteString" value="(294 bytes)"/>
     *         </KeyValue>
     *         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *         <CryptographicLength type="Integer" value="2048"/>
     *       </KeyBlock>
     *     </PublicKey>
     *   </RequestPayload> */
    check(s, AREA, "Public Key", "Register and Get",
          "Register (Public Key, RSA 2048, SubjectPublicKeyInfo as X.509); Get",
          public_register_and_get, NULL);

    /* [managed-objects/certificate]
     * Get gives the same X.509 certificate that was registered, byte for byte.
     * It makes 2 checks: Certificate | Certificate: X.509.
     * KMIP: Certificate (2.1 in 2.0 and 2.1, 2.2.1 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
     * 6.1.50 in 3.0).
     * It sends, in KMIP 2.1, for Certificate:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="Certificate"/>
     *     <Attributes>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <Certificate>
     *       <CertificateType type="Enumeration" value="X_509"/>
     *       <CertificateValue type="ByteString" value="(bytes)"/>
     *     </Certificate>
     *   </RequestPayload> */
    check(s, AREA, "Certificate", "Register and Get", "Register (Certificate, X.509 DER); Get",
          certificate_register_and_get, NULL);
    also(s, AREA_KEY_FORMAT, "Certificate: X.509");

    /* [managed-objects/certificate-request]
     * Get gives the same PKCS#10 request that was registered, byte for byte.
     * It makes 2 checks: Certificate Request | Certificate Request: PKCS#10.
     * KMIP: Certificate Request (2.2 in 2.0 and 2.1, 2.2.2 in 3.0); Register (6.1.39 in 2.0, 6.1.43
     * in 2.1, 6.1.50 in 3.0).
     * It sends, in KMIP 2.1, for Certificate Request:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="CertificateRequest"/>
     *     <Attributes>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <CertificateRequest>
     *       <CertificateRequestType type="Enumeration" value="PKCS_10"/>
     *       <CertificateRequestValue type="ByteString" value="(667 bytes)"/>
     *     </CertificateRequest>
     *   </RequestPayload> */
    check(s, AREA, "Certificate Request", "Register and Get",
          "Register (Certificate Request, PKCS#10 DER); Get", request_register_and_get, NULL);
    also(s, AREA_KEY_FORMAT, "Certificate Request: PKCS#10");

    /* [managed-objects/opaque-object]
     * Get gives the same bytes that were registered, and their type, which is of a vendor.
     * KMIP: Opaque Object (2.3 in 2.0 and 2.1, 2.2.3 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in
     * 2.1, 6.1.50 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="OpaqueObject"/>
     *     <Attributes>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <OpaqueObject>
     *       <OpaqueDataType type="Enumeration" value="0x80000001"/>
     *       <OpaqueDataValue type="ByteString" value="(100 bytes)"/>
     *     </OpaqueObject>
     *   </RequestPayload> */
    check(s, AREA, "Opaque Object", "Register and Get",
          "Register (Opaque Object, a vendor Opaque Data Type); Get", opaque_register_and_get,
          NULL);

    /* [managed-objects/split-key/register-and-get]
     * Get gives the same part of a key that was registered: which one it is, of how many, the
     * threshold and its bytes.
     * KMIP: Split Key (2.8 in 2.0 and 2.1, 2.2.8 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
     * 6.1.50 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SplitKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <SplitKey>
     *       <SplitKeyParts type="Integer" value="3"/>
     *       <KeyPartIdentifier type="Integer" value="1"/>
     *       <SplitKeyThreshold type="Integer" value="3"/>
     *       <SplitKeyMethod type="Enumeration" value="XOR"/>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="Raw"/>
     *         <KeyValue>
     *           <KeyMaterial type="ByteString" value="(32 bytes)"/>
     *         </KeyValue>
     *         <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *         <CryptographicLength type="Integer" value="256"/>
     *       </KeyBlock>
     *     </SplitKey>
     *   </RequestPayload> */
    check(s, AREA, "Split Key", "Register and Get",
          "Register (Split Key: part 1 of 3, threshold 3, XOR, Raw key block); Get",
          split_register_and_get, NULL);

    /* [managed-objects/pgp-key/create-get-and-register-what-get]
     * The server makes a PGP key, and what Get gives of it can be registered again as it came.
     * KMIP: PGP Key (2.4 in 2.0 and 2.1, 2.2.4 in 3.0); Create (6.1.8).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="PGPKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *       <CryptographicLength type="Integer" value="2048"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA, "PGP Key", "Create, Get, and Register what Get returned",
          "Create (PGP Key, RSA 2048); Get; Register (PGP Key, the same key block); Get",
          pgp_create_get_register, NULL);
    /* [managed-objects/pgp-key/register-a-key-block-made-here]
     * The server takes a PGP key whose bytes it is not asked to understand.
     * KMIP: PGP Key (2.4 in 2.0 and 2.1, 2.2.4 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
     * 6.1.50 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="PGPKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *       <CryptographicLength type="Integer" value="2048"/>
     *       <CryptographicUsageMask type="Integer" value="Verify"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <PGPKey>
     *       <PGPKeyVersion type="Integer" value="4"/>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="Raw"/>
     *         <KeyValue>
     *           <KeyMaterial type="ByteString" value="(928 bytes)"/>
     *         </KeyValue>
     *         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *         <CryptographicLength type="Integer" value="2048"/>
     *       </KeyBlock>
     *     </PGPKey>
     *   </RequestPayload> */
    check(s, AREA, "PGP Key", "Register a key block made here",
          "Register (PGP Key, version 4, an ASCII-armored public key of RFC 4880); Get, which "
          "gives the same key",
          pgp_register_made_here, NULL);
}

/* ---- Base objects ------------------------------------------------------------------ */

static bool vendor_attribute(session *s, const void *argument)
{
    (void)argument;
    /* A vendor attribute travels as an Attribute structure. */
    kmip_item *vendor = keep_item(s, kmip_item_structure(KMIP_TAG_ATTRIBUTE));
    kmip_item_add(vendor, kmip_item_text(KMIP_TAG_VENDOR_IDENTIFICATION, "kmipkit"));
    kmip_item_add(vendor, kmip_item_text(KMIP_TAG_ATTRIBUTE_NAME, "interop-note"));
    kmip_item_add(vendor, kmip_item_text(KMIP_TAG_ATTRIBUTE_VALUE, "set by the client"));

    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE);
    kmip_attributes_add_item(attributes, kmip_item_clone(vendor));
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    if (!GO(s, "Create", kmip_create, &request, &created)) {
        return false;
    }
    const char *id = created.unique_identifier.text;
    track(s, id);

    kmip_item *reference = keep_item(s, kmip_item_structure(KMIP_TAG_ATTRIBUTE_REFERENCE));
    kmip_item_add(reference, kmip_item_text(KMIP_TAG_VENDOR_IDENTIFICATION, "kmipkit"));
    kmip_item_add(reference, kmip_item_text(KMIP_TAG_ATTRIBUTE_NAME, "interop-note"));
    const kmip_item *references[] = {reference};
    kmip_get_attributes_request asked = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    asked.unique_identifier.text = id;
    asked.attribute_references.items = references;
    asked.attribute_references.count = 1;
    kmip_get_attributes_response answer = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    if (!GO(s, "Get Attributes", kmip_get_attributes, &asked, &answer)) {
        return false;
    }
    item_array found = kit_attribute_array(s, answer.attributes);
    return ensure(s, items_contain(found, vendor), "Get Attributes returned %s",
                  items_line(s, found));
}

static bool credential_in_header(session *s, const void *argument)
{
    (void)argument;
    kmip_item *credential = keep_item(s, kmip_item_structure(KMIP_TAG_CREDENTIAL));
    kmip_item_add(credential, kmip_item_enumeration(KMIP_TAG_CREDENTIAL_TYPE,
                                                    KMIP_CREDENTIAL_TYPE_USERNAME_AND_PASSWORD));
    kmip_item *value = kmip_item_structure(KMIP_TAG_CREDENTIAL_VALUE);
    kmip_item_add(value, kmip_item_text(KMIP_TAG_USERNAME, "kmipkit-interop-user"));
    kmip_item_add(value,
                  kmip_item_text(KMIP_TAG_PASSWORD,
                                 "not checked by a server that trusts the certificate"));
    kmip_item_add(credential, value);
    if (!session_with_credential(s, credential)) {
        return false;
    }
    static const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_SERVER_INFORMATION};
    kmip_query_request request = KMIP_QUERY_REQUEST_INIT;
    request.query_functions.items = functions;
    request.query_functions.count = 1;
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    bool answered = GO(s, "Query", kmip_query, &request, &answer);
    /* The next check does not inherit the credential. */
    session_reconnect(s);
    return answered;
}

static bool device_in_header(session *s, const void *argument)
{
    (void)argument;
    kmip_item *credential = keep_item(s, kmip_item_structure(KMIP_TAG_CREDENTIAL));
    kmip_item_add(credential,
                  kmip_item_enumeration(KMIP_TAG_CREDENTIAL_TYPE, KMIP_CREDENTIAL_TYPE_DEVICE));
    kmip_item *value = kmip_item_structure(KMIP_TAG_CREDENTIAL_VALUE);
    kmip_item_add(value, kmip_item_text(KMIP_TAG_DEVICE_SERIAL_NUMBER, "kmipkit-interop-serial"));
    kmip_item_add(value,
                  kmip_item_text(KMIP_TAG_PASSWORD,
                                 "not checked by a server that trusts the certificate"));
    kmip_item_add(value, kmip_item_text(KMIP_TAG_DEVICE_IDENTIFIER, "kmipkit-interop-device"));
    kmip_item_add(value, kmip_item_text(KMIP_TAG_NETWORK_IDENTIFIER, "kmipkit-interop-network"));
    kmip_item_add(value, kmip_item_text(KMIP_TAG_MACHINE_IDENTIFIER, "kmipkit-interop-machine"));
    kmip_item_add(value, kmip_item_text(KMIP_TAG_MEDIA_IDENTIFIER, "kmipkit-interop-media"));
    kmip_item_add(credential, value);
    if (!session_with_credential(s, credential)) {
        return false;
    }
    static const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_SERVER_INFORMATION};
    kmip_query_request request = KMIP_QUERY_REQUEST_INIT;
    request.query_functions.items = functions;
    request.query_functions.count = 1;
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    bool answered = GO(s, "Query", kmip_query, &request, &answer);
    /* The next check does not inherit the credential. */
    session_reconnect(s);
    return answered;
}

static bool no_credential(session *s, const void *argument)
{
    (void)argument;
    if (option("username") == NULL) {
        note(s, "no request of this run has a Credential (no --username)");
    }
    reach r = {0};
    r.no_credential = true;
    session_reach(s, r);
    static const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_SERVER_INFORMATION};
    kmip_query_request request = KMIP_QUERY_REQUEST_INIT;
    request.query_functions.items = functions;
    request.query_functions.count = 1;
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    return GO(s, "Query", kmip_query, &request, &answer);
}

static bool nonce_from_client(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes material = kit_bytes(s, 24, 32);
    const char *id = NULL;
    if (!kit_register_symmetric(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, material, CIPHER_USAGE,
                                &id)) {
        return false;
    }
    kmip_bytes plaintext = text_bytes("the nonce is the client's");
    kmip_bytes iv = kit_bytes(s, 25, 12);
    kmip_encrypt_request request = KMIP_ENCRYPT_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.data = data_of(plaintext);
    request.cryptographic_parameters =
        kit_mode(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, KMIP_BLOCK_CIPHER_MODE_GCM, 0);
    request.iv_counter_nonce = iv;
    kmip_encrypt_response encrypted = KMIP_ENCRYPT_RESPONSE_INIT;
    if (!GO(s, "Encrypt", kmip_encrypt, &request, &encrypted)) {
        return false;
    }
    kmip_bytes ciphertext, tag;
    if (!local_ok(s, local_seal(s, local_aes_gcm(material), material, iv, text_bytes(""),
                                plaintext, &ciphertext, &tag))) {
        return false;
    }
    if (!ensure(s, bytes_equal(encrypted.data, ciphertext),
                "the ciphertext is not AES-GCM under the IV the client gave")) {
        return false;
    }
    return ensure(s, bytes_equal(encrypted.authenticated_encryption_tag, tag),
                  "the tag is not the one OpenSSL computes");
}

static bool additional_data(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes material = kit_bytes(s, 26, 32);
    const char *id = NULL;
    if (!kit_register_symmetric(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, material, CIPHER_USAGE,
                                &id)) {
        return false;
    }
    kmip_bytes plaintext = text_bytes("bound to its header");
    kmip_bytes aad = text_bytes("header");
    kmip_encrypt_request request = KMIP_ENCRYPT_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.data = data_of(plaintext);
    request.cryptographic_parameters = gcm_random_iv(s);
    request.authenticated_encryption_additional_data = aad;
    kmip_encrypt_response encrypted = KMIP_ENCRYPT_RESPONSE_INIT;
    if (!GO(s, "Encrypt", kmip_encrypt, &request, &encrypted)) {
        return false;
    }
    kmip_bytes ciphertext = encrypted.data;
    kmip_bytes iv = encrypted.iv_counter_nonce;
    kmip_bytes tag = encrypted.authenticated_encryption_tag;
    if (!ensure(s, ciphertext.data != NULL, "no Data") ||
        !ensure(s, iv.data != NULL, "no IV/Counter/Nonce") ||
        !ensure(s, tag.data != NULL, "no Authenticated Encryption Tag") ||
        !is_sealed(s, iv, tag)) {
        return false;
    }
    kmip_bytes opened = {NULL, 0};
    bool could = local_open(s, local_aes_gcm(material), material, iv, aad, ciphertext, tag,
                            &opened);
    ERR_clear_error();
    if (!ensure(s, could && bytes_equal(opened, plaintext),
                "OpenSSL cannot open the ciphertext with the same additional data")) {
        return false;
    }
    kmip_decrypt_request again = KMIP_DECRYPT_REQUEST_INIT;
    again.unique_identifier.text = id;
    again.data = data_of(ciphertext);
    again.cryptographic_parameters =
        kit_mode(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, KMIP_BLOCK_CIPHER_MODE_GCM, 0);
    again.iv_counter_nonce = iv;
    again.authenticated_encryption_tag = tag;
    again.authenticated_encryption_additional_data = aad;
    kmip_decrypt_response same = KMIP_DECRYPT_RESPONSE_INIT;
    if (!GO(s, "Decrypt with the same additional data", kmip_decrypt, &again, &same) ||
        !ensure(s, bytes_equal(same.data, plaintext), "Decrypt returned other data")) {
        return false;
    }
    again.authenticated_encryption_additional_data = text_bytes("another header");
    kmip_decrypt_response decrypted = KMIP_DECRYPT_RESPONSE_INIT;
    if (GO(s, "Decrypt with other additional data", kmip_decrypt, &again, &decrypted)) {
        return fail_wrong(s, "Decrypt accepted other additional data");
    }
    if (!was_refused(s)) {
        return false;
    }
    note(s, "Decrypt with other additional data: %s", refusal_reason(s));
    forgive(s);
    return true;
}

static bool hash_in_parts(session *s, const void *argument)
{
    (void)argument;
    crypto_parameters sha256 = {0};
    sha256.hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256;
    const kmip_item *parameters = kit_parameters(s, &sha256);

    kmip_hash_request first_request = KMIP_HASH_REQUEST_INIT;
    first_request.cryptographic_parameters = parameters;
    first_request.data = data_of(text_bytes("a"));
    first_request.init_indicator = &YES;
    kmip_hash_response first = KMIP_HASH_RESPONSE_INIT;
    if (!GO(s, "Hash (Init)", kmip_hash, &first_request, &first)) {
        return false;
    }
    kmip_bytes correlation = first.correlation_value;
    if (!ensure(s, correlation.data != NULL, "no Correlation Value after Init Indicator")) {
        return false;
    }
    kmip_hash_request middle_request = KMIP_HASH_REQUEST_INIT;
    middle_request.cryptographic_parameters = parameters;
    middle_request.data = data_of(text_bytes("b"));
    middle_request.correlation_value = correlation;
    kmip_hash_response middle = KMIP_HASH_RESPONSE_INIT;
    if (!GO(s, "Hash (middle)", kmip_hash, &middle_request, &middle)) {
        return false;
    }
    if (middle.correlation_value.data != NULL) {
        correlation = middle.correlation_value;
    }
    kmip_hash_request last_request = KMIP_HASH_REQUEST_INIT;
    last_request.cryptographic_parameters = parameters;
    last_request.data = data_of(text_bytes("c"));
    last_request.correlation_value = correlation;
    last_request.final_indicator = &YES;
    kmip_hash_response last = KMIP_HASH_RESPONSE_INIT;
    if (!GO(s, "Hash (Final)", kmip_hash, &last_request, &last)) {
        return false;
    }
    kmip_bytes expected;
    if (!local_ok(s, local_hashed(s, KMIP_HASHING_ALGORITHM_SHA_256, text_bytes("abc"),
                                  &expected))) {
        return false;
    }
    return ensure(s, bytes_equal(last.data, expected),
                  "the digest of the parts is not SHA-256 of the whole");
}

static bool mac_in_parts(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes material = kit_bytes(s, 27, 32);
    const char *id = NULL;
    if (!kit_register_symmetric(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA256, material, MAC_USAGE,
                                &id)) {
        return false;
    }
    const kmip_item *parameters = kit_padded(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA256, 0, 0);

    kmip_mac_request first_request = KMIP_MAC_REQUEST_INIT;
    first_request.unique_identifier.text = id;
    first_request.data = data_of(text_bytes("one "));
    first_request.cryptographic_parameters = parameters;
    first_request.init_indicator = &YES;
    kmip_mac_response first = KMIP_MAC_RESPONSE_INIT;
    if (!GO(s, "MAC (Init)", kmip_mac, &first_request, &first)) {
        return false;
    }
    kmip_bytes correlation = first.correlation_value;
    if (!ensure(s, correlation.data != NULL, "no Correlation Value after Init Indicator")) {
        return false;
    }
    kmip_mac_request middle_request = KMIP_MAC_REQUEST_INIT;
    middle_request.unique_identifier.text = id;
    middle_request.data = data_of(text_bytes("two "));
    middle_request.cryptographic_parameters = parameters;
    middle_request.correlation_value = correlation;
    kmip_mac_response middle = KMIP_MAC_RESPONSE_INIT;
    if (!GO(s, "MAC (middle)", kmip_mac, &middle_request, &middle)) {
        return false;
    }
    if (middle.correlation_value.data != NULL) {
        correlation = middle.correlation_value;
    }
    kmip_mac_request last_request = KMIP_MAC_REQUEST_INIT;
    last_request.unique_identifier.text = id;
    last_request.data = data_of(text_bytes("three"));
    last_request.cryptographic_parameters = parameters;
    last_request.correlation_value = correlation;
    last_request.final_indicator = &YES;
    kmip_mac_response last = KMIP_MAC_RESPONSE_INIT;
    if (!GO(s, "MAC (Final)", kmip_mac, &last_request, &last)) {
        return false;
    }
    kmip_bytes expected;
    if (!local_ok(s, local_hmac(s, KMIP_HASHING_ALGORITHM_SHA_256, material,
                                text_bytes("one two three"), &expected))) {
        return false;
    }
    return ensure(s, bytes_equal(last.mac_data, expected),
                  "the MAC of the parts is not the MAC of the whole");
}

/* What an absent Data of a response adds to the parts joined: nothing. */
static kmip_bytes or_empty(kmip_bytes bytes)
{
    return bytes.data != NULL ? bytes : text_bytes("");
}

static bool cipher_in_parts(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes material = kit_bytes(s, 28, 32);
    const char *id = NULL;
    if (!kit_register_symmetric(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, material, CIPHER_USAGE,
                                &id)) {
        return false;
    }
    kmip_bytes iv = kit_bytes(s, 29, 16);
    const kmip_item *parameters = kit_mode(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES,
                                           KMIP_BLOCK_CIPHER_MODE_CBC, KMIP_PADDING_METHOD_PKCS5);
    kmip_bytes head = kit_bytes(s, 30, 32), tail = kit_bytes(s, 31, 20);

    kmip_encrypt_request first_request = KMIP_ENCRYPT_REQUEST_INIT;
    first_request.unique_identifier.text = id;
    first_request.data = data_of(head);
    first_request.cryptographic_parameters = parameters;
    first_request.iv_counter_nonce = iv;
    first_request.init_indicator = &YES;
    kmip_encrypt_response first = KMIP_ENCRYPT_RESPONSE_INIT;
    if (!GO(s, "Encrypt (Init)", kmip_encrypt, &first_request, &first)) {
        return false;
    }
    if (!ensure(s, first.correlation_value.data != NULL,
                "no Correlation Value after Init Indicator")) {
        return false;
    }
    kmip_encrypt_request last_request = KMIP_ENCRYPT_REQUEST_INIT;
    last_request.unique_identifier.text = id;
    last_request.data = data_of(tail);
    last_request.cryptographic_parameters = parameters;
    last_request.correlation_value = first.correlation_value;
    last_request.final_indicator = &YES;
    kmip_encrypt_response last = KMIP_ENCRYPT_RESPONSE_INIT;
    if (!GO(s, "Encrypt (Final)", kmip_encrypt, &last_request, &last)) {
        return false;
    }
    kmip_bytes ciphertext = joined(s, or_empty(first.data), or_empty(last.data));
    kmip_bytes whole = joined(s, head, tail);
    kmip_bytes expected;
    if (!local_ok(s, local_crypt(s, EVP_aes_256_cbc(), true, material, iv, whole, true,
                                 &expected))) {
        return false;
    }
    if (!ensure(s, bytes_equal(ciphertext, expected),
                "the ciphertext of the parts is not the ciphertext of the whole")) {
        return false;
    }

    /* The ciphertext is the expected one: 64 bytes, split after two blocks. */
    kmip_bytes encrypted_head = bytes_of(ciphertext.data, 32);
    kmip_bytes encrypted_tail = bytes_of(ciphertext.data + 32, ciphertext.len - 32);
    kmip_decrypt_request first_back = KMIP_DECRYPT_REQUEST_INIT;
    first_back.unique_identifier.text = id;
    first_back.data = data_of(encrypted_head);
    first_back.cryptographic_parameters = parameters;
    first_back.iv_counter_nonce = iv;
    first_back.init_indicator = &YES;
    kmip_decrypt_response first_plain = KMIP_DECRYPT_RESPONSE_INIT;
    if (!GO(s, "Decrypt (Init)", kmip_decrypt, &first_back, &first_plain)) {
        return false;
    }
    if (!ensure(s, first_plain.correlation_value.data != NULL,
                "no Correlation Value after Init Indicator")) {
        return false;
    }
    kmip_decrypt_request last_back = KMIP_DECRYPT_REQUEST_INIT;
    last_back.unique_identifier.text = id;
    last_back.data = data_of(encrypted_tail);
    last_back.cryptographic_parameters = parameters;
    last_back.correlation_value = first_plain.correlation_value;
    last_back.final_indicator = &YES;
    kmip_decrypt_response last_plain = KMIP_DECRYPT_RESPONSE_INIT;
    if (!GO(s, "Decrypt (Final)", kmip_decrypt, &last_back, &last_plain)) {
        return false;
    }
    kmip_bytes plaintext = joined(s, or_empty(first_plain.data), or_empty(last_plain.data));
    return ensure(s, bytes_equal(plaintext, whole),
                  "the plaintext of the parts is not the plaintext of the whole");
}

static void base_objects(session *s)
{
    const area AREA = AREA_BASE_OBJECT;

    /* [base-objects/attribute]
     * The server keeps an attribute of a vendor that it does not know, and gives it back with its
     * value.
     * It makes 2 checks: Attribute | Vendor Attribute.
     * KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Attribute Reference (5.5).
     * It sends, in KMIP 2.1, for Attribute:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <Attribute>
     *         <VendorIdentification type="TextString" value="kmipkit"/>
     *         <AttributeName type="TextString" value="interop-note"/>
     *         <AttributeValue type="TextString" value="set by the client"/>
     *       </Attribute>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA, "Attribute", "a vendor attribute, set with Create and read back",
          "Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute "
          "Value: Text String); Get Attributes (Attribute Reference: vendor, name)",
          vendor_attribute, NULL);
    also(s, AREA_ATTRIBUTE, "Vendor Attribute");

    /* [base-objects/credential/username-and-password-in-the-request]
     * The server answers a request with a user name and a password: those of --username, if it
     * gives them.
     * KMIP: Credential (9.11 in 2.0 and 2.1, 9.9 in 3.0); Authentication (9.4).
     * It sends, in KMIP 2.1:
     *   <RequestMessage>
     *     <RequestHeader>
     *       <ProtocolVersion>
     *         <ProtocolVersionMajor type="Integer" value="2"/>
     *         <ProtocolVersionMinor type="Integer" value="1"/>
     *       </ProtocolVersion>
     *       <Authentication>
     *         <Credential>
     *           <CredentialType type="Enumeration" value="UsernameAndPassword"/>
     *           <CredentialValue>
     *             <Username type="TextString" value="kmipkit-interop-user"/>
     *             <Password type="TextString"
     *                 value="not checked by a server that trusts the certificate"/>
     *           </CredentialValue>
     *         </Credential>
     *       </Authentication>
     *       <BatchCount type="Integer" value="1"/>
     *     </RequestHeader>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Query"/>
     *       <RequestPayload>
     *         <QueryFunction type="Enumeration" value="QueryServerInformation"/>
     *       </RequestPayload>
     *     </BatchItem>
     *   </RequestMessage> */
    check(s, AREA, "Credential", "Username and Password in the request header",
          "Query with a Credential (Username and Password)", credential_in_header, NULL);
    /* [base-objects/credential/device-in-the-request-header]
     * The server answers a request whose client says which device it is.
     * KMIP: Credential (9.11 in 2.0 and 2.1, 9.9 in 3.0); Authentication (9.4).
     * It sends, in KMIP 2.1:
     *   <RequestMessage>
     *     <RequestHeader>
     *       <ProtocolVersion>
     *         <ProtocolVersionMajor type="Integer" value="2"/>
     *         <ProtocolVersionMinor type="Integer" value="1"/>
     *       </ProtocolVersion>
     *       <Authentication>
     *         <Credential>
     *           <CredentialType type="Enumeration" value="Device"/>
     *           <CredentialValue>
     *             <DeviceSerialNumber type="TextString" value="kmipkit-interop-serial"/>
     *             <Password type="TextString"
     *                 value="not checked by a server that trusts the certificate"/>
     *             <DeviceIdentifier type="TextString" value="kmipkit-interop-device"/>
     *             <NetworkIdentifier type="TextString" value="kmipkit-interop-network"/>
     *             <MachineIdentifier type="TextString" value="kmipkit-interop-machine"/>
     *             <MediaIdentifier type="TextString" value="kmipkit-interop-media"/>
     *           </CredentialValue>
     *         </Credential>
     *       </Authentication>
     *       <BatchCount type="Integer" value="1"/>
     *     </RequestHeader>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Query"/>
     *       <RequestPayload>
     *         <QueryFunction type="Enumeration" value="QueryServerInformation"/>
     *       </RequestPayload>
     *     </BatchItem>
     *   </RequestMessage> */
    check(s, AREA, "Credential", "Device in the request header",
          "Query with a Credential (Device: serial number, password, device, network, machine "
          "and media identifiers)",
          device_in_header, NULL);
    /* [base-objects/credential/none-in-the-request-header]
     * The server answers a client that sends no Credential, and is known by its certificate alone.
     * KMIP: Authentication (9.4).
     * It sends, in KMIP 2.1:
     *   <RequestMessage>
     *     <RequestHeader>
     *       <ProtocolVersion>
     *         <ProtocolVersionMajor type="Integer" value="2"/>
     *         <ProtocolVersionMinor type="Integer" value="1"/>
     *       </ProtocolVersion>
     *       <BatchCount type="Integer" value="1"/>
     *     </RequestHeader>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Query"/>
     *       <RequestPayload>
     *         <QueryFunction type="Enumeration" value="QueryServerInformation"/>
     *       </RequestPayload>
     *     </BatchItem>
     *   </RequestMessage> */
    check(s, AREA, "Credential", "none in the request header",
          "Query (Server Information) without a Credential, even if --username gives one",
          no_credential, NULL);

    /* [base-objects/nonce]
     * With the IV that the client gives, the server encrypts as OpenSSL does: the same bytes and
     * the same tag.
     * KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Cryptographic Parameters (4.16 in 2.0
     * and 2.1, 4.18 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Encrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(25 bytes)"/>
     *     <IVCounterNonce type="ByteString" value="1938577695B4D3F211304F6E"/>
     *   </RequestPayload> */
    check(s, AREA, "Nonce", "IV/Counter/Nonce given by the client",
          "Register (AES-256); Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes); compare with "
          "OpenSSL",
          nonce_from_client, NULL);

    /* [base-objects/authenticated-encryption-additional-data]
     * The additional data protects the message: OpenSSL opens it with them, and Decrypt gives the
     * data with the same ones and refuses others.
     * KMIP: Authenticated Encryption Additional Data (7.1 in 2.0, 7.3 in 2.1 and 3.0); Encrypt
     * (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Encrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <RandomIV type="Boolean" value="true"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(19 bytes)"/>
     *     <AuthenticatedEncryptionAdditionalData type="ByteString" value="686561646572"/>
     *   </RequestPayload> */
    check(s, AREA, "Authenticated Encryption Additional Data", "AES-GCM with additional data",
          "Register (AES-256); Encrypt (AES, GCM, Random IV, Additional Data); open with OpenSSL; Decrypt "
          "with the same Additional Data, then with other (must fail)",
          additional_data, NULL);

    /* [base-objects/correlation-value/hash-in-three-parts]
     * A hash made in three requests is that of the three parts together. The server gives a
     * Correlation Value with the first, and the others carry it.
     * It makes 3 checks: Correlation Value | Init Indicator | Final Indicator.
     * KMIP: Correlation Value (7.4 in 2.0, 7.8 in 2.1 and 3.0); Init Indicator (7.13 in 2.0, 7.17
     * in 2.1, 7.18 in 3.0); Final Indicator (7.10 in 2.0, 7.14 in 2.1, 7.15 in 3.0); Hash (6.1.23
     * in 2.0, 6.1.24 in 2.1, 6.1.30 in 3.0).
     * It sends, in KMIP 2.1, for Correlation Value:
     *   <Operation type="Enumeration" value="Hash"/>
     *   <RequestPayload>
     *     <CryptographicParameters>
     *       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="61"/>
     *     <InitIndicator type="Boolean" value="true"/>
     *   </RequestPayload> */
    check(s, AREA, "Correlation Value", "Hash in three parts",
          "Hash (SHA-256, Init Indicator, \"a\"); Hash (Correlation Value, \"b\"); Hash "
          "(Correlation Value, Final Indicator, \"c\"); compare with SHA-256 of \"abc\"",
          hash_in_parts, NULL);
    also(s, AREA, "Init Indicator");
    also(s, AREA, "Final Indicator");

    /* [base-objects/correlation-value/mac-in-three-parts]
     * A MAC made in three requests is the one that OpenSSL computes of the three parts together.
     * It makes 3 checks: Correlation Value | Init Indicator | Final Indicator.
     * KMIP: Correlation Value (7.4 in 2.0, 7.8 in 2.1 and 3.0); Init Indicator (7.13 in 2.0, 7.17
     * in 2.1, 7.18 in 3.0); Final Indicator (7.10 in 2.0, 7.14 in 2.1, 7.15 in 3.0); MAC (6.1.31 in
     * 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0).
     * It sends, in KMIP 2.1, for Correlation Value:
     *   <Operation type="Enumeration" value="MAC"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="6F6E6520"/>
     *     <InitIndicator type="Boolean" value="true"/>
     *   </RequestPayload> */
    check(s, AREA, "Correlation Value", "MAC in three parts",
          "Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC "
          "(Correlation Value, Final Indicator); compare with OpenSSL",
          mac_in_parts, NULL);
    also(s, AREA, "Init Indicator");
    also(s, AREA, "Final Indicator");

    /* [base-objects/correlation-value/encrypt-and-decrypt-in-parts-aes-256]
     * Data encrypted in several requests are what OpenSSL gives for all of it, and are decrypted in
     * several requests too.
     * It makes 3 checks: Correlation Value | Init Indicator | Final Indicator.
     * KMIP: Correlation Value (7.4 in 2.0, 7.8 in 2.1 and 3.0); Init Indicator (7.13 in 2.0, 7.17
     * in 2.1, 7.18 in 3.0); Final Indicator (7.10 in 2.0, 7.14 in 2.1, 7.15 in 3.0); Encrypt
     * (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in 3.0).
     * It sends, in KMIP 2.1, for Correlation Value:
     *   <Operation type="Enumeration" value="Encrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="CBC"/>
     *       <PaddingMethod type="Enumeration" value="PKCS5"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(32 bytes)"/>
     *     <IVCounterNonce type="ByteString" value="1D3C5B7A99B8D7F61534537291B0CFEE"/>
     *     <InitIndicator type="Boolean" value="true"/>
     *   </RequestPayload> */
    check(s, AREA, "Correlation Value", "Encrypt and Decrypt in parts (AES-256-CBC)",
          "Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation "
          "Value, Final Indicator); the same with Decrypt; compare with OpenSSL",
          cipher_in_parts, NULL);
    also(s, AREA, "Init Indicator");
    also(s, AREA, "Final Indicator");
}

/* ---- Transparent key structures ----------------------------------------------------- */

/* One number of a transparent key structure: its tag, and the name OpenSSL
 * gives it in a key. */
typedef struct number_field {
    uint32_t tag;
    const char *parameter;
    bool optional; /* left out if the key does not have it */
} number_field;

/* A Key Material structure with these numbers of `key`, as Big Integers.
 * Nobody owns it yet. NULL, with the failure recorded, if the key does not
 * have one of them. */
static kmip_item *key_numbers(session *s, EVP_PKEY *key, const number_field *fields,
                              size_t count)
{
    kmip_item *material = kmip_item_structure(KMIP_TAG_KEY_MATERIAL);
    for (size_t i = 0; i < count; i++) {
        kmip_bytes number;
        if (!local_key_number(s, key, fields[i].parameter, &number)) {
            if (fields[i].optional) {
                ERR_clear_error();
                continue;
            }
            local_ok(s, false);
            kmip_item_free(material);
            return NULL;
        }
        number = local_signed_number(s, number);
        kmip_item_add(material, kmip_item_big_integer(fields[i].tag, number.data, number.len));
    }
    return material;
}

/* Registers a key that is a transparent structure: `material` is its Key
 * Material, which the object becomes the owner of. `tag` is that of the
 * object (KMIP_TAG_PRIVATE_KEY...). */
static bool register_transparent(session *s, uint32_t tag, uint32_t format, kmip_item *material,
                                 uint32_t algorithm, int32_t bits, uint32_t usage,
                                 const char **id)
{
    const kmip_item *object =
        keep_item(s, make_key(tag, make_transparent_block(format, material, algorithm, bits)));
    return kit_register(s, object, kit_key_attributes(s, algorithm, bits, usage), id);
}

static bool transparent_symmetric(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes material = kit_bytes(s, 40, 32);
    kmip_item *structure = kmip_item_structure(KMIP_TAG_KEY_MATERIAL);
    kmip_item_add(structure, kmip_item_bytes(KMIP_TAG_KEY, material.data, material.len));
    const char *id = NULL;
    if (!register_transparent(s, KMIP_TAG_SYMMETRIC_KEY,
                              KMIP_KEY_FORMAT_TYPE_TRANSPARENT_SYMMETRIC_KEY, structure,
                              KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 256, CIPHER_USAGE, &id)) {
        return false;
    }
    const kmip_item *block = NULL;
    kmip_bytes bytes;
    if (!kit_get_block(s, id, KMIP_KEY_FORMAT_TYPE_RAW, &block) ||
        !expect_format(s, block, KMIP_KEY_FORMAT_TYPE_RAW) ||
        !kit_block_bytes(s, block, &bytes) ||
        !ensure(s, bytes_equal(bytes, material), "Get returned other key material")) {
        return false;
    }
    const kmip_item *transparent = NULL;
    if (!kit_get_block(s, id, KMIP_KEY_FORMAT_TYPE_TRANSPARENT_SYMMETRIC_KEY, &transparent) ||
        !expect_format(s, transparent, KMIP_KEY_FORMAT_TYPE_TRANSPARENT_SYMMETRIC_KEY)) {
        return false;
    }
    const kmip_item *got = kit_key_material(transparent);
    return ensure(s,
                  kmip_item_type(got) == KMIP_ITEM_TYPE_STRUCTURE &&
                      bytes_equal(child_bytes(got, KMIP_TAG_KEY), material),
                  "the transparent structure holds other key material");
}

static bool transparent_rsa_private(session *s, const void *argument)
{
    (void)argument;
    static const number_field fields[] = {
        {KMIP_TAG_MODULUS, OSSL_PKEY_PARAM_RSA_N, false},
        {KMIP_TAG_PRIVATE_EXPONENT, OSSL_PKEY_PARAM_RSA_D, false},
        {KMIP_TAG_PUBLIC_EXPONENT, OSSL_PKEY_PARAM_RSA_E, false},
        {KMIP_TAG_P, OSSL_PKEY_PARAM_RSA_FACTOR1, false},
        {KMIP_TAG_Q, OSSL_PKEY_PARAM_RSA_FACTOR2, false},
        {KMIP_TAG_PRIME_EXPONENT_P, OSSL_PKEY_PARAM_RSA_EXPONENT1, false},
        {KMIP_TAG_PRIME_EXPONENT_Q, OSSL_PKEY_PARAM_RSA_EXPONENT2, false},
        {KMIP_TAG_CRT_COEFFICIENT, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, false},
    };
    kmip_item *material = key_numbers(s, local_rsa(), fields, sizeof fields / sizeof fields[0]);
    const char *id = NULL;
    if (material == NULL ||
        !register_transparent(s, KMIP_TAG_PRIVATE_KEY,
                              KMIP_KEY_FORMAT_TYPE_TRANSPARENT_RSA_PRIVATE_KEY, material,
                              KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, SIGN, &id)) {
        return false;
    }
    return get_is_key(s, id, KMIP_KEY_FORMAT_TYPE_PKCS_8, 0, true, local_rsa()) &&
           get_is_key(s, id, KMIP_KEY_FORMAT_TYPE_TRANSPARENT_RSA_PRIVATE_KEY,
                      KMIP_KEY_FORMAT_TYPE_TRANSPARENT_RSA_PRIVATE_KEY, true, local_rsa());
}

/* A pair the server generates, each key got in its transparent structure:
 * both must be the same key. */
typedef struct generated_pair {
    uint32_t algorithm;
    int32_t bits;
    uint32_t curve;
    uint32_t private_format;
    uint32_t public_format;
} generated_pair;

static bool transparent_generated(session *s, const void *argument)
{
    const generated_pair *pair = argument;
    const char *private_id = NULL, *public_id = NULL;
    const kmip_item *private_block = NULL, *public_block = NULL;
    if (!kit_create_key_pair(s, pair->algorithm, pair->bits, pair->curve, SIGN, VERIFY,
                             &private_id, &public_id) ||
        !kit_get_block(s, private_id, pair->private_format, &private_block) ||
        !expect_format(s, private_block, pair->private_format) ||
        !kit_get_block(s, public_id, pair->public_format, &public_block) ||
        !expect_format(s, public_block, pair->public_format)) {
        return false;
    }
    EVP_PKEY *private_key = private_of(s, private_block);
    if (private_key == NULL) {
        return false;
    }
    return same_key(s, private_key, public_of(s, public_block));
}

static bool transparent_rsa_public(session *s, const void *argument)
{
    (void)argument;
    static const number_field fields[] = {
        {KMIP_TAG_MODULUS, OSSL_PKEY_PARAM_RSA_N, false},
        {KMIP_TAG_PUBLIC_EXPONENT, OSSL_PKEY_PARAM_RSA_E, false},
    };
    kmip_item *material = key_numbers(s, local_rsa(), fields, sizeof fields / sizeof fields[0]);
    const char *id = NULL;
    if (material == NULL ||
        !register_transparent(s, KMIP_TAG_PUBLIC_KEY,
                              KMIP_KEY_FORMAT_TYPE_TRANSPARENT_RSA_PUBLIC_KEY, material,
                              KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, VERIFY, &id)) {
        return false;
    }
    return public_is_key(s, id, local_rsa()) &&
           get_is_key(s, id, KMIP_KEY_FORMAT_TYPE_TRANSPARENT_RSA_PUBLIC_KEY,
                      KMIP_KEY_FORMAT_TYPE_TRANSPARENT_RSA_PUBLIC_KEY, false, local_rsa());
}

static bool transparent_ec_private(session *s, const void *argument)
{
    (void)argument;
    EVP_PKEY *key = local_ec(CURVE);
    kmip_bytes d;
    if (!local_ok(s, local_key_number(s, key, OSSL_PKEY_PARAM_PRIV_KEY, &d))) {
        return false;
    }
    d = local_signed_number(s, d);
    kmip_item *material = kmip_item_structure(KMIP_TAG_KEY_MATERIAL);
    kmip_item_add(material,
                  kmip_item_enumeration(KMIP_TAG_RECOMMENDED_CURVE, KMIP_RECOMMENDED_CURVE_P_256));
    kmip_item_add(material, kmip_item_big_integer(KMIP_TAG_D, d.data, d.len));
    const char *id = NULL;
    if (!register_transparent(s, KMIP_TAG_PRIVATE_KEY,
                              KMIP_KEY_FORMAT_TYPE_TRANSPARENT_EC_PRIVATE_KEY, material,
                              KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256, SIGN, &id)) {
        return false;
    }
    return get_is_key(s, id, KMIP_KEY_FORMAT_TYPE_PKCS_8, 0, true, key) &&
           get_is_key(s, id, KMIP_KEY_FORMAT_TYPE_TRANSPARENT_EC_PRIVATE_KEY,
                      KMIP_KEY_FORMAT_TYPE_TRANSPARENT_EC_PRIVATE_KEY, true, key);
}

static bool transparent_ec_public(session *s, const void *argument)
{
    (void)argument;
    EVP_PKEY *key = local_ec(CURVE);
    kmip_bytes point;
    if (!local_ok(s, local_ec_point(s, key, &point))) {
        return false;
    }
    kmip_item *material = kmip_item_structure(KMIP_TAG_KEY_MATERIAL);
    kmip_item_add(material,
                  kmip_item_enumeration(KMIP_TAG_RECOMMENDED_CURVE, KMIP_RECOMMENDED_CURVE_P_256));
    kmip_item_add(material, kmip_item_bytes(KMIP_TAG_Q_STRING, point.data, point.len));
    const char *id = NULL;
    if (!register_transparent(s, KMIP_TAG_PUBLIC_KEY,
                              KMIP_KEY_FORMAT_TYPE_TRANSPARENT_EC_PUBLIC_KEY, material,
                              KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256, VERIFY, &id)) {
        return false;
    }
    return get_is_key(s, id, KMIP_KEY_FORMAT_TYPE_TRANSPARENT_EC_PUBLIC_KEY,
                      KMIP_KEY_FORMAT_TYPE_TRANSPARENT_EC_PUBLIC_KEY, false, key);
}

/* A key of four or five numbers registered in its transparent structure
 * (DSA and DH): what is registered and what Get must return. */
typedef struct numbers_case {
    bool dh;         /* a new DH key of the RFC 5114 group; else the DSA key of the run */
    uint32_t tag;    /* of the object */
    uint32_t format;
    uint32_t algorithm;
    uint32_t usage;
    number_field fields[5];
    size_t field_count;
} numbers_case;

/* Whether two structures hold the same numbers in these fields, whatever
 * their leading zeros. The optional one, the Q of a DH key, is not compared. */
static bool same_numbers(const kmip_item *found, const kmip_item *expected,
                         const number_field *fields, size_t count)
{
    if (kmip_item_type(found) != KMIP_ITEM_TYPE_STRUCTURE) {
        return false;
    }
    bool same = true;
    for (size_t i = 0; i < count; i++) {
        if (fields[i].optional) {
            continue;
        }
        BIGNUM *a = number_of(found, fields[i].tag);
        BIGNUM *b = number_of(expected, fields[i].tag);
        if (a == NULL || b == NULL || BN_cmp(a, b) != 0) {
            same = false;
        }
        BN_clear_free(a);
        BN_clear_free(b);
    }
    return same;
}

static bool transparent_numbers(session *s, const void *argument)
{
    const numbers_case *c = argument;
    EVP_PKEY *key = c->dh ? local_dh(s) : local_dsa();
    if (!local_ok(s, key != NULL)) {
        return false;
    }
    kmip_item *material = key_numbers(s, key, c->fields, c->field_count);
    if (material == NULL) {
        return false;
    }
    /* The object registered becomes the owner of `material`, which is not
     * to be read afterwards: what Get returns is compared with a copy. */
    const kmip_item *expected = keep_item(s, kmip_item_clone(material));
    const char *id = NULL;
    const kmip_item *got = NULL;
    if (!register_transparent(s, c->tag, c->format, material, c->algorithm, 2048, c->usage,
                              &id) ||
        !kit_get_block(s, id, 0, &got) || !expect_format(s, got, c->format)) {
        return false;
    }
    return ensure(s, same_numbers(kit_key_material(got), expected, c->fields, c->field_count),
                  "Get returned another %s key", c->dh ? "DH" : "DSA");
}

static void transparent_keys(session *s)
{
    const area AREA = AREA_TRANSPARENT_KEY;

    /* [transparent-keys/symmetric-key]
     * A key registered in this structure is given back in it and as its bytes.
     * It makes 2 checks: Symmetric Key | Symmetric Key: Transparent Symmetric Key.
     * KMIP: Transparent Symmetric Key (3.4 in 2.0 and 2.1, 3.5 in 3.0).
     * It sends, in KMIP 2.1, for Symmetric Key:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <SymmetricKey>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="TransparentSymmetricKey"/>
     *         <KeyValue>
     *           <KeyMaterial>
     *             <Key type="ByteString" value="(32 bytes)"/>
     *           </KeyMaterial>
     *         </KeyValue>
     *         <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *         <CryptographicLength type="Integer" value="256"/>
     *       </KeyBlock>
     *     </SymmetricKey>
     *   </RequestPayload> */
    check(s, AREA, "Symmetric Key", "Register in this structure, Get in it and in Raw",
          "Register (Symmetric Key, Transparent Symmetric Key); Get (Key Format Type Raw); Get "
          "(Key Format Type Transparent Symmetric Key)",
          transparent_symmetric, NULL);
    also(s, AREA_KEY_FORMAT, "Symmetric Key: Transparent Symmetric Key");

    /* [transparent-keys/rsa-private-key/register-in-this-structure-and-get]
     * A key registered with all its numbers is the same key in PKCS#8 and in this structure.
     * It makes 2 checks: RSA Private Key | RSA Private Key: Transparent RSA Private Key.
     * KMIP: Transparent RSA Private Key (3.7 in 2.0 and 2.1, 3.8 in 3.0).
     * It sends, in KMIP 2.1, for RSA Private Key:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="PrivateKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *       <CryptographicLength type="Integer" value="2048"/>
     *       <CryptographicUsageMask type="Integer" value="Sign"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <PrivateKey>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="TransparentRSAPrivateKey"/>
     *         <KeyValue>
     *           <KeyMaterial>
     *             <Modulus type="BigInteger" value="(264 bytes)"/>
     *             <PrivateExponent type="BigInteger" value="(256 bytes)"/>
     *             <PublicExponent type="BigInteger" value="0000000000010001"/>
     *             <P type="BigInteger" value="(136 bytes)"/>
     *             <Q type="BigInteger" value="(136 bytes)"/>
     *             <PrimeExponentP type="BigInteger" value="(128 bytes)"/>
     *             <PrimeExponentQ type="BigInteger" value="(128 bytes)"/>
     *             <CRTCoefficient type="BigInteger" value="(136 bytes)"/>
     *           </KeyMaterial>
     *         </KeyValue>
     *         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *         <CryptographicLength type="Integer" value="2048"/>
     *       </KeyBlock>
     *     </PrivateKey>
     *   </RequestPayload> */
    check(s, AREA, "RSA Private Key", "Register in this structure and Get",
          "Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); "
          "Get (Transparent RSA Private Key)",
          transparent_rsa_private, NULL);
    also(s, AREA_KEY_FORMAT, "RSA Private Key: Transparent RSA Private Key");
    static const generated_pair rsa_pair = {KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, 0,
                                            KMIP_KEY_FORMAT_TYPE_TRANSPARENT_RSA_PRIVATE_KEY,
                                            KMIP_KEY_FORMAT_TYPE_TRANSPARENT_RSA_PUBLIC_KEY};
    /* [transparent-keys/rsa-private-key/get-a-key-the-server-generated]
     * Both keys of a pair that the server made are given in their structures, with the same
     * modulus.
     * It makes 2 checks: RSA Private Key | RSA Public Key.
     * KMIP: Transparent RSA Private Key (3.7 in 2.0 and 2.1, 3.8 in 3.0); Transparent RSA Public
     * Key (3.8 in 2.0 and 2.1, 3.9 in 3.0).
     * It sends, in KMIP 2.1, for RSA Private Key:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <KeyFormatType type="Enumeration" value="TransparentRSAPrivateKey"/>
     *   </RequestPayload> */
    check(s, AREA, "RSA Private Key", "Get a key the server generated",
          "Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public "
          "(Transparent RSA Public Key); compare the moduli",
          transparent_generated, &rsa_pair);
    also(s, AREA, "RSA Public Key");

    /* [transparent-keys/rsa-public-key]
     * A key registered with its two numbers is the same key in X.509 and in this structure.
     * It makes 2 checks: RSA Public Key | RSA Public Key: Transparent RSA Public Key.
     * KMIP: Transparent RSA Public Key (3.8 in 2.0 and 2.1, 3.9 in 3.0).
     * It sends, in KMIP 2.1, for RSA Public Key:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="PublicKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *       <CryptographicLength type="Integer" value="2048"/>
     *       <CryptographicUsageMask type="Integer" value="Verify"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <PublicKey>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="TransparentRSAPublicKey"/>
     *         <KeyValue>
     *           <KeyMaterial>
     *             <Modulus type="BigInteger" value="(264 bytes)"/>
     *             <PublicExponent type="BigInteger" value="0000000000010001"/>
     *           </KeyMaterial>
     *         </KeyValue>
     *         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *         <CryptographicLength type="Integer" value="2048"/>
     *       </KeyBlock>
     *     </PublicKey>
     *   </RequestPayload> */
    check(s, AREA, "RSA Public Key", "Register in this structure and Get",
          "Register (Public Key, Transparent RSA Public Key); Get (X.509); Get (Transparent RSA "
          "Public Key)",
          transparent_rsa_public, NULL);
    also(s, AREA_KEY_FORMAT, "RSA Public Key: Transparent RSA Public Key");

    /* [transparent-keys/ec-private-key/register-in-this-structure-and-get]
     * A key registered with its curve and its number is the same key in PKCS#8 and in this
     * structure.
     * It makes 2 checks: EC Private Key | EC Private Key: Transparent EC Private Key.
     * KMIP: Transparent EC Private Key (3.11 in 2.0 and 2.1, 3.12 in 3.0).
     * It sends, in KMIP 2.1, for EC Private Key:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="PrivateKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="EC"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Sign"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <PrivateKey>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="TransparentECPrivateKey"/>
     *         <KeyValue>
     *           <KeyMaterial>
     *             <RecommendedCurve type="Enumeration" value="P_256"/>
     *             <D type="BigInteger" value="(32 bytes)"/>
     *           </KeyMaterial>
     *         </KeyValue>
     *         <CryptographicAlgorithm type="Enumeration" value="EC"/>
     *         <CryptographicLength type="Integer" value="256"/>
     *       </KeyBlock>
     *     </PrivateKey>
     *   </RequestPayload> */
    check(s, AREA, "EC Private Key", "Register in this structure and Get",
          "Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get "
          "(Transparent EC Private Key)",
          transparent_ec_private, NULL);
    also(s, AREA_KEY_FORMAT, "EC Private Key: Transparent EC Private Key");
    static const generated_pair ec_pair = {KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256,
                                           KMIP_RECOMMENDED_CURVE_P_256,
                                           KMIP_KEY_FORMAT_TYPE_TRANSPARENT_EC_PRIVATE_KEY,
                                           KMIP_KEY_FORMAT_TYPE_TRANSPARENT_EC_PUBLIC_KEY};
    /* [transparent-keys/ec-private-key/get-a-key-the-server-generated]
     * Both keys of a pair that the server made are given in their structures: the point of the
     * public key is that of the private one.
     * It makes 2 checks: EC Private Key | EC Public Key.
     * KMIP: Transparent EC Private Key (3.11 in 2.0 and 2.1, 3.12 in 3.0); Transparent EC Public
     * Key (3.12 in 2.0 and 2.1, 3.13 in 3.0).
     * It sends, in KMIP 2.1, for EC Private Key:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <KeyFormatType type="Enumeration" value="TransparentECPrivateKey"/>
     *   </RequestPayload> */
    check(s, AREA, "EC Private Key", "Get a key the server generated",
          "Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public "
          "(Transparent EC Public Key); compare",
          transparent_generated, &ec_pair);
    also(s, AREA, "EC Public Key");

    /* [transparent-keys/ec-public-key]
     * A key registered with its curve and its point is given back with the same ones.
     * It makes 2 checks: EC Public Key | EC Public Key: Transparent EC Public Key.
     * KMIP: Transparent EC Public Key (3.12 in 2.0 and 2.1, 3.13 in 3.0).
     * It sends, in KMIP 2.1, for EC Public Key:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="PublicKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="EC"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Verify"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <PublicKey>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="TransparentECPublicKey"/>
     *         <KeyValue>
     *           <KeyMaterial>
     *             <RecommendedCurve type="Enumeration" value="P_256"/>
     *             <QString type="ByteString" value="(65 bytes)"/>
     *           </KeyMaterial>
     *         </KeyValue>
     *         <CryptographicAlgorithm type="Enumeration" value="EC"/>
     *         <CryptographicLength type="Integer" value="256"/>
     *       </KeyBlock>
     *     </PublicKey>
     *   </RequestPayload> */
    check(s, AREA, "EC Public Key", "Register in this structure and Get",
          "Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get "
          "(Transparent EC Public Key)",
          transparent_ec_public, NULL);
    also(s, AREA_KEY_FORMAT, "EC Public Key: Transparent EC Public Key");

    static const numbers_case dsa_private = {
        false,
        KMIP_TAG_PRIVATE_KEY,
        KMIP_KEY_FORMAT_TYPE_TRANSPARENT_DSA_PRIVATE_KEY,
        KMIP_CRYPTOGRAPHIC_ALGORITHM_DSA,
        SIGN,
        {{KMIP_TAG_P, OSSL_PKEY_PARAM_FFC_P, false},
         {KMIP_TAG_Q, OSSL_PKEY_PARAM_FFC_Q, false},
         {KMIP_TAG_G, OSSL_PKEY_PARAM_FFC_G, false},
         {KMIP_TAG_X, OSSL_PKEY_PARAM_PRIV_KEY, false},
         {0, NULL, false}},
        4,
    };
    /* [transparent-keys/dsa-private-key]
     * A key registered with its numbers is given back with the same ones.
     * It makes 2 checks: DSA Private Key | DSA Private Key: Transparent DSA Private Key.
     * KMIP: Transparent DSA Private Key (3.5 in 2.0 and 2.1, 3.6 in 3.0).
     * It sends, in KMIP 2.1, for DSA Private Key:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="PrivateKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="DSA"/>
     *       <CryptographicLength type="Integer" value="2048"/>
     *       <CryptographicUsageMask type="Integer" value="Sign"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <PrivateKey>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="TransparentDSAPrivateKey"/>
     *         <KeyValue>
     *           <KeyMaterial>
     *             <P type="BigInteger" value="(264 bytes)"/>
     *             <Q type="BigInteger" value="(40 bytes)"/>
     *             <G type="BigInteger" value="(256 bytes)"/>
     *             <X type="BigInteger" value="(32 bytes)"/>
     *           </KeyMaterial>
     *         </KeyValue>
     *         <CryptographicAlgorithm type="Enumeration" value="DSA"/>
     *         <CryptographicLength type="Integer" value="2048"/>
     *       </KeyBlock>
     *     </PrivateKey>
     *   </RequestPayload> */
    check(s, AREA, "DSA Private Key", "Register in this structure and Get",
          "Register (Private Key, Transparent DSA Private Key, 2048 bits); Get",
          transparent_numbers, &dsa_private);
    also(s, AREA_KEY_FORMAT, "DSA Private Key: Transparent DSA Private Key");

    static const numbers_case dsa_public = {
        false,
        KMIP_TAG_PUBLIC_KEY,
        KMIP_KEY_FORMAT_TYPE_TRANSPARENT_DSA_PUBLIC_KEY,
        KMIP_CRYPTOGRAPHIC_ALGORITHM_DSA,
        VERIFY,
        {{KMIP_TAG_P, OSSL_PKEY_PARAM_FFC_P, false},
         {KMIP_TAG_Q, OSSL_PKEY_PARAM_FFC_Q, false},
         {KMIP_TAG_G, OSSL_PKEY_PARAM_FFC_G, false},
         {KMIP_TAG_Y, OSSL_PKEY_PARAM_PUB_KEY, false},
         {0, NULL, false}},
        4,
    };
    /* [transparent-keys/dsa-public-key]
     * A key registered with its numbers is given back with the same ones.
     * It makes 2 checks: DSA Public Key | DSA Public Key: Transparent DSA Public Key.
     * KMIP: Transparent DSA Public Key (3.6 in 2.0 and 2.1, 3.7 in 3.0).
     * It sends, in KMIP 2.1, for DSA Public Key:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="PublicKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="DSA"/>
     *       <CryptographicLength type="Integer" value="2048"/>
     *       <CryptographicUsageMask type="Integer" value="Verify"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <PublicKey>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="TransparentDSAPublicKey"/>
     *         <KeyValue>
     *           <KeyMaterial>
     *             <P type="BigInteger" value="(264 bytes)"/>
     *             <Q type="BigInteger" value="(40 bytes)"/>
     *             <G type="BigInteger" value="(256 bytes)"/>
     *             <Y type="BigInteger" value="(256 bytes)"/>
     *           </KeyMaterial>
     *         </KeyValue>
     *         <CryptographicAlgorithm type="Enumeration" value="DSA"/>
     *         <CryptographicLength type="Integer" value="2048"/>
     *       </KeyBlock>
     *     </PublicKey>
     *   </RequestPayload> */
    check(s, AREA, "DSA Public Key", "Register in this structure and Get",
          "Register (Public Key, Transparent DSA Public Key, 2048 bits); Get",
          transparent_numbers, &dsa_public);
    also(s, AREA_KEY_FORMAT, "DSA Public Key: Transparent DSA Public Key");

    /* J, which is optional, is not sent. */
    static const numbers_case dh_private = {
        true,
        KMIP_TAG_PRIVATE_KEY,
        KMIP_KEY_FORMAT_TYPE_TRANSPARENT_DH_PRIVATE_KEY,
        KMIP_CRYPTOGRAPHIC_ALGORITHM_DH,
        KMIP_CRYPTOGRAPHIC_USAGE_MASK_KEY_AGREEMENT,
        {{KMIP_TAG_P, OSSL_PKEY_PARAM_FFC_P, false},
         {KMIP_TAG_Q, OSSL_PKEY_PARAM_FFC_Q, true},
         {KMIP_TAG_G, OSSL_PKEY_PARAM_FFC_G, false},
         {KMIP_TAG_X, OSSL_PKEY_PARAM_PRIV_KEY, false},
         {0, NULL, false}},
        4,
    };
    /* [transparent-keys/dh-private-key]
     * A key registered with its numbers is given back with the same ones.
     * KMIP: Transparent DH Private Key (3.9 in 2.0 and 2.1, 3.10 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="PrivateKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="DH"/>
     *       <CryptographicLength type="Integer" value="2048"/>
     *       <CryptographicUsageMask type="Integer" value="KeyAgreement"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <PrivateKey>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="TransparentDHPrivateKey"/>
     *         <KeyValue>
     *           <KeyMaterial>
     *             <P type="BigInteger" value="(264 bytes)"/>
     *             <Q type="BigInteger" value="(40 bytes)"/>
     *             <G type="BigInteger" value="(256 bytes)"/>
     *             <X type="BigInteger" value="(32 bytes)"/>
     *           </KeyMaterial>
     *         </KeyValue>
     *         <CryptographicAlgorithm type="Enumeration" value="DH"/>
     *         <CryptographicLength type="Integer" value="2048"/>
     *       </KeyBlock>
     *     </PrivateKey>
     *   </RequestPayload> */
    check(s, AREA, "DH Private Key", "Register in this structure and Get",
          "Register (Private Key, Transparent DH Private Key, RFC 5114 2048-bit group); Get",
          transparent_numbers, &dh_private);
    static const numbers_case dh_public = {
        true,
        KMIP_TAG_PUBLIC_KEY,
        KMIP_KEY_FORMAT_TYPE_TRANSPARENT_DH_PUBLIC_KEY,
        KMIP_CRYPTOGRAPHIC_ALGORITHM_DH,
        KMIP_CRYPTOGRAPHIC_USAGE_MASK_KEY_AGREEMENT,
        {{KMIP_TAG_P, OSSL_PKEY_PARAM_FFC_P, false},
         {KMIP_TAG_Q, OSSL_PKEY_PARAM_FFC_Q, true},
         {KMIP_TAG_G, OSSL_PKEY_PARAM_FFC_G, false},
         {KMIP_TAG_Y, OSSL_PKEY_PARAM_PUB_KEY, false},
         {0, NULL, false}},
        4,
    };
    /* [transparent-keys/dh-public-key]
     * A key registered with its numbers is given back with the same ones.
     * KMIP: Transparent DH Public Key (3.10 in 2.0 and 2.1, 3.11 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="PublicKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="DH"/>
     *       <CryptographicLength type="Integer" value="2048"/>
     *       <CryptographicUsageMask type="Integer" value="KeyAgreement"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <PublicKey>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="TransparentDHPublicKey"/>
     *         <KeyValue>
     *           <KeyMaterial>
     *             <P type="BigInteger" value="(264 bytes)"/>
     *             <Q type="BigInteger" value="(40 bytes)"/>
     *             <G type="BigInteger" value="(256 bytes)"/>
     *             <Y type="BigInteger" value="(bytes)"/>
     *           </KeyMaterial>
     *         </KeyValue>
     *         <CryptographicAlgorithm type="Enumeration" value="DH"/>
     *         <CryptographicLength type="Integer" value="2048"/>
     *       </KeyBlock>
     *     </PublicKey>
     *   </RequestPayload> */
    check(s, AREA, "DH Public Key", "Register in this structure and Get",
          "Register (Public Key, Transparent DH Public Key, RFC 5114 2048-bit group); Get",
          transparent_numbers, &dh_public);
}

/* ---- Key format types: symmetric keys and secrets ------------------------------------ */

static bool raw_by_default(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    const kmip_item *block = NULL;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &id) || !kit_get_block(s, id, 0, &block)) {
        return false;
    }
    return expect_format(s, block, KMIP_KEY_FORMAT_TYPE_RAW);
}

static bool raw_asked_for(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes material = kit_bytes(s, 41, 32);
    const char *id = NULL;
    const kmip_item *block = NULL;
    kmip_bytes bytes;
    if (!kit_register_symmetric(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, material, CIPHER_USAGE,
                                &id) ||
        !kit_get_block(s, id, KMIP_KEY_FORMAT_TYPE_RAW, &block) ||
        !expect_format(s, block, KMIP_KEY_FORMAT_TYPE_RAW) ||
        !kit_block_bytes(s, block, &bytes) ||
        !ensure(s, bytes_equal(bytes, material), "Get returned other key material")) {
        return false;
    }
    kmip_export_request request = KMIP_EXPORT_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.key_format_type = KMIP_KEY_FORMAT_TYPE_RAW;
    exported out;
    if (!kit_export(s, &request, &out)) {
        return false;
    }
    return ensure(s, kit_key_bytes(s, out.object, &bytes) && bytes_equal(bytes, material),
                  "Export returned %s", kit_describe(s, out.object));
}

static bool transparent_symmetric_generated(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    kmip_bytes raw, bytes;
    const kmip_item *block = NULL;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &id) || !kit_get_bytes(s, id, &raw) ||
        !kit_get_block(s, id, KMIP_KEY_FORMAT_TYPE_TRANSPARENT_SYMMETRIC_KEY, &block) ||
        !expect_format(s, block, KMIP_KEY_FORMAT_TYPE_TRANSPARENT_SYMMETRIC_KEY) ||
        !kit_block_bytes(s, block, &bytes)) {
        return false;
    }
    return ensure(s, bytes_equal(bytes, raw),
                  "the transparent structure holds other key material");
}

static bool opaque_asked_for(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    const kmip_item *block = NULL;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &id) ||
        !kit_get_block(s, id, KMIP_KEY_FORMAT_TYPE_OPAQUE, &block)) {
        return false;
    }
    return expect_format(s, block, KMIP_KEY_FORMAT_TYPE_OPAQUE);
}

static bool secret_raw_by_default(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    const kmip_item *got = NULL;
    if (!register_password(s, text_bytes("a password"), &id) || !kit_get(s, id, &got) ||
        !expect_object(s, got, KMIP_TAG_SECRET_DATA)) {
        return false;
    }
    return expect_format(s, kmip_item_child(got, KMIP_TAG_KEY_BLOCK), KMIP_KEY_FORMAT_TYPE_RAW);
}

static bool secret_opaque(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes secret = kit_bytes(s, 42, 24);
    const char *id = NULL;
    const kmip_item *got = NULL;
    if (!kit_register(s, password_object(s, KMIP_KEY_FORMAT_TYPE_OPAQUE, secret), NULL, &id) ||
        !kit_get(s, id, &got) || !expect_object(s, got, KMIP_TAG_SECRET_DATA)) {
        return false;
    }
    const kmip_item *block = kmip_item_child(got, KMIP_TAG_KEY_BLOCK);
    note(s, "returned as %s", format_name(s, format_of(block)));
    kmip_bytes bytes;
    if (!kit_block_bytes(s, block, &bytes)) {
        return false;
    }
    return ensure(s, bytes_equal(bytes, secret), "Get returned another secret");
}

static void symmetric_formats(session *s)
{
    const area AREA = AREA_KEY_FORMAT;

    /* [key-formats/symmetric-key-raw/the-default-format-of-get]
     * Get without a format gives a symmetric key as its bytes: Raw.
     * KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
     * in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, AREA, "Symmetric Key: Raw", "the default format of Get",
          "Create (AES-256); Get without Key Format Type", raw_by_default, NULL);
    /* [key-formats/symmetric-key-raw/get-and-export-asking-for-the-format]
     * Get and Export give the bytes that were registered when they are asked for Raw.
     * KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Export (6.1.18 in 2.0 and 2.1, 6.1.24 in
     * 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <KeyFormatType type="Enumeration" value="Raw"/>
     *   </RequestPayload> */
    check(s, AREA, "Symmetric Key: Raw", "Get and Export asking for the format",
          "Register (AES-256, Raw); Get (Key Format Type Raw); Export (Key Format Type Raw)",
          raw_asked_for, NULL);
    /* [key-formats/symmetric-key-transparent-symmetric-key]
     * A key that the server made is the same in this structure and as its bytes.
     * It makes 2 checks: Symmetric Key: Transparent Symmetric Key | Symmetric Key.
     * KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Transparent Symmetric Key (3.4 in 2.0 and
     * 2.1, 3.5 in 3.0).
     * It sends, in KMIP 2.1, for Symmetric Key: Transparent Symmetric Key:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <KeyFormatType type="Enumeration" value="TransparentSymmetricKey"/>
     *   </RequestPayload> */
    check(s, AREA, "Symmetric Key: Transparent Symmetric Key", "Get a key the server generated",
          "Create (AES-256); Get; Get (Key Format Type Transparent Symmetric Key)",
          transparent_symmetric_generated, NULL);
    also(s, AREA_TRANSPARENT_KEY, "Symmetric Key");
    /* [key-formats/symmetric-key-opaque]
     * The server gives a symmetric key as Opaque when it is asked for so.
     * KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
     * in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <KeyFormatType type="Enumeration" value="Opaque"/>
     *   </RequestPayload> */
    check(s, AREA, "Symmetric Key: Opaque", "Get asking for the format",
          "Create (AES-256); Get (Key Format Type Opaque)", opaque_asked_for, NULL);

    /* [key-formats/secret-data-raw]
     * Get without a format gives a secret as its bytes: Raw.
     * KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Secret Data (2.7 in 2.0 and 2.1, 2.2.7 in
     * 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, AREA, "Secret Data: Raw", "the default format of Get",
          "Register (Secret Data, Raw); Get without Key Format Type", secret_raw_by_default,
          NULL);
    /* [key-formats/secret-data-opaque]
     * A secret registered as Opaque is given back with the same bytes.
     * KMIP: Secret Data (2.7 in 2.0 and 2.1, 2.2.7 in 3.0); Key Format Type (4.26 in 2.0 and 2.1,
     * 4.29 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SecretData"/>
     *     <Attributes>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <SecretData>
     *       <SecretDataType type="Enumeration" value="Password"/>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="Opaque"/>
     *         <KeyValue>
     *           <KeyMaterial type="ByteString" value="(24 bytes)"/>
     *         </KeyValue>
     *       </KeyBlock>
     *     </SecretData>
     *   </RequestPayload> */
    check(s, AREA, "Secret Data: Opaque", "Register in the format and Get",
          "Register (Secret Data, Opaque key block); Get", secret_opaque, NULL);
}

/* ---- Key format types: RSA and EC keys ------------------------------------------------ */

/* One check of the formats of the RSA or the EC key pair of the run. */
typedef struct format_case {
    const char *row;
    bool ec;         /* the EC key pair; else the RSA one */
    bool private;    /* the private key; else the public one */
    uint32_t format; /* the Key Format Type the check is about */
    const char *sent;
} format_case;

static EVP_PKEY *local_key(const format_case *c)
{
    return c->ec ? local_ec(CURVE) : local_rsa();
}

/* Registers the key pair of the case and gives the key it is about. */
static bool register_case_key(session *s, const format_case *c, const char **id)
{
    const char *private_id = NULL, *public_id = NULL;
    if (!(c->ec ? register_ec(s, CURVE, &private_id, &public_id)
                : register_rsa(s, &private_id, &public_id))) {
        return false;
    }
    *id = c->private ? private_id : public_id;
    return true;
}

/* Get without Key Format Type: the format is the one of the case. */
static bool default_format(session *s, const void *argument)
{
    const format_case *c = argument;
    const char *id = NULL;
    return register_case_key(s, c, &id) &&
           get_is_key(s, id, 0, c->format, c->private, local_key(c));
}

/* Get and Export a key in the format of the case, checking it is the local
 * key. */
static bool fetch_in_format(session *s, const void *argument)
{
    const format_case *c = argument;
    const char *id = NULL;
    if (!register_case_key(s, c, &id) ||
        !get_is_key(s, id, c->format, c->format, c->private, local_key(c))) {
        return false;
    }
    kmip_export_request request = KMIP_EXPORT_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.key_format_type = c->format;
    exported out;
    if (!kit_export(s, &request, &out)) {
        return false;
    }
    const kmip_item *block = kit_key_block(out.object);
    if (block == NULL) {
        return fail_wrong(s, "Export returned no key block");
    }
    return expect_format(s, block, c->format) &&
           same_key(s, key_of(s, block, c->private), local_key(c));
}

/* The encodings a key is registered in. */
typedef enum der_kind {
    DER_TRADITIONAL, /* PKCS#1 RSAPrivateKey or SEC 1 ECPrivateKey */
    DER_PKCS8,       /* PrivateKeyInfo */
    DER_PKCS1_PUBLIC, /* PKCS#1 RSAPublicKey */
    DER_SPKI         /* SubjectPublicKeyInfo */
} der_kind;

typedef struct register_case {
    format_case key;
    der_kind der;
} register_case;

/* Register a key in the format of the case and Get it: a private key in
 * PKCS#8, a public one in X.509. */
static bool register_in_format(session *s, const void *argument)
{
    const register_case *c = argument;
    EVP_PKEY *key = local_key(&c->key);
    kmip_bytes der;
    bool encoded = false;
    switch (c->der) {
    case DER_TRADITIONAL:
        encoded = local_private_key_to_der(s, key, &der);
        break;
    case DER_PKCS8:
        encoded = local_private_key_to_pkcs8(s, key, &der);
        break;
    case DER_PKCS1_PUBLIC:
        encoded = local_public_key_to_pkcs1(s, key, &der);
        break;
    case DER_SPKI:
        encoded = local_public_key_to_der(s, key, &der);
        break;
    }
    if (!local_ok(s, encoded)) {
        return false;
    }
    uint32_t algorithm =
        c->key.ec ? KMIP_CRYPTOGRAPHIC_ALGORITHM_EC : KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA;
    int32_t bits = c->key.ec ? 256 : 2048;
    const kmip_item *object = keep_item(
        s, make_key(c->key.private ? KMIP_TAG_PRIVATE_KEY : KMIP_TAG_PUBLIC_KEY,
                    make_key_block(c->key.format, der, algorithm, bits)));
    const char *id = NULL;
    if (!kit_register(s, object,
                      kit_key_attributes(s, algorithm, bits, c->key.private ? SIGN : VERIFY),
                      &id)) {
        return false;
    }
    if (!c->key.private) {
        return public_is_key(s, id, key);
    }
    return get_is_key(s, id, KMIP_KEY_FORMAT_TYPE_PKCS_8, KMIP_KEY_FORMAT_TYPE_PKCS_8, true, key);
}

/* KMIP says of PKCS#8 that it is an encoded private key: a server that refuses
 * to have a public key so does nothing wrong. The first time, the standard way,
 * it may be refused for something else. */
static bool of_private_keys(session *s, bool passed)
{
    if (passed || !was_refused(s) || !session_flexible(s)) {
        return passed;
    }
    const char *refused = failure_text(s);
    forgive(s);
    return fail_not_in_version(
        s, keep_format(s, "KMIP has PKCS#8 for private keys only (%s)", refused));
}

static bool fetch_public_pkcs8(session *s, const void *argument)
{
    return of_private_keys(s, fetch_in_format(s, argument));
}

static bool register_public_pkcs8(session *s, const void *argument)
{
    return of_private_keys(s, register_in_format(s, argument));
}

/* Whether it is a public key in PKCS#8, which KMIP does not have. */
static bool misnamed(const format_case *c)
{
    return !c->private && c->format == KMIP_KEY_FORMAT_TYPE_PKCS_8;
}

/* Runs the checks "Get and Export asking for the format" of a table: what
 * is sent names the format of each row. `registered` is what the check
 * registers first. */
static void fetch_checks(session *s, const format_case *cases, size_t count,
                         const char *registered)
{
    for (size_t i = 0; i < count; i++) {
        const char *format = kmip_value_name(KMIP_TAG_KEY_FORMAT_TYPE, cases[i].format);
        char *sent = format_text("Register (%s); Get (Key Format Type %s); Export (the same)",
                                 registered, format != NULL ? format : "?");
        /* [key-formats/get-and-export-in-the-format]
         * Get and Export give the key in the format they are asked for, and OpenSSL reads in it the
         * key that was registered.
         * It makes 13 checks: RSA Private Key: PKCS#1 | RSA Private Key: PKCS#8 | RSA Private Key:
         * Transparent RSA Private Key | RSA Public Key: PKCS#1 | and more.
         * KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Export (6.1.18 in 2.0 and 2.1, 6.1.24
         * in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in 3.0).
         * It sends, in KMIP 2.1, for RSA Private Key: PKCS#1 (in the others change KeyFormatType):
         *   <Operation type="Enumeration" value="Get"/>
         *   <RequestPayload>
         *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
         *     <KeyFormatType type="Enumeration" value="PKCS_1"/>
         *   </RequestPayload> */
        check(s, AREA_KEY_FORMAT, cases[i].row, "Get and Export asking for the format", sent,
              misnamed(&cases[i]) ? fetch_public_pkcs8 : fetch_in_format, &cases[i]);
        free(sent);
    }
}

static void register_checks(session *s, const register_case *cases, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        /* [key-formats/register-and-get-in-the-format]
         * The server takes a key in that format, and gives the same key in PKCS#8 if it is private
         * and in X.509 if it is public.
         * It makes 9 checks: RSA Private Key: PKCS#1 | RSA Private Key: PKCS#8 | RSA Public Key:
         * PKCS#1 | RSA Public Key: PKCS#8 | and more.
         * KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Format Type (4.26 in
         * 2.0 and 2.1, 4.29 in 3.0).
         * It sends, in KMIP 2.1, for RSA Private Key: PKCS#1 (in the others change
         * CryptographicAlgorithm, CryptographicLength, CryptographicUsageMask, KeyFormatType,
         * KeyMaterial and more):
         *   <Operation type="Enumeration" value="Register"/>
         *   <RequestPayload>
         *     <ObjectType type="Enumeration" value="PrivateKey"/>
         *     <Attributes>
         *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
         *       <CryptographicLength type="Integer" value="2048"/>
         *       <CryptographicUsageMask type="Integer" value="Sign"/>
         *       <Name>
         *         <NameValue type="TextString" value="$NAME_0"/>
         *         <NameType type="Enumeration" value="UninterpretedTextString"/>
         *       </Name>
         *     </Attributes>
         *     <PrivateKey>
         *       <KeyBlock>
         *         <KeyFormatType type="Enumeration" value="PKCS_1"/>
         *         <KeyValue>
         *           <KeyMaterial type="ByteString" value="(1191 bytes)"/>
         *         </KeyValue>
         *         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
         *         <CryptographicLength type="Integer" value="2048"/>
         *       </KeyBlock>
         *     </PrivateKey>
         *   </RequestPayload> */
        check(s, AREA_KEY_FORMAT, cases[i].key.row, "Register in the format and Get",
              cases[i].key.sent,
              misnamed(&cases[i].key) ? register_public_pkcs8 : register_in_format, &cases[i]);
    }
}

static void rsa_formats(session *s)
{
    const area AREA = AREA_KEY_FORMAT;

    static const format_case private_default = {"RSA Private Key: PKCS#1", false, true,
                                                KMIP_KEY_FORMAT_TYPE_PKCS_1, NULL};
    /* [key-formats/default-format-of-a-generated-pair]
     * Get without a format gives a key of a pair in the one that KMIP says is the default of its
     * type.
     * It makes 4 checks: RSA Private Key: PKCS#1 | RSA Public Key: PKCS#1 | EC Private Key:
     * Transparent EC Private Key | EC Public Key: Transparent EC Public Key.
     * KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
     * in 3.0).
     * It sends, in KMIP 2.1, for RSA Private Key: PKCS#1:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, AREA, private_default.row, "the default format of Get",
          "Register (RSA private key, PKCS#8); Get without Key Format Type", default_format,
          &private_default);
    static const format_case public_default = {"RSA Public Key: PKCS#1", false, false,
                                               KMIP_KEY_FORMAT_TYPE_PKCS_1, NULL};
    /* [key-formats/default-format-of-a-generated-pair]
     * Get without a format gives a key of a pair in the one that KMIP says is the default of its
     * type.
     * It makes 4 checks: RSA Private Key: PKCS#1 | RSA Public Key: PKCS#1 | EC Private Key:
     * Transparent EC Private Key | EC Public Key: Transparent EC Public Key.
     * KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
     * in 3.0).
     * It sends, in KMIP 2.1, for RSA Private Key: PKCS#1:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, AREA, public_default.row, "the default format of Get",
          "Register (RSA public key, SubjectPublicKeyInfo); Get without Key Format Type",
          default_format, &public_default);

    static const format_case private_formats[] = {
        {"RSA Private Key: PKCS#1", false, true, KMIP_KEY_FORMAT_TYPE_PKCS_1, NULL},
        {"RSA Private Key: PKCS#8", false, true, KMIP_KEY_FORMAT_TYPE_PKCS_8, NULL},
        {"RSA Private Key: Transparent RSA Private Key", false, true,
         KMIP_KEY_FORMAT_TYPE_TRANSPARENT_RSA_PRIVATE_KEY, NULL},
    };
    fetch_checks(s, private_formats, sizeof private_formats / sizeof private_formats[0],
                 "RSA private key, PKCS#8");
    static const format_case public_formats[] = {
        {"RSA Public Key: PKCS#1", false, false, KMIP_KEY_FORMAT_TYPE_PKCS_1, NULL},
        {"RSA Public Key: PKCS#8", false, false, KMIP_KEY_FORMAT_TYPE_PKCS_8, NULL},
        {"RSA Public Key: Transparent RSA Public Key", false, false,
         KMIP_KEY_FORMAT_TYPE_TRANSPARENT_RSA_PUBLIC_KEY, NULL},
        {"RSA Public Key: X.509", false, false, KMIP_KEY_FORMAT_TYPE_X_509, NULL},
    };
    fetch_checks(s, public_formats, sizeof public_formats / sizeof public_formats[0],
                 "RSA public key, SubjectPublicKeyInfo");

    static const register_case registered[] = {
        {{"RSA Private Key: PKCS#1", false, true, KMIP_KEY_FORMAT_TYPE_PKCS_1,
          "Register (RSA private key, PKCS#1 RSAPrivateKey); Get (PKCS#8)"},
         DER_TRADITIONAL},
        {{"RSA Private Key: PKCS#8", false, true, KMIP_KEY_FORMAT_TYPE_PKCS_8,
          "Register (RSA private key, PKCS#8 PrivateKeyInfo); Get (PKCS#8)"},
         DER_PKCS8},
        {{"RSA Public Key: PKCS#1", false, false, KMIP_KEY_FORMAT_TYPE_PKCS_1,
          "Register (RSA public key, PKCS#1 RSAPublicKey); Get (X.509)"},
         DER_PKCS1_PUBLIC},
        {{"RSA Public Key: PKCS#8", false, false, KMIP_KEY_FORMAT_TYPE_PKCS_8,
          "Register (RSA public key, SubjectPublicKeyInfo as PKCS#8); Get (X.509)"},
         DER_SPKI},
        {{"RSA Public Key: X.509", false, false, KMIP_KEY_FORMAT_TYPE_X_509,
          "Register (RSA public key, SubjectPublicKeyInfo as X.509); Get (the same)"},
         DER_SPKI},
    };
    register_checks(s, registered, sizeof registered / sizeof registered[0]);
}

/* Get of the EC public key as a Transparent EC Public Key with a Key
 * Compression Type: the point must be of the kind asked for. */
typedef struct compression_case {
    uint32_t compression;
    size_t point_length;
    uint8_t first_bytes[2]; /* what a point of that kind may start with */
    const char *wrong;
} compression_case;

static bool compressed_point(session *s, const void *argument)
{
    const compression_case *c = argument;
    const char *private_id = NULL, *public_id = NULL;
    if (!register_ec(s, CURVE, &private_id, &public_id)) {
        return false;
    }
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = public_id;
    request.key_format_type = KMIP_KEY_FORMAT_TYPE_TRANSPARENT_EC_PUBLIC_KEY;
    request.key_compression_type = c->compression;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    if (!GO(s, "Get", kmip_get, &request, &got)) {
        return false;
    }
    const kmip_item *block = kit_key_block(got.object);
    if (block == NULL) {
        return fail_wrong(s, "no key block");
    }
    const kmip_item *material = kit_key_material(block);
    kmip_bytes point = {NULL, 0};
    if (kmip_item_type(material) == KMIP_ITEM_TYPE_STRUCTURE &&
        format_of(block) == KMIP_KEY_FORMAT_TYPE_TRANSPARENT_EC_PUBLIC_KEY) {
        point = child_bytes(material, KMIP_TAG_Q_STRING);
    }
    return ensure(s,
                  point.data != NULL && point.len == c->point_length &&
                      (point.data[0] == c->first_bytes[0] || point.data[0] == c->first_bytes[1]),
                  "%s", c->wrong) &&
           same_key(s, public_of(s, block), local_ec(CURVE));
}

static void ec_formats(session *s)
{
    const area AREA = AREA_KEY_FORMAT;

    static const format_case private_default = {
        "EC Private Key: Transparent EC Private Key", true, true,
        KMIP_KEY_FORMAT_TYPE_TRANSPARENT_EC_PRIVATE_KEY, NULL};
    /* [key-formats/default-format-of-a-generated-pair]
     * Get without a format gives a key of a pair in the one that KMIP says is the default of its
     * type.
     * It makes 4 checks: RSA Private Key: PKCS#1 | RSA Public Key: PKCS#1 | EC Private Key:
     * Transparent EC Private Key | EC Public Key: Transparent EC Public Key.
     * KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
     * in 3.0).
     * It sends, in KMIP 2.1, for RSA Private Key: PKCS#1:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, AREA, private_default.row, "the default format of Get",
          "Register (EC P-256 private key, PKCS#8); Get without Key Format Type", default_format,
          &private_default);
    static const format_case public_default = {"EC Public Key: Transparent EC Public Key", true,
                                               false,
                                               KMIP_KEY_FORMAT_TYPE_TRANSPARENT_EC_PUBLIC_KEY,
                                               NULL};
    /* [key-formats/default-format-of-a-generated-pair]
     * Get without a format gives a key of a pair in the one that KMIP says is the default of its
     * type.
     * It makes 4 checks: RSA Private Key: PKCS#1 | RSA Public Key: PKCS#1 | EC Private Key:
     * Transparent EC Private Key | EC Public Key: Transparent EC Public Key.
     * KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
     * in 3.0).
     * It sends, in KMIP 2.1, for RSA Private Key: PKCS#1:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, AREA, public_default.row, "the default format of Get",
          "Register (EC P-256 public key, SubjectPublicKeyInfo); Get without Key Format Type",
          default_format, &public_default);

    static const format_case private_formats[] = {
        {"EC Private Key: Transparent EC Private Key", true, true,
         KMIP_KEY_FORMAT_TYPE_TRANSPARENT_EC_PRIVATE_KEY, NULL},
        {"EC Private Key: PKCS#8", true, true, KMIP_KEY_FORMAT_TYPE_PKCS_8, NULL},
        {"EC Private Key: ECPrivateKey", true, true, KMIP_KEY_FORMAT_TYPE_ECPRIVATEKEY, NULL},
    };
    fetch_checks(s, private_formats, sizeof private_formats / sizeof private_formats[0],
                 "EC P-256 private key, PKCS#8");
    static const format_case public_formats[] = {
        {"EC Public Key: Transparent EC Public Key", true, false,
         KMIP_KEY_FORMAT_TYPE_TRANSPARENT_EC_PUBLIC_KEY, NULL},
        {"EC Public Key: PKCS#8", true, false, KMIP_KEY_FORMAT_TYPE_PKCS_8, NULL},
        {"EC Public Key: X.509", true, false, KMIP_KEY_FORMAT_TYPE_X_509, NULL},
    };
    fetch_checks(s, public_formats, sizeof public_formats / sizeof public_formats[0],
                 "EC P-256 public key, SubjectPublicKeyInfo");

    static const register_case registered[] = {
        {{"EC Private Key: PKCS#8", true, true, KMIP_KEY_FORMAT_TYPE_PKCS_8,
          "Register (EC P-256 private key, PKCS#8); Get (PKCS#8)"},
         DER_PKCS8},
        {{"EC Private Key: ECPrivateKey", true, true, KMIP_KEY_FORMAT_TYPE_ECPRIVATEKEY,
          "Register (EC P-256 private key, SEC 1 ECPrivateKey); Get (PKCS#8)"},
         DER_TRADITIONAL},
        {{"EC Public Key: PKCS#8", true, false, KMIP_KEY_FORMAT_TYPE_PKCS_8,
          "Register (EC P-256 public key, SubjectPublicKeyInfo as PKCS#8); Get (X.509)"},
         DER_SPKI},
        {{"EC Public Key: X.509", true, false, KMIP_KEY_FORMAT_TYPE_X_509,
          "Register (EC P-256 public key, SubjectPublicKeyInfo as X.509); Get (the same)"},
         DER_SPKI},
    };
    register_checks(s, registered, sizeof registered / sizeof registered[0]);

    /* An uncompressed point starts with 4; a compressed one with 2 or 3,
     * which says the sign of the coordinate left out. */
    static const compression_case uncompressed = {
        KMIP_KEY_COMPRESSION_TYPE_EC_PUBLIC_KEY_TYPE_UNCOMPRESSED, 65, {4, 4},
        "the point is not an uncompressed P-256 point"};
    /* [key-formats/key-compression-type-ec-public-key-type]
     * The server gives the point of a public key with its two coordinates when it is asked for so.
     * KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Transparent EC Public Key (3.12 in 2.0 and
     * 2.1, 3.13 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <KeyFormatType type="Enumeration" value="TransparentECPublicKey"/>
     *     <KeyCompressionType type="Enumeration" value="ECPublicKeyTypeUncompressed"/>
     *   </RequestPayload> */
    check(s, AREA, "Key Compression Type: EC Public Key Type Uncompressed", "Get asking for it",
          "Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key "
          "Compression Type Uncompressed)",
          compressed_point, &uncompressed);
    static const compression_case compressed = {
        KMIP_KEY_COMPRESSION_TYPE_EC_PUBLIC_KEY_TYPE_X9_62_COMPRESSED_PRIME, 33, {2, 3},
        "the point is not a compressed P-256 point"};
    /* [key-formats/key-compression-type-ec-public-key-type-2]
     * The server gives the point of a public key compressed, with one coordinate, when it is asked
     * for so.
     * KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Transparent EC Public Key (3.12 in 2.0 and
     * 2.1, 3.13 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <KeyFormatType type="Enumeration" value="TransparentECPublicKey"/>
     *     <KeyCompressionType type="Enumeration" value="ECPublicKeyTypeX9_62CompressedPrime"/>
     *   </RequestPayload> */
    check(s, AREA, "Key Compression Type: EC Public Key Type X9.62 Compressed Prime",
          "Get asking for it",
          "Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key "
          "Compression Type X9.62 Compressed Prime)",
          compressed_point, &compressed);
}

/* ---- Key format types: PKCS#12 and certificates ---------------------------------------- */

static const char *const PKCS12_PASSWORD = "kmipkit-interop-password";

/* Import: a PKCS#12 archive with the EC key of the run, as a Private Key
 * with `link`, its PKCS#12 Password Link, which the request becomes the owner
 * of. Gives the identifier asked for and the one the server answered. */
static bool import_pkcs12(session *s, kmip_bytes archive, kmip_item *link, const char **asked,
                          const char **imported)
{
    const kmip_item *object = keep_item(
        s, make_key(KMIP_TAG_PRIVATE_KEY, make_key_block(KMIP_KEY_FORMAT_TYPE_PKCS_12, archive,
                                                         KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256)));
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_item(attributes, link);
    *asked = new_name(s);
    kmip_import_request request = KMIP_IMPORT_REQUEST_INIT;
    request.unique_identifier.text = *asked;
    request.object_type = KMIP_OBJECT_TYPE_PRIVATE_KEY;
    request.attributes = attributes;
    request.object = object;
    kmip_import_response answer = KMIP_IMPORT_RESPONSE_INIT;
    if (!GO(s, "Import", kmip_import, &request, &answer)) {
        return false;
    }
    *imported = answer.unique_identifier.text;
    track(s, *imported);
    return true;
}

/* The object a link attribute points to, kept by the session; NULL if the
 * item is not a link. */
static const char *linked_object(session *s, const kmip_item *link)
{
    char *linked = kmip_item_copy_linked_object(link);
    return linked != NULL ? keep_string(s, linked) : NULL;
}

/* Tracks an object that a Link of the imported key names, or that the server
 * may have made by another name, if it is of the archive, its certificate or its public key: the server made it. Another is
 * told, and never destroyed. */
static void track_linked(session *s, const char *id, kmip_bytes archive)
{
    bool its = false;
    const kmip_item *found = NULL;
    kmip_bytes certificate;
    if (kit_get(s, id, &found)) {
        if (kmip_item_tag(found) == KMIP_TAG_CERTIFICATE) {
            its = local_pkcs12_certificate(s, archive, PKCS12_PASSWORD, &certificate) &&
                  bytes_equal(child_bytes(found, KMIP_TAG_CERTIFICATE_VALUE), certificate);
        } else if (kmip_item_tag(found) == KMIP_TAG_PUBLIC_KEY) {
            its = same_key(s, public_of(s, kit_key_block(found)), local_ec(CURVE));
        }
    }
    const bool gone = was_gone(s);
    forgive(s);
    if (gone) {
        return;
    }
    if (its) {
        track(s, id);
    } else {
        note(s, "the server has %s, which is not of the archive: it is left as it was", id);
    }
}

static bool pkcs12_import(session *s, const void *argument)
{
    (void)argument;
    const char *secret = NULL;
    kmip_bytes archive;
    if (!local_ok(s, local_pkcs12(s, local_ec(CURVE), PKCS12_PASSWORD, &archive)) ||
        !register_password(s, text_bytes(PKCS12_PASSWORD), &secret)) {
        return false;
    }
    const char *new_id = NULL, *imported = NULL;
    if (!import_pkcs12(s, archive,
                       make_link_attribute(s, KMIP_LINK_TYPE_PKCS_12_PASSWORD_LINK, secret),
                       &new_id, &imported)) {
        return false;
    }
    /* Cosmian KMS also makes a public key, which no Link of the private key
     * names: "<identifier>_pk". */
    if (server_is(s, "cosmian")) {
        track_linked(s, keep_format(s, "%s_pk", new_id), archive);
    }
    if (!get_is_key(s, imported, KMIP_KEY_FORMAT_TYPE_PKCS_8, 0, true, local_ec(CURVE))) {
        return false;
    }
    /* In 2.x both are in Link. */
    const uint32_t tags[] = {link_tag(s, KMIP_LINK_TYPE_PKCS_12_CERTIFICATE_LINK),
                             link_tag(s, KMIP_LINK_TYPE_CERTIFICATE_LINK)};
    item_array links;
    if (!kit_attributes(s, imported, tags, tags[0] == tags[1] ? 1 : 2, &links)) {
        return false;
    }
    note(s, "links of the private key: %s", items_line(s, links));
    const char *certificate = NULL;
    for (size_t i = 0; i < links.count; i++) {
        const char *linked = linked_object(s, links.items[i]);
        if (linked == NULL || strcmp(linked, secret) == 0) {
            continue;
        }
        track_linked(s, linked, archive);
        uint32_t type = kmip_item_link_type(links.items[i]);
        if (type == KMIP_LINK_TYPE_PKCS_12_CERTIFICATE_LINK ||
            type == KMIP_LINK_TYPE_CERTIFICATE_LINK) {
            certificate = linked;
        }
    }
    kmip_bytes expected;
    stored_certificate found;
    return ensure(s, certificate != NULL, "the private key has no link to its certificate: %s",
                  items_line(s, links)) &&
           local_ok(s, local_pkcs12_certificate(s, archive, PKCS12_PASSWORD, &expected)) &&
           get_certificate(s, certificate, &found) &&
           ensure(s, bytes_equal(found.der, expected),
                  "the certificate it links to is not the one of the archive");
}

static bool pkcs12_import_cosmian(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes archive;
    if (!local_ok(s, local_pkcs12(s, local_ec(CURVE), PKCS12_PASSWORD, &archive))) {
        return false;
    }
    const char *new_id = NULL, *imported = NULL;
    if (!import_pkcs12(s, archive,
                       make_link(s, KMIP_LINK_TYPE_PKCS_12_PASSWORD_LINK, PKCS12_PASSWORD),
                       &new_id, &imported)) {
        return false;
    }
    track_linked(s, keep_format(s, "%s_pk", new_id), archive);
    static const uint32_t link_tag[] = {KMIP_TAG_LINK};
    item_array links;
    if (!kit_attributes(s, imported, link_tag, 1, &links)) {
        return false;
    }
    for (size_t i = 0; i < links.count; i++) {
        const char *linked = linked_object(s, links.items[i]);
        if (linked != NULL) {
            track_linked(s, linked, archive);
        }
    }
    return get_is_key(s, imported, KMIP_KEY_FORMAT_TYPE_PKCS_8, 0, true, local_ec(CURVE));
}

static bool verify_with_certificate(session *s, const void *argument)
{
    (void)argument;
    EVP_PKEY *key = local_rsa();
    kmip_bytes der;
    if (!local_ok(s, local_certificate(s, key, "kmipkit-interop-verify", &der))) {
        return false;
    }
    const char *id = NULL;
    kmip_attributes *verifies = keep_attributes(s);
    kmip_attributes_add_mask(verifies, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, VERIFY);
    if (!kit_register(s, certificate_object(s, der), verifies, &id)) {
        return false;
    }
    /* A server may or may not have certificates activated: either is fine. */
    if (!kit_activate(s, id)) {
        forgive(s);
    }
    kmip_bytes data = text_bytes("verified with a certificate");
    kmip_bytes signature;
    if (!local_ok(s, local_sign(s, key, KMIP_HASHING_ALGORITHM_SHA_256, LOCAL_RSA_PKCS1, data,
                                &signature))) {
        return false;
    }
    kmip_signature_verify_request request = KMIP_SIGNATURE_VERIFY_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.data = data_of(data);
    request.signature_data = signature;
    request.cryptographic_parameters =
        kit_padded(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, KMIP_PADDING_METHOD_PKCS1_V1_5,
                   KMIP_HASHING_ALGORITHM_SHA_256);
    kmip_signature_verify_response verified = KMIP_SIGNATURE_VERIFY_RESPONSE_INIT;
    if (!GO(s, "Signature Verify", kmip_signature_verify, &request, &verified)) {
        return false;
    }
    uint32_t validity = verified.validity_indicator;
    /* As the Rust verifier prints an optional enumeration. */
    const char *found = validity == 0
                            ? "None"
                            : keep_format(s, "Some(%s)",
                                          enum_name(s, KMIP_TAG_VALIDITY_INDICATOR, validity));
    if (!ensure(s, validity == KMIP_VALIDITY_INDICATOR_VALID, "a valid signature gives %s",
                found)) {
        return false;
    }
    static const char WHAT[] = "Signature Verify of altered data";
    request.data = data_of(text_bytes("something else"));
    kmip_signature_verify_response altered = KMIP_SIGNATURE_VERIFY_RESPONSE_INIT;
    bool answered = GO(s, WHAT, kmip_signature_verify, &request, &altered);
    return expect_invalid(s, WHAT, answered, altered.validity_indicator);
}

static void other_formats(session *s)
{
    const area AREA = AREA_KEY_FORMAT;

    /* [key-formats/private-key-pkcs-12]
     * From an archive whose password is in a secret of the server, it takes the key and its
     * certificate: the key has a Link to the certificate, which is that of the archive.
     * KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Link (4.31 in 2.0 and 2.1).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Import"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$NAME_0"/>
     *     <ObjectType type="Enumeration" value="PrivateKey"/>
     *     <Attributes>
     *       <Link>
     *         <LinkType type="Enumeration" value="PKCS_12PasswordLink"/>
     *         <LinkedObjectIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *       </Link>
     *     </Attributes>
     *     <PrivateKey>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="PKCS_12"/>
     *         <KeyValue>
     *           <KeyMaterial type="ByteString" value="(bytes)"/>
     *         </KeyValue>
     *         <CryptographicAlgorithm type="Enumeration" value="EC"/>
     *         <CryptographicLength type="Integer" value="256"/>
     *       </KeyBlock>
     *     </PrivateKey>
     *   </RequestPayload> */
    check(s, AREA, "Private Key: PKCS#12", "Import an archive with a key and its certificate",
          "Register (Secret Data: the password); Import (Private Key, PKCS#12 key block, Link "
          "PKCS#12 Password Link to the secret); Get; Get Attributes (Link); Get of the "
          "certificate it links to, which must be the one of the archive",
          pkcs12_import, NULL);
    /* [vendor-cosmian/import-a-pkcs-12-with-its-password]
     * Cosmian KMS takes the password of an archive in the Link itself: the key can be read, and has
     * a Link to its certificate.
     * KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Link (4.31 in 2.0 and 2.1).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Import"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$NAME_0"/>
     *     <ObjectType type="Enumeration" value="PrivateKey"/>
     *     <Attributes>
     *       <Link>
     *         <LinkType type="Enumeration" value="PKCS_12PasswordLink"/>
     *         <LinkedObjectIdentifier type="TextString" value="kmipkit-interop-password"/>
     *       </Link>
     *     </Attributes>
     *     <PrivateKey>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="PKCS_12"/>
     *         <KeyValue>
     *           <KeyMaterial type="ByteString" value="(bytes)"/>
     *         </KeyValue>
     *         <CryptographicAlgorithm type="Enumeration" value="EC"/>
     *         <CryptographicLength type="Integer" value="256"/>
     *       </KeyBlock>
     *     </PrivateKey>
     *   </RequestPayload> */
    check(s, AREA_VENDOR_COSMIAN, "Import: a PKCS#12 with its password in the link",
          "an EC P-256 key",
          "Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link whose Linked Object "
          "Identifier is the password itself); Get",
          pkcs12_import_cosmian, NULL);

    /* Verifying with the registered certificate shows the server reads the
     * key inside an X.509 certificate. */
    /* [key-formats/certificate-x-509]
     * A signature is verified with a certificate that was registered: Valid for its data, and not
     * for other data.
     * KMIP: Signature Verify (6.1.50 in 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0); Certificate (2.1 in 2.0
     * and 2.1, 2.2.1 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="SignatureVerify"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
     *       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
     *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(27 bytes)"/>
     *     <SignatureData type="ByteString" value="(256 bytes)"/>
     *   </RequestPayload> */
    check(s, AREA, "Certificate: X.509", "Signature Verify with a registered certificate",
          "Register (Certificate, X.509, RSA, Cryptographic Usage Mask Verify); Activate; "
          "Signature Verify (PKCS#1 v1.5, SHA-256) "
          "with the certificate's identifier (valid, then altered data)",
          verify_with_certificate, NULL);
}

void checks_objects(session *s)
{
    object_types(s);
    base_objects(s);
    transparent_keys(s);
    symmetric_formats(s);
    rsa_formats(s);
    ec_formats(s);
    other_formats(s);
}
