/*
 * Algorithms and modes: key generation, key pairs, encryption, signatures,
 * MACs, hashes, key derivation and key wrapping.
 *
 * Wherever OpenSSL has the algorithm, the server's result is compared with
 * what OpenSSL computes, in both directions.
 *
 * The counterpart of verifications/runners/rust/src/checks/algorithms.rs: the same
 * checks in the same order, with the same rows, variants and texts.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/objects.h>

#include "checks.h"

#define SIGN KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN
#define VERIFY KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY

#define COUNT(table) (sizeof(table) / sizeof((table)[0]))

/* ---- Small helpers ------------------------------------------------------------ */

/* Bytes as the Data of a cryptographic operation. */
static kmip_data data_of(kmip_bytes bytes)
{
    kmip_data data = {bytes.data, bytes.len, KMIP_DATA_BYTES, 0};
    return data;
}

/* Whether both are the same sequence of bytes; two empty ones are, wherever
 * they point. */
static bool same_bytes(kmip_bytes a, kmip_bytes b)
{
    return a.len == b.len && (a.len == 0 || memcmp(a.data, b.data, a.len) == 0);
}

/* A piece of other bytes. Nothing is copied. */
static kmip_bytes slice(kmip_bytes bytes, size_t from, size_t length)
{
    return bytes_of(bytes.data + from, length);
}

static const kmip_bytes NO_BYTES = {NULL, 0};

/* The name of an enumeration value, or its number as the Rust library
 * prints one it has no name for; for texts made outside a check, where the
 * session keeps nothing. */
static void value_text(char *out, size_t size, uint32_t tag, uint32_t value)
{
    const char *name = kmip_value_name(tag, value);
    if (name != NULL) {
        snprintf(out, size, "%s", name);
    } else {
        snprintf(out, size, "0x%08X", (unsigned)value);
    }
}

/* A Validity Indicator of a response as the Rust verifier prints it. */
static const char *validity_text(session *s, uint32_t indicator)
{
    switch (indicator) {
    case 0:
        return "None";
    case KMIP_VALIDITY_INDICATOR_VALID:
        return "Some(Valid)";
    case KMIP_VALIDITY_INDICATOR_INVALID:
        return "Some(Invalid)";
    case KMIP_VALIDITY_INDICATOR_UNKNOWN:
        return "Some(Unknown)";
    default:
        return keep_format(s, "Some(Unknown(%u))", (unsigned)indicator);
    }
}

/* What a check does when the server may either answer Invalid or refuse:
 * `sent` is whether the request was answered. A refusal is noted, with
 * `what` naming what was verified, and the check goes on. */
static bool invalid_or_refused(session *s, bool sent, uint32_t indicator, const char *what)
{
    if (sent) {
        return ensure(s, indicator == KMIP_VALIDITY_INDICATOR_INVALID, "%s gives %s", what,
                      validity_text(s, indicator));
    }
    if (!was_refused(s)) {
        return false;
    }
    const char *reason = refusal_reason(s);
    forgive(s);
    note(s, "%s is refused with %s instead of answered Invalid", what, reason);
    return true;
}

/* ---- Create ------------------------------------------------------------------- */

typedef struct generated_key {
    const char *row;
    uint32_t algorithm;
    int32_t bits;
    uint32_t usage;
} generated_key;

static const generated_key GENERATED_KEYS[] = {
    {"AES-128", KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 128, CIPHER_USAGE},
    {"AES-192", KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 192, CIPHER_USAGE},
    {"AES-256", KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 256, CIPHER_USAGE},
    {"AES-512 (for XTS)", KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 512, CIPHER_USAGE},
    {"ChaCha20-256", KMIP_CRYPTOGRAPHIC_ALGORITHM_CHACHA20, 256, CIPHER_USAGE},
    {"ChaCha20-Poly1305-256", KMIP_CRYPTOGRAPHIC_ALGORITHM_CHACHA20POLY1305, 256, CIPHER_USAGE},
    {"HMAC-SHA1", KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA1, 160, MAC_USAGE},
    {"HMAC-SHA224", KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA224, 224, MAC_USAGE},
    {"HMAC-SHA256", KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA256, 256, MAC_USAGE},
    {"HMAC-SHA384", KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA384, 384, MAC_USAGE},
    {"HMAC-SHA512", KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA512, 512, MAC_USAGE},
    {"HMAC-SHA3-256", KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA3_256, 256, MAC_USAGE},
    {"HMAC-SHA3-512", KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA3_512, 512, MAC_USAGE},
    /* The length the test cases of the standard give a three-key 3DES key
     * (SKFF-M-4-21 and the others of the kind). */
    {"3DES-168", KMIP_CRYPTOGRAPHIC_ALGORITHM_3DES, 168, CIPHER_USAGE},
    {"Camellia-256", KMIP_CRYPTOGRAPHIC_ALGORITHM_CAMELLIA, 256, CIPHER_USAGE},
    {"ARIA-256", KMIP_CRYPTOGRAPHIC_ALGORITHM_ARIA, 256, CIPHER_USAGE},
    {"SM4-128", KMIP_CRYPTOGRAPHIC_ALGORITHM_SM4, 128, CIPHER_USAGE},
    {"Twofish-256", KMIP_CRYPTOGRAPHIC_ALGORITHM_TWOFISH, 256, CIPHER_USAGE},
};

static bool create_and_get(session *s, const void *argument)
{
    const generated_key *wanted = argument;
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    wanted->algorithm);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, wanted->bits);
    kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, wanted->usage);
    kmip_attributes_add_name(attributes, new_name(s), 0);
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    if (!GO(s, "Create", kmip_create, &request, &created)) {
        return false;
    }
    const char *id = created.unique_identifier.text;
    track(s, id);

    kmip_bytes key;
    if (!kit_get_bytes(s, id, &key) ||
        !ensure(s, kit_key_bits(wanted->algorithm, key.len) == wanted->bits,
                "the key has %zu bits", key.len * 8)) {
        return false;
    }
    static const uint32_t TAGS[] = {KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_TAG_CRYPTOGRAPHIC_LENGTH};
    item_array found;
    if (!kit_attributes(s, id, TAGS, COUNT(TAGS), &found)) {
        return false;
    }
    const kmip_item *algorithm = keep_item(
        s, kmip_item_enumeration(KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM, wanted->algorithm));
    const kmip_item *length =
        keep_item(s, kmip_item_integer(KMIP_TAG_CRYPTOGRAPHIC_LENGTH, wanted->bits));
    return ensure(s, items_contain(found, algorithm) && items_contain(found, length),
                  "the attributes are %s", items_line(s, found));
}

static void key_generation(session *s)
{
    for (size_t i = 0; i < COUNT(GENERATED_KEYS); i++) {
        const generated_key *key = &GENERATED_KEYS[i];
        char *sent = format_text(
            "Create (Symmetric Key, %s, %d); Get; Get Attributes (Cryptographic Algorithm, "
            "Cryptographic Length)",
            kmip_value_name(KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM, key->algorithm), (int)key->bits);
        /* [key-generation/create]
         * The server makes a key of that algorithm: Get gives as many bytes as its length says, and
         * its attributes are those that were asked for.
         * It makes 18 checks: AES-128 | AES-192 | AES-256 | AES-512 (for XTS) | and more.
         * KMIP: Create (6.1.8); Cryptographic Algorithm (4.13 in 2.0 and 2.1, 4.15 in 3.0);
         * Cryptographic Length (4.15 in 2.0 and 2.1, 4.17 in 3.0).
         * It sends, in KMIP 2.1, for AES-128 (in the others change CryptographicAlgorithm,
         * CryptographicLength, CryptographicUsageMask):
         *   <Operation type="Enumeration" value="Create"/>
         *   <RequestPayload>
         *     <ObjectType type="Enumeration" value="SymmetricKey"/>
         *     <Attributes>
         *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
         *       <CryptographicLength type="Integer" value="128"/>
         *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
         *       <Name>
         *         <NameValue type="TextString" value="$NAME_0"/>
         *         <NameType type="Enumeration" value="UninterpretedTextString"/>
         *       </Name>
         *     </Attributes>
         *   </RequestPayload> */
        check(s, AREA_KEY_GENERATION, key->row, "Create and Get", sent, create_and_get, key);
        free(sent);
    }
}

/* ---- Create Key Pair ---------------------------------------------------------- */

/* What the public key of a generated pair must be. */
typedef enum pair_kind {
    PAIR_RSA,  /* `expected` is the number of bits */
    PAIR_EC,   /* `expected` is the OpenSSL NID of the curve */
    PAIR_OTHER, /* `expected` is the OpenSSL identifier of the key type */
    PAIR_DSA,  /* `expected` is the number of bits */
    PAIR_DH,   /* `expected` is the number of bits */
    /* An algorithm this OpenSSL may not have: `expected` is its place in
     * SPKIS. */
    PAIR_SPKI
} pair_kind;

#define BYTES(literal) {(const uint8_t *)(literal), sizeof(literal) - 1}

/* FIPS 203, 204 and 205, with the object identifiers NIST gives them. */
enum {
    SPKI_ML_KEM_512,
    SPKI_ML_KEM_768,
    SPKI_ML_KEM_1024,
    SPKI_ML_DSA_44,
    SPKI_ML_DSA_65,
    SPKI_ML_DSA_87,
    SPKI_SLH_DSA_SHA2_128S
};
static const spki SPKIS[] = {
    [SPKI_ML_KEM_512] = {BYTES("\x30\x82\x03\x32\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04"
                 "\x04\x01\x03\x82\x03\x21\x00"),
           800},
    [SPKI_ML_KEM_768] = {BYTES("\x30\x82\x04\xB2\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04"
                 "\x04\x02\x03\x82\x04\xA1\x00"),
           1184},
    [SPKI_ML_KEM_1024] = {BYTES("\x30\x82\x06\x32\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04"
                 "\x04\x03\x03\x82\x06\x21\x00"),
           1568},
    [SPKI_ML_DSA_44] = {BYTES("\x30\x82\x05\x32\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04"
                 "\x03\x11\x03\x82\x05\x21\x00"),
           1312},
    [SPKI_ML_DSA_65] = {BYTES("\x30\x82\x07\xB2\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04"
                 "\x03\x12\x03\x82\x07\xA1\x00"),
           1952},
    [SPKI_ML_DSA_87] = {BYTES("\x30\x82\x0A\x32\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04"
                 "\x03\x13\x03\x82\x0A\x21\x00"),
           2592},
    [SPKI_SLH_DSA_SHA2_128S] = {BYTES("\x30\x30\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04"
                                      "\x03\x14\x03\x21\x00"),
                                32},
};

const spki *const ML_KEM_768_SPKI = &SPKIS[SPKI_ML_KEM_768];
const spki *const ML_DSA_65_SPKI = &SPKIS[SPKI_ML_DSA_65];

/* The keys of RFC 8410, by the algorithm that their key block says: one of
 * SLH-DSA has as many bytes as two of them. */
static const struct {
    uint32_t algorithm;
    spki of;
} EDWARDS_SPKIS[] = {
    {KMIP_CRYPTOGRAPHIC_ALGORITHM_ED25519,
     {BYTES("\x30\x2A\x30\x05\x06\x03\x2B\x65\x70\x03\x21\x00"), 32}},
    {KMIP_CRYPTOGRAPHIC_ALGORITHM_ED448,
     {BYTES("\x30\x43\x30\x05\x06\x03\x2B\x65\x71\x03\x3A\x00"), 57}},
    {KMIP_CRYPTOGRAPHIC_ALGORITHM_ECDH,
     {BYTES("\x30\x2A\x30\x05\x06\x03\x2B\x65\x6E\x03\x21\x00"), 32}},
    {KMIP_CRYPTOGRAPHIC_ALGORITHM_ECDH,
     {BYTES("\x30\x42\x30\x05\x06\x03\x2B\x65\x6F\x03\x39\x00"), 56}},
};

bool raw_public_info(session *s, uint32_t algorithm, kmip_bytes raw, kmip_bytes *der)
{
    const spki *known = NULL;
    for (size_t i = 0; known == NULL && i < COUNT(EDWARDS_SPKIS); i++) {
        if (EDWARDS_SPKIS[i].algorithm == algorithm && EDWARDS_SPKIS[i].of.key_bytes == raw.len) {
            known = &EDWARDS_SPKIS[i].of;
        }
    }
    for (size_t i = 0; known == NULL && i < COUNT(SPKIS); i++) {
        if (SPKIS[i].key_bytes == raw.len) {
            known = &SPKIS[i];
        }
    }
    if (known == NULL) {
        return fail_wrong(s, "the public key came as %zu bytes, of no known algorithm", raw.len);
    }
    const kmip_bytes start = known->start;
    uint8_t *info = keep_new(s, start.len + raw.len);
    memcpy(info, start.data, start.len);
    memcpy(info + start.len, raw.data, raw.len);
    *der = bytes_of(info, start.len + raw.len);
    return true;
}

typedef struct key_pair {
    const char *row;
    const char *variant;
    uint32_t algorithm;
    /* The algorithm is one of a later KMIP version, to be sent as the number
     * the server reads and not by its name. */
    bool by_value;
    int32_t bits;   /* 0: no Cryptographic Length */
    uint32_t curve; /* 0: no Recommended Curve */
    pair_kind kind;
    int expected;
} key_pair;

#define BY_VALUE "by the KMIP 3.0 value, in this version's message"

static const key_pair KEY_PAIRS[] = {
    {"RSA-1024", "RSA", KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, false, 1024, 0, PAIR_RSA, 1024},
    {"RSA-2048", "RSA", KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, false, 2048, 0, PAIR_RSA, 2048},
    {"RSA-3072", "RSA", KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, false, 3072, 0, PAIR_RSA, 3072},
    {"RSA-4096", "RSA", KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, false, 4096, 0, PAIR_RSA, 4096},
    {"EC P-192", "EC", KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, false, 192, KMIP_RECOMMENDED_CURVE_P_192,
     PAIR_EC, NID_X9_62_prime192v1},
    {"EC P-224", "EC", KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, false, 224, KMIP_RECOMMENDED_CURVE_P_224,
     PAIR_EC, NID_secp224r1},
    {"EC P-256", "EC", KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, false, 256, KMIP_RECOMMENDED_CURVE_P_256,
     PAIR_EC, NID_X9_62_prime256v1},
    {"EC P-256", "ECDSA", KMIP_CRYPTOGRAPHIC_ALGORITHM_ECDSA, false, 256,
     KMIP_RECOMMENDED_CURVE_P_256, PAIR_EC, NID_X9_62_prime256v1},
    {"EC P-256", "ECDH", KMIP_CRYPTOGRAPHIC_ALGORITHM_ECDH, false, 256,
     KMIP_RECOMMENDED_CURVE_P_256, PAIR_EC, NID_X9_62_prime256v1},
    {"EC P-256", "EC, the curve implied by the length", KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, false,
     256, 0, PAIR_EC, NID_X9_62_prime256v1},
    {"EC P-384", "EC", KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, false, 384, KMIP_RECOMMENDED_CURVE_P_384,
     PAIR_EC, NID_secp384r1},
    {"EC P-521", "EC", KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, false, 521, KMIP_RECOMMENDED_CURVE_P_521,
     PAIR_EC, NID_secp521r1},
    {"EC secp256k1", "EC", KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, false, 256,
     KMIP_RECOMMENDED_CURVE_SECP256K1, PAIR_EC, NID_secp256k1},
    {"EC brainpoolP256r1", "EC", KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, false, 256,
     KMIP_RECOMMENDED_CURVE_BRAINPOOLP256R1, PAIR_EC, NID_brainpoolP256r1},
    {"X25519", "ECDH with CURVE25519", KMIP_CRYPTOGRAPHIC_ALGORITHM_ECDH, false, 256,
     KMIP_RECOMMENDED_CURVE_CURVE25519, PAIR_OTHER, EVP_PKEY_X25519},
    {"X25519", "EC with CURVE25519", KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, false, 256,
     KMIP_RECOMMENDED_CURVE_CURVE25519, PAIR_OTHER, EVP_PKEY_X25519},
    {"X448", "ECDH with CURVE448", KMIP_CRYPTOGRAPHIC_ALGORITHM_ECDH, false, 448,
     KMIP_RECOMMENDED_CURVE_CURVE448, PAIR_OTHER, EVP_PKEY_X448},
    {"Ed25519", "Cryptographic Algorithm Ed25519", KMIP_CRYPTOGRAPHIC_ALGORITHM_ED25519, false,
     256, 0, PAIR_OTHER, EVP_PKEY_ED25519},
    {"Ed25519", "Cryptographic Algorithm Ed25519 with CURVE25519",
     KMIP_CRYPTOGRAPHIC_ALGORITHM_ED25519, false, 256, KMIP_RECOMMENDED_CURVE_CURVE25519,
     PAIR_OTHER, EVP_PKEY_ED25519},
    {"Ed448", "Cryptographic Algorithm Ed448", KMIP_CRYPTOGRAPHIC_ALGORITHM_ED448, false, 456, 0,
     PAIR_OTHER, EVP_PKEY_ED448},
    {"DSA-2048", "DSA", KMIP_CRYPTOGRAPHIC_ALGORITHM_DSA, false, 2048, 0, PAIR_DSA, 2048},
    {"DH-2048", "DH", KMIP_CRYPTOGRAPHIC_ALGORITHM_DH, false, 2048, 0, PAIR_DH, 2048},
    {"ML-KEM-512", "by name", KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_KEM_512, false, 0, 0, PAIR_SPKI,
     SPKI_ML_KEM_512},
    {"ML-KEM-512", BY_VALUE, KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_KEM_512, true, 0, 0, PAIR_SPKI,
     SPKI_ML_KEM_512},
    {"ML-KEM-768", "by name", KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_KEM_768, false, 0, 0, PAIR_SPKI,
     SPKI_ML_KEM_768},
    {"ML-KEM-768", BY_VALUE, KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_KEM_768, true, 0, 0, PAIR_SPKI,
     SPKI_ML_KEM_768},
    {"ML-KEM-1024", "by name", KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_KEM_1024, false, 0, 0, PAIR_SPKI,
     SPKI_ML_KEM_1024},
    {"ML-KEM-1024", BY_VALUE, KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_KEM_1024, true, 0, 0, PAIR_SPKI,
     SPKI_ML_KEM_1024},
    {"ML-DSA-44", "by name", KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_DSA_44, false, 0, 0, PAIR_SPKI,
     SPKI_ML_DSA_44},
    {"ML-DSA-44", BY_VALUE, KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_DSA_44, true, 0, 0, PAIR_SPKI,
     SPKI_ML_DSA_44},
    {"ML-DSA-65", "by name", KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_DSA_65, false, 0, 0, PAIR_SPKI,
     SPKI_ML_DSA_65},
    {"ML-DSA-65", BY_VALUE, KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_DSA_65, true, 0, 0, PAIR_SPKI,
     SPKI_ML_DSA_65},
    {"ML-DSA-87", "by name", KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_DSA_87, false, 0, 0, PAIR_SPKI,
     SPKI_ML_DSA_87},
    {"ML-DSA-87", BY_VALUE, KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_DSA_87, true, 0, 0, PAIR_SPKI,
     SPKI_ML_DSA_87},
    {"SLH-DSA-SHA2-128s", "by name", KMIP_CRYPTOGRAPHIC_ALGORITHM_SLH_DSA_SHA2_128S, false, 0, 0,
     PAIR_SPKI, SPKI_SLH_DSA_SHA2_128S},
    {"SLH-DSA-SHA2-128s", BY_VALUE, KMIP_CRYPTOGRAPHIC_ALGORITHM_SLH_DSA_SHA2_128S, true, 0, 0,
     PAIR_SPKI, SPKI_SLH_DSA_SHA2_128S},
};

/* An OpenSSL key type as the Rust verifier prints it. */
static const char *key_type_text(session *s, int type)
{
    return keep_format(s, "Id(%d)", type);
}

static bool create_key_pair(session *s, const void *argument)
{
    const key_pair *pair = argument;
    uint32_t private_usage = SIGN, public_usage = VERIFY;
    if (pair->kind == PAIR_OTHER &&
        (pair->expected == EVP_PKEY_X25519 || pair->expected == EVP_PKEY_X448)) {
        private_usage = KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT;
        public_usage = KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT;
    } else if (pair->kind == PAIR_DH) {
        private_usage = public_usage = KMIP_CRYPTOGRAPHIC_USAGE_MASK_KEY_AGREEMENT;
    } else if (pair->kind == PAIR_SPKI && pair->expected <= SPKI_ML_KEM_1024) {
        private_usage = KEM_PRIVATE_USAGE;
        public_usage = KEM_PUBLIC_USAGE;
    }
    const char *private = NULL, *public = NULL;
    bool created =
        pair->by_value
            ? kit_create_key_pair_by_value(s, pair->algorithm, pair->bits, pair->curve,
                                           private_usage, public_usage, &private, &public)
            : kit_create_key_pair(s, pair->algorithm, pair->bits, pair->curve, private_usage,
                                  public_usage, &private, &public);
    if (!created ||
        !expect_link(s, private, KMIP_LINK_TYPE_PUBLIC_KEY_LINK, public) ||
        !expect_link(s, public, KMIP_LINK_TYPE_PRIVATE_KEY_LINK, private)) {
        return false;
    }
    kmip_bytes der;
    if (!kit_public_key_info(s, public, &der)) {
        return false;
    }
    if (pair->kind == PAIR_SPKI) {
        const spki *wanted = &SPKIS[pair->expected];
        return ensure(s,
                      der.len == wanted->start.len + wanted->key_bytes &&
                          memcmp(der.data, wanted->start.data, wanted->start.len) == 0,
                      "the public key is not a SubjectPublicKeyInfo of %s: %s", pair->row,
                      kit_hex(s, der));
    }
    EVP_PKEY *key = local_public_key_from_der(s, der);
    if (key == NULL) {
        return fail_wrong(s, "OpenSSL cannot read the public key: %s", local_reason(s));
    }
    int type = EVP_PKEY_get_base_id(key);
    switch (pair->kind) {
    case PAIR_RSA:
    case PAIR_DSA:
    case PAIR_DH:
        return ensure(s,
                      (pair->kind == PAIR_RSA   ? type == EVP_PKEY_RSA
                       : pair->kind == PAIR_DSA ? type == EVP_PKEY_DSA
                                                : type == EVP_PKEY_DH || type == EVP_PKEY_DHX) &&
                          EVP_PKEY_get_bits(key) == pair->expected,
                      "the public key is %s of %d bits", key_type_text(s, type),
                      EVP_PKEY_get_bits(key));
    case PAIR_EC: {
        int curve = local_curve(key);
        return ensure(s, curve == pair->expected, "the public key is %s on %s",
                      key_type_text(s, type),
                      curve == NID_undef ? "None" : keep_format(s, "Some(Nid(%d))", curve));
    }
    case PAIR_OTHER:
        return ensure(s, type == pair->expected, "the public key is %s, expected %s",
                      key_type_text(s, type), key_type_text(s, pair->expected));
    case PAIR_SPKI: /* compared above */
        break;
    }
    return true;
}

static void key_pairs(session *s)
{
    for (size_t i = 0; i < COUNT(KEY_PAIRS); i++) {
        const key_pair *pair = &KEY_PAIRS[i];
        char algorithm[80], curve[80];
        if (pair->by_value) {
            snprintf(algorithm, sizeof algorithm, "0x%08X", (unsigned)pair->algorithm);
        } else {
            value_text(algorithm, sizeof algorithm, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                       pair->algorithm);
        }
        value_text(curve, sizeof curve, KMIP_TAG_RECOMMENDED_CURVE, pair->curve);
        text sent = {0};
        text_addf(&sent, "Create Key Pair (Cryptographic Algorithm %s", algorithm);
        if (pair->bits != 0) {
            text_addf(&sent, ", Cryptographic Length %d", (int)pair->bits);
        }
        if (pair->curve != 0) {
            text_addf(&sent, ", Recommended Curve %s", curve);
        }
        text_add(&sent, "); Get the public key (PKCS#8); Get Attributes (Link)");
        /* [key-pairs/create]
         * The server makes a pair of that algorithm: each key has a Link to the other, and OpenSSL
         * reads the public one as a key of that algorithm, length or curve.
         * It makes 36 checks: RSA-1024: RSA | RSA-2048: RSA | RSA-3072: RSA | RSA-4096: RSA | and
         * more.
         * KMIP: Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11 in 3.0); Cryptographic Domain
         * Parameters (4.14 in 2.0 and 2.1, 4.16 in 3.0).
         * It sends, in KMIP 2.1, for RSA-1024: RSA (in the others change CryptographicAlgorithm,
         * CryptographicDomainParameters, CryptographicLength, CryptographicUsageMask, Name and
         * more):
         *   <Operation type="Enumeration" value="CreateKeyPair"/>
         *   <RequestPayload>
         *     <CommonAttributes>
         *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
         *       <CryptographicLength type="Integer" value="1024"/>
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
        check(s, AREA_KEY_PAIR, pair->row, pair->variant, sent.data, create_key_pair, pair);
        free(sent.data);
    }
}

/* ---- Encrypt and Decrypt ------------------------------------------------------ */

/* A symmetric cipher to check against OpenSSL. */
typedef struct symmetric {
    const char *row;
    const char *variant;
    uint32_t key_algorithm;
    size_t key_bytes;
    crypto_parameters parameters;
    size_t iv_bytes;
    size_t plaintext_bytes;
    /* The OpenSSL cipher (NULL: none), and whether it pads. */
    const EVP_CIPHER *(*local)(void);
    bool padding;
    bool aead;
} symmetric;

#define AES KMIP_CRYPTOGRAPHIC_ALGORITHM_AES
#define AES_MODE(mode) \
    {.cryptographic_algorithm = AES, .block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_##mode}
#define AES_PADDED(mode, padding)                                                    \
    {.cryptographic_algorithm = AES, .block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_##mode, \
     .padding_method = KMIP_PADDING_METHOD_##padding}
#define PLAIN(algorithm) {.cryptographic_algorithm = (algorithm)}

/*
 * INTEROP (2026-12-08, Cosmian KMS 5.30.0)
 * Change: a Block Cipher Mode value outside the standard, tried only against
 *   that product (--vendor cosmian).
 *   It is KMIP_COSMIAN_BLOCK_CIPHER_MODE_GCM_SIV in the table below.
 * Reason: KMIP has no Block Cipher Mode for AES-GCM-SIV; this is the value
 *   Cosmian KMS adds for it.
 * Standard: KMIP 2.1 section 11.3 (Block Cipher Mode Enumeration); values
 *   from 0x80000000 are extensions.
 */
static const symmetric SYMMETRIC[] = {
    {"AES-GCM", "AES-128", AES, 16, AES_MODE(GCM), 12, 45, EVP_aes_128_gcm, false, true},
    {"AES-GCM", "AES-192", AES, 24, AES_MODE(GCM), 12, 45, EVP_aes_192_gcm, false, true},
    {"AES-GCM", "AES-256", AES, 32, AES_MODE(GCM), 12, 45, EVP_aes_256_gcm, false, true},
    {"AES-CBC (PKCS#5 padding)", "AES-256", AES, 32, AES_PADDED(CBC, PKCS5), 16, 45,
     EVP_aes_256_cbc, true, false},
    {"AES-CBC (PKCS#5 padding)", "AES-128", AES, 16, AES_PADDED(CBC, PKCS5), 16, 45,
     EVP_aes_128_cbc, true, false},
    {"AES-CBC (no padding)", "AES-256, Padding Method None", AES, 32, AES_PADDED(CBC, NONE), 16,
     48, EVP_aes_256_cbc, false, false},
    {"AES-CBC (PKCS#5 padding)",
     "AES-256, no Padding Method: the server pads (the standard gives no default)", AES, 32,
     AES_MODE(CBC), 16, 48, EVP_aes_256_cbc, true, false},
    {"AES-ECB", "AES-256, Padding Method None", AES, 32, AES_PADDED(ECB, NONE), 0, 48,
     EVP_aes_256_ecb, false, false},
    {"AES-ECB", "AES-256, PKCS5", AES, 32, AES_PADDED(ECB, PKCS5), 0, 45, EVP_aes_256_ecb, true,
     false},
    {"AES-CTR", "AES-256", AES, 32, AES_MODE(CTR), 16, 45, EVP_aes_256_ctr, false, false},
    {"AES-CFB", "AES-256", AES, 32, AES_MODE(CFB), 16, 45, EVP_aes_256_cfb128, false, false},
    {"AES-OFB", "AES-256", AES, 32, AES_MODE(OFB), 16, 45, EVP_aes_256_ofb, false, false},
    {"AES-CCM", "AES-256", AES, 32, AES_MODE(CCM), 12, 45, EVP_aes_256_ccm, false, true},
    {"AES-XTS", "a 512-bit key", AES, 64, AES_MODE(XTS), 16, 48, EVP_aes_256_xts, false, false},
    {"AES-XTS", "a 256-bit key", AES, 32, AES_MODE(XTS), 16, 48, EVP_aes_128_xts, false, false},
    {"AES-GCM-SIV", "AES-256, Cosmian's Block Cipher Mode 0x80000002", AES, 32,
     {.cryptographic_algorithm = AES, .block_cipher_mode = KMIP_COSMIAN_BLOCK_CIPHER_MODE_GCM_SIV}, 12,
     45, NULL, false, true},
    {"AES Key Wrap (RFC 3394) as a mode of Encrypt", "AES-256", AES, 32, AES_MODE(NISTKEYWRAP), 0,
     32, NULL, false, false},
    {"AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt", "AES-256", AES, 32,
     AES_MODE(AESKEYWRAPPADDING), 0, 20, NULL, false, false},
    {"ChaCha20-Poly1305", "a ChaCha20-Poly1305 key", KMIP_CRYPTOGRAPHIC_ALGORITHM_CHACHA20POLY1305,
     32, PLAIN(KMIP_CRYPTOGRAPHIC_ALGORITHM_CHACHA20POLY1305), 12, 45, EVP_chacha20_poly1305,
     false, true},
    {"ChaCha20-Poly1305", "a ChaCha20 key, Cryptographic Algorithm ChaCha20Poly1305",
     KMIP_CRYPTOGRAPHIC_ALGORITHM_CHACHA20, 32, PLAIN(KMIP_CRYPTOGRAPHIC_ALGORITHM_CHACHA20POLY1305),
     12, 45, EVP_chacha20_poly1305, false, true},
    {"ChaCha20", "a 12-byte nonce (RFC 8439)", KMIP_CRYPTOGRAPHIC_ALGORITHM_CHACHA20, 32,
     PLAIN(KMIP_CRYPTOGRAPHIC_ALGORITHM_CHACHA20), 12, 45, EVP_chacha20, false, false},
    {"ChaCha20", "an 8-byte nonce (the original ChaCha20)", KMIP_CRYPTOGRAPHIC_ALGORITHM_CHACHA20,
     32, PLAIN(KMIP_CRYPTOGRAPHIC_ALGORITHM_CHACHA20), 8, 45, EVP_chacha20, false, false},
    {"3DES-CBC", "a 192-bit key, PKCS5", KMIP_CRYPTOGRAPHIC_ALGORITHM_3DES, 24,
     {.cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_3DES,
      .block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_CBC,
      .padding_method = KMIP_PADDING_METHOD_PKCS5},
     8, 45, EVP_des_ede3_cbc, true, false},
};

/* What AES-256-GCM-SIV (RFC 8452) gives for the key, the nonce and the data
 * of symmetric_cipher(): the ciphertext and the tag, computed with OpenSSL
 * 3.5, since older ones do not have it. */
static const kmip_bytes GCM_SIV_CIPHERTEXT =
    BYTES("\x8a\xe9\x23\xe8\xee\x2f\x12\x45\x62\x11\x55\x70\x17\x70\xe4"
          "\xa8\xea\x18\x1d\x1c\x92\x84\xff\x68\x1b\x79\xcc\x15\x9b\x6e"
          "\x10\x28\xf6\xc6\x92\xe9\x98\x89\x8c\x38\x95\x07\x70\x25\x4e");
static const kmip_bytes GCM_SIV_TAG =
    BYTES("\x75\xdb\x0f\xd5\xe1\x61\x9d\x83\x1e\x48\xed\x14\xc7\x24\x5d\x44");

static bool symmetric_cipher(session *s, const void *argument)
{
    const symmetric *cipher = argument;
    kmip_bytes material = kit_bytes(s, 50, cipher->key_bytes);
    const char *id = NULL;
    if (!kit_register_symmetric(s, cipher->key_algorithm, material, CIPHER_USAGE, &id)) {
        return false;
    }
    kmip_bytes plaintext = kit_bytes(s, 51, cipher->plaintext_bytes);
    kmip_bytes iv = kit_bytes(s, 52, cipher->iv_bytes);
    const kmip_item *parameters =
        kit_mode(s, cipher->parameters.cryptographic_algorithm,
                 cipher->parameters.block_cipher_mode, cipher->parameters.padding_method);

    kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
    encrypt.unique_identifier.text = id;
    encrypt.cryptographic_parameters = parameters;
    encrypt.data = data_of(plaintext);
    if (iv.len > 0) {
        encrypt.iv_counter_nonce = iv;
    }
    kmip_encrypt_response encrypted = KMIP_ENCRYPT_RESPONSE_INIT;
    if (!GO(s, "Encrypt", kmip_encrypt, &encrypt, &encrypted)) {
        return false;
    }
    if (encrypted.data.data == NULL) {
        return fail_wrong(s, "no Data");
    }
    kmip_bytes ciphertext = encrypted.data;
    kmip_bytes tag = encrypted.authenticated_encryption_tag;
    if (cipher->aead &&
        !ensure(s, tag.data != NULL, "no Authenticated Encryption Tag in the response")) {
        return false;
    }
    if (encrypted.iv_counter_nonce.data != NULL &&
        !ensure(s, same_bytes(encrypted.iv_counter_nonce, iv),
                "the response has another IV/Counter/Nonce than the request")) {
        return false;
    }

    /* The server's ciphertext is the one OpenSSL computes. */
    kmip_bytes expected = NO_BYTES, expected_tag = NO_BYTES;
    if (cipher->local != NULL && cipher->aead) {
        if (!local_ok(s, local_seal(s, cipher->local(), material, iv, NO_BYTES, plaintext,
                                    &expected, &expected_tag))) {
            return false;
        }
    } else if (cipher->local != NULL) {
        /* OpenSSL's ChaCha20 takes the block counter, zero, in front of the
         * nonce. */
        size_t counter = strcmp(cipher->row, "ChaCha20") == 0 ? 16 - iv.len : 0;
        kmip_bytes local_iv = NO_BYTES;
        if (counter + iv.len > 0) {
            uint8_t *bytes = keep_new(s, counter + iv.len);
            if (iv.len > 0) {
                memcpy(bytes + counter, iv.data, iv.len);
            }
            local_iv = bytes_of(bytes, counter + iv.len);
        }
        if (!local_ok(s, local_crypt(s, cipher->local(), true, material, local_iv, plaintext,
                                     cipher->padding, &expected))) {
            return false;
        }
    } else if (cipher->parameters.block_cipher_mode == KMIP_BLOCK_CIPHER_MODE_NISTKEYWRAP) {
        if (!local_ok(s, local_aes_wrap(s, material, plaintext, false, &expected))) {
            return false;
        }
    } else if (cipher->parameters.block_cipher_mode == KMIP_BLOCK_CIPHER_MODE_AESKEYWRAPPADDING) {
        if (!local_ok(s, local_aes_wrap(s, material, plaintext, true, &expected))) {
            return false;
        }
    } else {
        expected = GCM_SIV_CIPHERTEXT;
        expected_tag = GCM_SIV_TAG;
    }
    if (!ensure(s, same_bytes(ciphertext, expected),
                "the ciphertext (%s) is not the one OpenSSL computes (%s)",
                kit_hex(s, ciphertext), kit_hex(s, expected))) {
        return false;
    }
    if (expected_tag.data != NULL &&
        !ensure(s, tag.data != NULL && same_bytes(tag, expected_tag),
                "the tag is not the one OpenSSL computes")) {
        return false;
    }

    /* And the server decrypts it. */
    kmip_decrypt_request decrypt = KMIP_DECRYPT_REQUEST_INIT;
    decrypt.unique_identifier.text = id;
    decrypt.cryptographic_parameters = parameters;
    decrypt.data = data_of(expected);
    if (iv.len > 0) {
        decrypt.iv_counter_nonce = iv;
    }
    decrypt.authenticated_encryption_tag = tag;
    kmip_decrypt_response decrypted = KMIP_DECRYPT_RESPONSE_INIT;
    if (!GO(s, "Decrypt", kmip_decrypt, &decrypt, &decrypted)) {
        return false;
    }
    return ensure(s, decrypted.data.data != NULL && same_bytes(decrypted.data, plaintext),
                  "Decrypt returned other data");
}

static bool gcm_without_tag_length(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes material = kit_bytes(s, 50, 32);
    kmip_bytes plaintext = kit_bytes(s, 51, 45), iv = kit_bytes(s, 52, 12);
    kmip_bytes ciphertext, expected;
    const char *id = NULL;
    if (!kit_register_symmetric(s, AES, material, CIPHER_USAGE, &id) ||
        !local_ok(s, local_seal(s, EVP_aes_256_gcm(), material, iv, NO_BYTES, plaintext,
                                &ciphertext, &expected))) {
        return false;
    }
    kmip_encrypt_request request = KMIP_ENCRYPT_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.cryptographic_parameters = kit_mode(s, AES, KMIP_BLOCK_CIPHER_MODE_GCM, 0);
    request.data = data_of(plaintext);
    request.iv_counter_nonce = iv;
    /* Without this, a server that has no AES-GCM would pass. */
    kmip_encrypt_response whole = KMIP_ENCRYPT_RESPONSE_INIT;
    if (!GO(s, "Encrypt", kmip_encrypt, &request, &whole) ||
        !ensure(s,
                same_bytes(whole.data, ciphertext) &&
                    same_bytes(whole.authenticated_encryption_tag, expected),
                "with a Tag Length, it is not what OpenSSL computes")) {
        return false;
    }
    static const crypto_parameters without = AES_MODE(GCM);
    request.cryptographic_parameters = kit_parameters(s, &without);
    /* A key takes an IV only once (NIST SP 800-38D, 8), so this has another. */
    iv = kit_bytes(s, 53, 12);
    request.iv_counter_nonce = iv;
    if (!local_ok(s, local_seal(s, EVP_aes_256_gcm(), material, iv, NO_BYTES, plaintext,
                                &ciphertext, &expected))) {
        return false;
    }
    kmip_encrypt_response encrypted = KMIP_ENCRYPT_RESPONSE_INIT;
    if (!GO(s, "Encrypt", kmip_encrypt, &request, &encrypted)) {
        if (!was_refused(s)) {
            return false;
        }
        note(s, "refused with %s: KMIP 2.1 (4.16) says that it SHALL be provided",
             refusal_reason(s));
        forgive(s);
        return true;
    }
    kmip_bytes tag = encrypted.authenticated_encryption_tag;
    note(s, "the server takes it, with a tag of %zu bytes", tag.len);
    return ensure(s, same_bytes(encrypted.data, ciphertext),
                  "the ciphertext is not the one OpenSSL computes") &&
           ensure(s,
                  tag.len >= 4 && tag.len <= expected.len &&
                      memcmp(tag.data, expected.data, tag.len) == 0,
                  "the tag is not the one OpenSSL computes");
}

static void symmetric_encryption(session *s)
{
    for (size_t i = 0; i < COUNT(SYMMETRIC); i++) {
        const symmetric *cipher = &SYMMETRIC[i];
        /* KMIP has no Block Cipher Mode for GCM-SIV. */
        area of = strcmp(cipher->row, "AES-GCM-SIV") == 0 ? AREA_VENDOR_COSMIAN : AREA_ENCRYPTION;
        char name[80];
        text sent = {0};
        value_text(name, sizeof name, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM, cipher->key_algorithm);
        text_addf(&sent, "Register (%s key of %d bits); Activate; Encrypt (", name,
                  (int)kit_key_bits(cipher->key_algorithm, cipher->key_bytes));
        value_text(name, sizeof name, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                   cipher->parameters.cryptographic_algorithm);
        text_addf(&sent, "Cryptographic Algorithm %s", name);
        if (cipher->parameters.block_cipher_mode != 0) {
            value_text(name, sizeof name, KMIP_TAG_BLOCK_CIPHER_MODE,
                       cipher->parameters.block_cipher_mode);
            text_addf(&sent, ", Block Cipher Mode %s", name);
        }
        if (cipher->parameters.padding_method != 0) {
            value_text(name, sizeof name, KMIP_TAG_PADDING_METHOD,
                       cipher->parameters.padding_method);
            text_addf(&sent, ", Padding Method %s", name);
        }
        text_addf(&sent,
                  ", IV/Counter/Nonce of %zu bytes, %zu bytes of data) compared with OpenSSL; "
                  "Decrypt of OpenSSL's ciphertext",
                  cipher->iv_bytes, cipher->plaintext_bytes);
        /* [encryption/symmetric]
         * With a key that was registered, the server encrypts what OpenSSL gives with the same key,
         * IV and data, and decrypts it again.
         * It makes 23 checks: AES-GCM: AES-128 | AES-GCM: AES-192 | AES-GCM: AES-256 | AES-CBC
         * (PKCS#5 padding): AES-256 | and more.
         * KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1,
         * 6.1.16 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
         * It sends, in KMIP 2.1, for AES-GCM: AES-128 (in the others change BlockCipherMode,
         * CryptographicAlgorithm, Data, IVCounterNonce, PaddingMethod and more):
         *   <Operation type="Enumeration" value="Encrypt"/>
         *   <RequestPayload>
         *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
         *     <CryptographicParameters>
         *       <BlockCipherMode type="Enumeration" value="GCM"/>
         *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
         *       <TagLength type="Integer" value="16"/>
         *     </CryptographicParameters>
         *     <Data type="ByteString" value="(45 bytes)"/>
         *     <IVCounterNonce type="ByteString" value="34537291B0CFEE0D2C4B6A89"/>
         *   </RequestPayload> */
        check(s, of, cipher->row, cipher->variant, sent.data, symmetric_cipher,
              cipher);
        free(sent.data);
    }
    /* What a server does then says something of it, and is no failure. */
    /* [encryption/aes-gcm]
     * With the Tag Length, the server gives the ciphertext and the tag that OpenSSL computes.
     * Without it, which KMIP says has to be given with GCM, it refuses, or gives the same
     * ciphertext and that tag, whole or its start.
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
     *     <Data type="ByteString" value="(45 bytes)"/>
     *     <IVCounterNonce type="ByteString" value="34537291B0CFEE0D2C4B6A89"/>
     *   </RequestPayload> */
    check(s, AREA_ENCRYPTION, "AES-GCM", "AES-256, without Tag Length",
          "Register (AES key of 256 bits); Activate; Encrypt (AES, GCM, IV/Counter/Nonce, "
          "Tag Length 16), which must work; Encrypt (another IV/Counter/Nonce, no Tag Length): it is refused, or "
          "the ciphertext and the tag are those OpenSSL computes",
          gcm_without_tag_length, NULL);
}

/* Encrypts with one key and decrypts with the other, on the server.
 * `parameters` may be NULL. */
static bool round_trip(session *s, const char *encryption_key, const char *decryption_key,
                       const kmip_item *parameters)
{
    kmip_bytes plaintext = kit_bytes(s, 53, 32);
    kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
    encrypt.unique_identifier.text = encryption_key;
    encrypt.cryptographic_parameters = parameters;
    encrypt.data = data_of(plaintext);
    kmip_encrypt_response encrypted = KMIP_ENCRYPT_RESPONSE_INIT;
    if (!GO(s, "Encrypt", kmip_encrypt, &encrypt, &encrypted)) {
        return false;
    }
    if (encrypted.data.data == NULL) {
        return fail_wrong(s, "no Data");
    }
    kmip_bytes ciphertext = encrypted.data;
    if (!ensure(s, !same_bytes(ciphertext, plaintext), "the data came back as it was sent")) {
        return false;
    }
    kmip_bytes iv = encrypted.iv_counter_nonce;
    kmip_bytes tag = encrypted.authenticated_encryption_tag;
    note(s, "%zu bytes of ciphertext for 32 of plaintext; IV/Counter/Nonce %s, tag %s",
         ciphertext.len, iv.data == NULL ? "absent" : keep_format(s, "%zu bytes", iv.len),
         tag.data == NULL ? "absent" : keep_format(s, "%zu bytes", tag.len));

    kmip_decrypt_request decrypt = KMIP_DECRYPT_REQUEST_INIT;
    decrypt.unique_identifier.text = decryption_key;
    decrypt.cryptographic_parameters = parameters;
    decrypt.data = data_of(ciphertext);
    decrypt.iv_counter_nonce = iv;
    decrypt.authenticated_encryption_tag = tag;
    kmip_decrypt_response decrypted = KMIP_DECRYPT_RESPONSE_INIT;
    if (!GO(s, "Decrypt", kmip_decrypt, &decrypt, &decrypted)) {
        return false;
    }
    return ensure(s, decrypted.data.data != NULL && same_bytes(decrypted.data, plaintext),
                  "Decrypt returned other data");
}

/* The paddings with a mask name its hash too: see kit_padded(). */
#define MASKED(padding, hash)                                       \
    {.padding_method = (padding), .hashing_algorithm = (hash),      \
     .cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA,   \
     .mask_generator = KMIP_MASK_GENERATOR_MGF1,                    \
     .mask_generator_hashing_algorithm = (hash)}
#define OAEP(hash) MASKED(KMIP_PADDING_METHOD_OAEP, KMIP_HASHING_ALGORITHM_##hash)
#define RSA_PADDED(padding, hash)                                   \
    {.padding_method = (padding), .hashing_algorithm = (hash),      \
     .cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA}

/* A way of encrypting with RSA. */
typedef struct rsa_encryption {
    const char *row;
    const char *variant;
    crypto_parameters parameters;
    /* What OpenSSL pads with: OAEP with this hash, or PKCS#1 v1.5 (0). */
    uint32_t hash;
} rsa_encryption;

static const rsa_encryption RSA_ENCRYPTION[] = {
    {"RSA-OAEP", "Hashing Algorithm SHA-1", OAEP(SHA_1), KMIP_HASHING_ALGORITHM_SHA_1},
    {"RSA-OAEP", "Hashing Algorithm SHA-256", OAEP(SHA_256), KMIP_HASHING_ALGORITHM_SHA_256},
    {"RSA-OAEP", "Hashing Algorithm SHA-384", OAEP(SHA_384), KMIP_HASHING_ALGORITHM_SHA_384},
    {"RSA-OAEP", "Hashing Algorithm SHA-512", OAEP(SHA_512), KMIP_HASHING_ALGORITHM_SHA_512},
    {"RSA PKCS#1 v1.5", "Padding Method PKCS1 v1.5", RSA_PADDED(KMIP_PADDING_METHOD_PKCS1_V1_5, 0),
     0},
};

/* A check whose request leaves out the Mask Generator Hashing Algorithm, with
 * SHA-256 for the message. The standard says two things of it: SHA-1 (KMIP
 * 2.1, 4.16), and SHA-256 in the test case CS-AC-M-2. Either is right, and a
 * note says which it is. */
static bool with_either_mask(session *s, bool (*body)(session *s, uint32_t mask))
{
    uint32_t hash = KMIP_HASHING_ALGORITHM_SHA_1;
    bool passed = body(s, hash);
    if (!passed && was_wrong(s)) {
        forgive(s);
        hash = KMIP_HASHING_ALGORITHM_SHA_256;
        passed = body(s, hash);
    }
    if (passed) {
        note(s, "without a Mask Generator Hashing Algorithm this server takes %s",
             enum_name(s, KMIP_TAG_HASHING_ALGORITHM, hash));
    }
    return passed;
}

/* RSA between the server and OpenSSL, in the two directions; `mask` is the
 * hash of the mask here. */
static bool rsa_both_ways(session *s, const rsa_encryption *scheme, uint32_t mask)
{
    const char *private = NULL, *public = NULL;
    if (!register_rsa(s, &private, &public)) {
        return false;
    }
    kmip_bytes plaintext = kit_bytes(s, 54, 32);
    const kmip_item *parameters = kit_parameters(s, &scheme->parameters);
    kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
    encrypt.unique_identifier.text = public;
    encrypt.cryptographic_parameters = parameters;
    encrypt.data = data_of(plaintext);
    kmip_encrypt_response encrypted = KMIP_ENCRYPT_RESPONSE_INIT;
    if (!GO(s, "Encrypt", kmip_encrypt, &encrypt, &encrypted)) {
        return false;
    }
    if (encrypted.data.data == NULL) {
        return fail_wrong(s, "no Data");
    }
    kmip_bytes opened = NO_BYTES;
    bool could = local_rsa_decrypt_masked(s, local_rsa(), scheme->hash, mask, encrypted.data,
                                          &opened);
    ERR_clear_error();
    if (!ensure(s, could && same_bytes(opened, plaintext),
                "OpenSSL cannot decrypt what the server encrypted with these parameters")) {
        return false;
    }
    kmip_bytes ciphertext;
    if (!local_ok(s, local_rsa_encrypt_masked(s, local_rsa(), scheme->hash, mask, plaintext,
                                              &ciphertext))) {
        return false;
    }
    kmip_decrypt_request decrypt = KMIP_DECRYPT_REQUEST_INIT;
    decrypt.unique_identifier.text = private;
    decrypt.cryptographic_parameters = parameters;
    decrypt.data = data_of(ciphertext);
    kmip_decrypt_response decrypted = KMIP_DECRYPT_RESPONSE_INIT;
    if (!GO(s, "Decrypt", kmip_decrypt, &decrypt, &decrypted)) {
        return false;
    }
    return ensure(s, decrypted.data.data != NULL && same_bytes(decrypted.data, plaintext),
                  "Decrypt returned other data");
}

static bool rsa_encrypt_both_ways(session *s, const void *argument)
{
    const rsa_encryption *scheme = argument;
    return rsa_both_ways(s, scheme, scheme->hash);
}

static bool rsa_with_mask(session *s, uint32_t mask)
{
    static const rsa_encryption maskless = {
        NULL, NULL, RSA_PADDED(KMIP_PADDING_METHOD_OAEP, KMIP_HASHING_ALGORITHM_SHA_256),
        KMIP_HASHING_ALGORITHM_SHA_256};
    return rsa_both_ways(s, &maskless, mask);
}

static bool rsa_maskless(session *s, const void *argument)
{
    (void)argument;
    return with_either_mask(s, rsa_with_mask);
}

static bool rsa_hybrid(session *s, const void *argument)
{
    (void)argument;
    const char *private = NULL, *public = NULL;
    if (!register_rsa(s, &private, &public)) {
        return false;
    }
    return round_trip(s, public, private, kit_padded(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 0, 0));
}

/* A key pair the server generates to encrypt with. */
typedef struct encryption_pair {
    const char *variant;
    uint32_t algorithm;
    uint32_t curve;
    int32_t bits;
} encryption_pair;

static const encryption_pair ECIES_PAIRS[] = {
    {"P-256", KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, KMIP_RECOMMENDED_CURVE_P_256, 256},
    {"P-384", KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, KMIP_RECOMMENDED_CURVE_P_384, 384},
    {"P-521", KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, KMIP_RECOMMENDED_CURVE_P_521, 521},
};

static const encryption_pair X25519_PAIR = {"an X25519 pair", KMIP_CRYPTOGRAPHIC_ALGORITHM_ECDH,
                                            KMIP_RECOMMENDED_CURVE_CURVE25519, 256};

static bool pair_round_trip(session *s, const void *argument)
{
    const encryption_pair *pair = argument;
    const char *private = NULL, *public = NULL;
    if (!kit_key_pair(s, pair->algorithm, pair->bits, pair->curve,
                      KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT,
                      KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT, &private, &public)) {
        return false;
    }
    return round_trip(s, public, private, NULL);
}

static void asymmetric_encryption(session *s)
{
    for (size_t i = 0; i < COUNT(RSA_ENCRYPTION); i++) {
        /* [encryption/rsa]
         * OpenSSL decrypts what the server encrypts with the public key, and the server decrypts
         * with the private one what OpenSSL encrypts.
         * It makes 5 checks: RSA-OAEP: Hashing Algorithm SHA-1 | RSA-OAEP: Hashing Algorithm
         * SHA-256 | RSA-OAEP: Hashing Algorithm SHA-384 | RSA-OAEP: Hashing Algorithm SHA-512 | and
         * more.
         * KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1,
         * 6.1.16 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
         * It sends, in KMIP 2.1, for RSA-OAEP: Hashing Algorithm SHA-1 (in the others change
         * HashingAlgorithm, MaskGenerator, MaskGeneratorHashingAlgorithm, PaddingMethod):
         *   <Operation type="Enumeration" value="Encrypt"/>
         *   <RequestPayload>
         *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
         *     <CryptographicParameters>
         *       <PaddingMethod type="Enumeration" value="OAEP"/>
         *       <HashingAlgorithm type="Enumeration" value="SHA_1"/>
         *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
         *       <MaskGenerator type="Enumeration" value="MGF1"/>
         *       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_1"/>
         *     </CryptographicParameters>
         *     <Data type="ByteString" value="(32 bytes)"/>
         *   </RequestPayload> */
        check(s, AREA_ENCRYPTION, RSA_ENCRYPTION[i].row, RSA_ENCRYPTION[i].variant,
              "Register an RSA-2048 pair made here; Activate; Encrypt with the public key and "
              "decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key",
              rsa_encrypt_both_ways, &RSA_ENCRYPTION[i]);
    }
    /* [encryption/rsa-oaep]
     * The same without the hash of the mask, which KMIP says is SHA-1 then: the report says whether
     * the server took that one or the hash of OAEP.
     * KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Cryptographic Parameters (4.16 in 2.0
     * and 2.1, 4.18 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Encrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <PaddingMethod type="Enumeration" value="OAEP"/>
     *       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
     *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(32 bytes)"/>
     *   </RequestPayload> */
    check(s, AREA_ENCRYPTION, "RSA-OAEP", "SHA-256, without Mask Generator Hashing Algorithm",
          "The same with nothing of the mask in the Cryptographic Parameters: it is SHA-1 or "
          "SHA-256",
          rsa_maskless, NULL);

    /* KMIP does not say how data is encrypted with these keys: each product has
     * its own way. */
    /* [vendor-cosmian/rsa-oaep-with-aes-128-gcm-hybrid]
     * Cosmian KMS encrypts data longer than an RSA key with a new AES key, which it encrypts with
     * the RSA one: Decrypt gives the data back.
     * KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16
     * in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Encrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(32 bytes)"/>
     *   </RequestPayload> */
    check(s, AREA_VENDOR_COSMIAN, "RSA-OAEP with AES-128-GCM (hybrid)",
          "an RSA key, Cryptographic Algorithm AES",
          "Register an RSA-2048 pair; Activate; Encrypt with the public key (Cryptographic "
          "Algorithm AES); Decrypt with the private key",
          rsa_hybrid, NULL);
    for (size_t i = 0; i < COUNT(ECIES_PAIRS); i++) {
        /* [vendor-cosmian/ecies]
         * Cosmian KMS encrypts with a public key of a curve, with a scheme that KMIP does not have:
         * Decrypt gives the data back.
         * It makes 3 checks: P-256 | P-384 | P-521.
         * KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1,
         * 6.1.16 in 3.0).
         * It sends, in KMIP 2.1, for P-256:
         *   <Operation type="Enumeration" value="Encrypt"/>
         *   <RequestPayload>
         *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
         *     <Data type="ByteString" value="(32 bytes)"/>
         *   </RequestPayload> */
        check(s, AREA_VENDOR_COSMIAN, "ECIES (NIST curves)", ECIES_PAIRS[i].variant,
              "Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the "
              "public key, no Cryptographic Parameters; Decrypt with the private key",
              pair_round_trip, &ECIES_PAIRS[i]);
    }
    /* [vendor-cosmian/salsa-sealed-box-x25519]
     * Cosmian KMS encrypts with an X25519 public key, with a scheme that KMIP does not have:
     * Decrypt gives the data back.
     * KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16
     * in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="CreateKeyPair"/>
     *   <RequestPayload>
     *     <CommonAttributes>
     *       <CryptographicAlgorithm type="Enumeration" value="ECDH"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicDomainParameters>
     *         <RecommendedCurve type="Enumeration" value="CURVE25519"/>
     *       </CryptographicDomainParameters>
     *     </CommonAttributes>
     *     <PrivateKeyAttributes>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0-private"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *       <CryptographicUsageMask type="Integer" value="Decrypt"/>
     *     </PrivateKeyAttributes>
     *     <PublicKeyAttributes>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0-public"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *       <CryptographicUsageMask type="Integer" value="Encrypt"/>
     *     </PublicKeyAttributes>
     *   </RequestPayload> */
    check(s, AREA_VENDOR_COSMIAN, "Salsa sealed box (X25519)", X25519_PAIR.variant,
          "Create Key Pair (ECDH, CURVE25519; Encrypt / Decrypt); Activate; Encrypt with the "
          "public key, no Cryptographic Parameters; Decrypt with the private key",
          pair_round_trip, &X25519_PAIR);
}

/* ---- Sign and Signature Verify ------------------------------------------------ */

/* Says which signature scheme a signature the check did not expect is
 * valid under, if any of the usual ones. */
static const char *what_it_is(session *s, EVP_PKEY *key, kmip_bytes data, kmip_bytes signature)
{
    static const local_rsa_scheme RSA_SCHEMES[] = {LOCAL_RSA_PKCS1, LOCAL_RSA_PSS};
    static const local_rsa_scheme NO_SCHEMES[] = {LOCAL_NO_SCHEME};
    static const uint32_t HASHES[] = {KMIP_HASHING_ALGORITHM_SHA_1, KMIP_HASHING_ALGORITHM_SHA_256,
                                      KMIP_HASHING_ALGORITHM_SHA_384,
                                      KMIP_HASHING_ALGORITHM_SHA_512};
    bool rsa = EVP_PKEY_get_base_id(key) == EVP_PKEY_RSA;
    const local_rsa_scheme *schemes = rsa ? RSA_SCHEMES : NO_SCHEMES;
    size_t scheme_count = rsa ? COUNT(RSA_SCHEMES) : COUNT(NO_SCHEMES);
    for (size_t i = 0; i < scheme_count; i++) {
        for (size_t j = 0; j < COUNT(HASHES); j++) {
            bool good = false;
            bool could = local_verify(s, key, HASHES[j], schemes[i], data, signature, &good);
            ERR_clear_error();
            if (could && good) {
                const char *scheme = schemes[i] == LOCAL_RSA_PKCS1 ? "RSA PKCS#1 v1.5 with "
                                     : schemes[i] == LOCAL_RSA_PSS ? "RSASSA-PSS with "
                                                                   : "ECDSA with ";
                return keep_format(s, "it is a valid %s%s signature", scheme,
                                   enum_name(s, KMIP_TAG_HASHING_ALGORITHM, HASHES[j]));
            }
        }
    }
    return "it is not valid under PKCS#1 v1.5, PSS or ECDSA with SHA-1, SHA-256, SHA-384 or "
           "SHA-512 either";
}

/* Signature Verify; `sent` says whether it was answered, as GO() does. */
static bool signature_verify(session *s, const char *step, const char *public,
                             const kmip_item *parameters, kmip_bytes data, kmip_bytes signature,
                             uint32_t *indicator)
{
    kmip_signature_verify_request request = KMIP_SIGNATURE_VERIFY_REQUEST_INIT;
    request.unique_identifier.text = public;
    request.cryptographic_parameters = parameters;
    request.data = data_of(data);
    request.signature_data = signature;
    kmip_signature_verify_response verified = KMIP_SIGNATURE_VERIFY_RESPONSE_INIT;
    if (!GO(s, step, kmip_signature_verify, &request, &verified)) {
        return false;
    }
    *indicator = verified.validity_indicator;
    return true;
}

/* Signs on the server and verifies here, signs here and verifies on the
 * server, and checks that the server rejects a signature of other data. */
static bool sign_both_ways(session *s, const char *private, const char *public, EVP_PKEY *key,
                           const kmip_item *parameters, uint32_t hash, local_rsa_scheme scheme)
{
    kmip_bytes data = text_bytes("the message both ends sign");
    kmip_sign_request sign = KMIP_SIGN_REQUEST_INIT;
    sign.unique_identifier.text = private;
    sign.cryptographic_parameters = parameters;
    sign.data = data_of(data);
    kmip_sign_response signed_data = KMIP_SIGN_RESPONSE_INIT;
    if (!GO(s, "Sign", kmip_sign, &sign, &signed_data)) {
        return false;
    }
    if (signed_data.signature_data.data == NULL) {
        return fail_wrong(s, "no Signature Data");
    }
    bool valid = false;
    if (!local_verify_any(s, key, hash, scheme, data, signed_data.signature_data, &valid)) {
        return false;
    }
    if (!valid) {
        return fail_wrong(
            s, "OpenSSL does not accept the server's signature for these parameters; %s",
            what_it_is(s, key, data, signed_data.signature_data));
    }

    kmip_bytes signature;
    if (!local_ok(s, local_sign(s, key, hash, scheme, data, &signature))) {
        return false;
    }
    uint32_t indicator = 0;
    if (!signature_verify(s, "Signature Verify", public, parameters, data, signature,
                          &indicator) ||
        !ensure(s, indicator == KMIP_VALIDITY_INDICATOR_VALID,
                "a signature made by OpenSSL gives %s", validity_text(s, indicator))) {
        return false;
    }
    bool sent = signature_verify(s, "Signature Verify of other data", public, parameters,
                                 text_bytes("another message"), signature, &indicator);
    return invalid_or_refused(s, sent, indicator, "a signature of other data");
}

bool server_signature(session *s, const char *private, const char *public,
                      const kmip_item *parameters, bool here)
{
    kmip_bytes data = text_bytes("the message the server signs");
    kmip_sign_request sign = KMIP_SIGN_REQUEST_INIT;
    sign.unique_identifier.text = private;
    sign.cryptographic_parameters = parameters;
    sign.data = data_of(data);
    kmip_sign_response signed_data = KMIP_SIGN_RESPONSE_INIT;
    if (!GO(s, "Sign", kmip_sign, &sign, &signed_data)) {
        return false;
    }
    kmip_bytes signature = signed_data.signature_data;
    if (signature.data == NULL) {
        return fail_wrong(s, "no Signature Data");
    }
    note(s, "a signature of %zu bytes", signature.len);
    if (here) {
        kmip_bytes der;
        if (!kit_public_key_info(s, public, &der)) {
            return false;
        }
        EVP_PKEY *key = local_public_key_from_der(s, der);
        bool valid = false;
        if (!local_ok(s, key != NULL) ||
            !local_ok(s, local_verify(s, key, 0, LOCAL_NO_SCHEME, data, signature, &valid)) ||
            !ensure(s, valid, "OpenSSL does not accept the server's signature")) {
            return false;
        }
    }
    uint32_t indicator = 0;
    if (!signature_verify(s, "Signature Verify", public, parameters, data, signature,
                          &indicator) ||
        !ensure(s, indicator == KMIP_VALIDITY_INDICATOR_VALID,
                "the server's own signature gives %s", validity_text(s, indicator))) {
        return false;
    }
    bool sent = signature_verify(s, "Signature Verify of other data", public, parameters,
                                 text_bytes("another message"), signature, &indicator);
    return invalid_or_refused(s, sent, indicator, "a signature of other data");
}

/* Signs and verifies the digest of a message instead of the message. */
static bool digested(session *s, const char *private, const char *public, EVP_PKEY *key,
                     const kmip_item *parameters, local_rsa_scheme scheme)
{
    kmip_bytes data = text_bytes("the message whose digest is signed");
    kmip_bytes digest;
    if (!local_ok(s, local_hashed(s, KMIP_HASHING_ALGORITHM_SHA_256, data, &digest))) {
        return false;
    }
    kmip_sign_request sign = KMIP_SIGN_REQUEST_INIT;
    sign.unique_identifier.text = private;
    sign.cryptographic_parameters = parameters;
    sign.digested_data = digest;
    kmip_sign_response signed_data = KMIP_SIGN_RESPONSE_INIT;
    if (!GO(s, "Sign", kmip_sign, &sign, &signed_data)) {
        return false;
    }
    if (signed_data.signature_data.data == NULL) {
        return fail_wrong(s, "no Signature Data");
    }
    bool valid = false;
    if (!local_verify_any(s, key, KMIP_HASHING_ALGORITHM_SHA_256, scheme, data,
                     signed_data.signature_data, &valid) ||
        !ensure(s, valid,
                "OpenSSL does not accept the signature as one of the message with that digest")) {
        return false;
    }
    kmip_bytes signature;
    if (!local_ok(s, local_sign(s, key, KMIP_HASHING_ALGORITHM_SHA_256, scheme, data,
                                &signature))) {
        return false;
    }
    kmip_signature_verify_request verify = KMIP_SIGNATURE_VERIFY_REQUEST_INIT;
    verify.unique_identifier.text = public;
    verify.cryptographic_parameters = parameters;
    verify.digested_data = digest;
    verify.signature_data = signature;
    kmip_signature_verify_response verified = KMIP_SIGNATURE_VERIFY_RESPONSE_INIT;
    if (!GO(s, "Signature Verify", kmip_signature_verify, &verify, &verified)) {
        return false;
    }
    return ensure(s, verified.validity_indicator == KMIP_VALIDITY_INDICATOR_VALID,
                  "a valid signature gives %s", validity_text(s, verified.validity_indicator));
}

#define BY_SIGNATURE_ALGORITHM(algorithm) \
    {.digital_signature_algorithm = KMIP_DIGITAL_SIGNATURE_ALGORITHM_##algorithm}
#define ECDSA(hash)                                               \
    {.hashing_algorithm = KMIP_HASHING_ALGORITHM_##hash,          \
     .cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_ECDSA}

/* A signature scheme with a key made here. `curve` is 0 for RSA, or the
 * OpenSSL NID of the curve of the EC key. */
typedef struct signature_case {
    const char *row;
    const char *variant;
    int curve;
    crypto_parameters parameters;
    uint32_t hash;
    local_rsa_scheme scheme;
} signature_case;

#define PSS KMIP_PADDING_METHOD_PSS
/* The Salt Length is that of the digest: see kit_padded(). */
static const int32_t SALT_32 = 32, SALT_48 = 48, SALT_64 = 64;
#define PSS_CASE(hash, salt)                                        \
    {.padding_method = PSS, .hashing_algorithm = (hash),            \
     .cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA,   \
     .salt_length = &(salt),                                        \
     .mask_generator = KMIP_MASK_GENERATOR_MGF1,                    \
     .mask_generator_hashing_algorithm = (hash)}
#define PKCS1 KMIP_PADDING_METHOD_PKCS1_V1_5
#define PADDING_AND_HASH(padding) "Padding Method " padding " and Hashing Algorithm"

static const signature_case RSA_SIGNATURES[] = {
    {"RSASSA-PSS, SHA-256", PADDING_AND_HASH("PSS"), 0,
     PSS_CASE(KMIP_HASHING_ALGORITHM_SHA_256, SALT_32), KMIP_HASHING_ALGORITHM_SHA_256,
     LOCAL_RSA_PSS},
    {"RSASSA-PSS, SHA-256", "Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm", 0,
     {.hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256,
      .digital_signature_algorithm = KMIP_DIGITAL_SIGNATURE_ALGORITHM_RSASSA_PSS,
      .salt_length = &SALT_32,
      .mask_generator = KMIP_MASK_GENERATOR_MGF1,
      .mask_generator_hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256},
     KMIP_HASHING_ALGORITHM_SHA_256, LOCAL_RSA_PSS},
    {"RSASSA-PSS, SHA-384", PADDING_AND_HASH("PSS"), 0,
     PSS_CASE(KMIP_HASHING_ALGORITHM_SHA_384, SALT_48), KMIP_HASHING_ALGORITHM_SHA_384,
     LOCAL_RSA_PSS},
    {"RSASSA-PSS, SHA-512", PADDING_AND_HASH("PSS"), 0,
     PSS_CASE(KMIP_HASHING_ALGORITHM_SHA_512, SALT_64), KMIP_HASHING_ALGORITHM_SHA_512,
     LOCAL_RSA_PSS},
    {"RSA PKCS#1 v1.5, SHA-1", PADDING_AND_HASH("PKCS1 v1.5"), 0,
     RSA_PADDED(PKCS1, KMIP_HASHING_ALGORITHM_SHA_1), KMIP_HASHING_ALGORITHM_SHA_1,
     LOCAL_RSA_PKCS1},
    {"RSA PKCS#1 v1.5, SHA-256", PADDING_AND_HASH("PKCS1 v1.5"), 0,
     RSA_PADDED(PKCS1, KMIP_HASHING_ALGORITHM_SHA_256), KMIP_HASHING_ALGORITHM_SHA_256,
     LOCAL_RSA_PKCS1},
    {"RSA PKCS#1 v1.5, SHA-256", "Digital Signature Algorithm SHA-256 with RSA Encryption", 0,
     BY_SIGNATURE_ALGORITHM(SHA_256_WITH_RSA_ENCRYPTION), KMIP_HASHING_ALGORITHM_SHA_256,
     LOCAL_RSA_PKCS1},
    {"RSA PKCS#1 v1.5, SHA-384", PADDING_AND_HASH("PKCS1 v1.5"), 0,
     RSA_PADDED(PKCS1, KMIP_HASHING_ALGORITHM_SHA_384), KMIP_HASHING_ALGORITHM_SHA_384,
     LOCAL_RSA_PKCS1},
    {"RSA PKCS#1 v1.5, SHA-384", "Digital Signature Algorithm SHA-384 with RSA Encryption", 0,
     BY_SIGNATURE_ALGORITHM(SHA_384_WITH_RSA_ENCRYPTION), KMIP_HASHING_ALGORITHM_SHA_384,
     LOCAL_RSA_PKCS1},
    {"RSA PKCS#1 v1.5, SHA-512", PADDING_AND_HASH("PKCS1 v1.5"), 0,
     RSA_PADDED(PKCS1, KMIP_HASHING_ALGORITHM_SHA_512), KMIP_HASHING_ALGORITHM_SHA_512,
     LOCAL_RSA_PKCS1},
    {"RSA PKCS#1 v1.5, SHA-512", "Digital Signature Algorithm SHA-512 with RSA Encryption", 0,
     BY_SIGNATURE_ALGORITHM(SHA_512_WITH_RSA_ENCRYPTION), KMIP_HASHING_ALGORITHM_SHA_512,
     LOCAL_RSA_PKCS1},
};

#define ALGORITHM_AND_HASH "Cryptographic Algorithm ECDSA and Hashing Algorithm"

static const signature_case EC_SIGNATURES[] = {
    {"ECDSA P-256, SHA-256", ALGORITHM_AND_HASH, NID_X9_62_prime256v1, ECDSA(SHA_256),
     KMIP_HASHING_ALGORITHM_SHA_256, LOCAL_NO_SCHEME},
    {"ECDSA P-256, SHA-256", "Digital Signature Algorithm ECDSA with SHA256",
     NID_X9_62_prime256v1, BY_SIGNATURE_ALGORITHM(ECDSA_WITH_SHA256),
     KMIP_HASHING_ALGORITHM_SHA_256, LOCAL_NO_SCHEME},
    /* The Cryptographic Parameters of this one are a structure with nothing
     * inside, as in the Rust verifier. */
    {"ECDSA P-256, SHA-256", "no Cryptographic Parameters", NID_X9_62_prime256v1, {0},
     KMIP_HASHING_ALGORITHM_SHA_256, LOCAL_NO_SCHEME},
    {"ECDSA P-384, SHA-384", ALGORITHM_AND_HASH, NID_secp384r1, ECDSA(SHA_384),
     KMIP_HASHING_ALGORITHM_SHA_384, LOCAL_NO_SCHEME},
    {"ECDSA P-384, SHA-384", "Digital Signature Algorithm ECDSA with SHA384", NID_secp384r1,
     BY_SIGNATURE_ALGORITHM(ECDSA_WITH_SHA384), KMIP_HASHING_ALGORITHM_SHA_384, LOCAL_NO_SCHEME},
    {"ECDSA P-521, SHA-512", ALGORITHM_AND_HASH, NID_secp521r1, ECDSA(SHA_512),
     KMIP_HASHING_ALGORITHM_SHA_512, LOCAL_NO_SCHEME},
    {"ECDSA P-521, SHA-512", "Digital Signature Algorithm ECDSA with SHA512", NID_secp521r1,
     BY_SIGNATURE_ALGORITHM(ECDSA_WITH_SHA512), KMIP_HASHING_ALGORITHM_SHA_512, LOCAL_NO_SCHEME},
    {"ECDSA secp256k1, SHA-256", ALGORITHM_AND_HASH, NID_secp256k1, ECDSA(SHA_256),
     KMIP_HASHING_ALGORITHM_SHA_256, LOCAL_NO_SCHEME},
};

static bool pss_with_mask(session *s, uint32_t mask)
{
    static const crypto_parameters maskless = {
        .padding_method = PSS,
        .hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256,
        .cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA,
        .salt_length = &SALT_32,
    };
    const char *private = NULL, *public = NULL;
    return register_rsa(s, &private, &public) &&
           sign_both_ways(s, private, public, local_rsa(), kit_parameters(s, &maskless),
                          KMIP_HASHING_ALGORITHM_SHA_256,
                          mask == KMIP_HASHING_ALGORITHM_SHA_1 ? LOCAL_RSA_PSS_SHA1_MASK
                                                               : LOCAL_RSA_PSS);
}

static bool pss_maskless(session *s, const void *argument)
{
    (void)argument;
    return with_either_mask(s, pss_with_mask);
}

static bool sign_with_local_key(session *s, const void *argument)
{
    const signature_case *wanted = argument;
    const char *private = NULL, *public = NULL;
    EVP_PKEY *key;
    if (wanted->curve == 0) {
        if (!register_rsa(s, &private, &public)) {
            return false;
        }
        key = local_rsa();
    } else {
        if (!register_ec(s, wanted->curve, &private, &public)) {
            return false;
        }
        key = local_ec(wanted->curve);
    }
    return sign_both_ways(s, private, public, key, kit_parameters(s, &wanted->parameters),
                          wanted->hash, wanted->scheme);
}

/* A signature algorithm the server makes the keys of. */
typedef struct server_signer {
    const char *row;
    const char *variant;
    uint32_t algorithm;
    int32_t bits; /* 0: no Cryptographic Length */
    /* Whether OpenSSL verifies the signature too. */
    bool here;
    /* Whether the algorithm goes as its number, unchecked. */
    bool by_value;
} server_signer;

static bool sign_with_server_key(session *s, const void *argument)
{
    const server_signer *signer = argument;
    const char *private = NULL, *public = NULL;
    bool made = signer->by_value ? kit_key_pair_by_value(s, signer->algorithm, signer->bits, 0,
                                                         SIGN, VERIFY, &private, &public)
                                 : kit_key_pair(s, signer->algorithm, signer->bits, 0, SIGN,
                                                VERIFY, &private, &public);
    if (!made) {
        return false;
    }
    return server_signature(s, private, public, NULL, signer->here);
}

typedef struct {
    const char *row;
    const char *name;
    uint32_t algorithm;
    int32_t bits;
    uint32_t curve;
} jws_signer;

/* The signature of a token through the library, which verifies it before it
 * gives it. */
static bool sign_token(session *s, const void *argument)
{
    static const char INPUT[] = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhbmEifQ";
    const jws_signer *signer = argument;
    const char *private = NULL, *public = NULL;
    kmip_jws_key *key = NULL;
    if (!kit_key_pair(s, signer->algorithm, signer->bits, signer->curve, SIGN, VERIFY, &private,
                      &public) ||
        session_client(s) == NULL ||
        !session_settle(s, "Read the public key",
                        kmip_jws_key_read(s->client, &(kmip_id){.text = public}, signer->name, &key,
                                          &s->error),
                        NULL)) {
        return false;
    }
    kmip_buffer signature = KMIP_BUFFER_INIT;
    const bool passed =
        session_client(s) != NULL &&
        session_settle(s, "Sign",
                       kmip_jws_key_sign(key, s->client, &(kmip_id){.text = private},
                                         (const uint8_t *)INPUT, strlen(INPUT), &signature,
                                         &s->error),
                       NULL);
    kmip_buffer_free(&signature);
    kmip_jws_key_free(key);
    return passed;
}

static bool digested_rsa(session *s, const void *argument)
{
    (void)argument;
    const char *private = NULL, *public = NULL;
    if (!register_rsa(s, &private, &public)) {
        return false;
    }
    return digested(s, private, public, local_rsa(),
                    kit_padded(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, PSS,
                               KMIP_HASHING_ALGORITHM_SHA_256),
                    LOCAL_RSA_PSS);
}

static bool digested_rsa_pkcs1(session *s, const void *argument)
{
    (void)argument;
    const char *private = NULL, *public = NULL;
    if (!register_rsa(s, &private, &public)) {
        return false;
    }
    const crypto_parameters parameters = {
        .padding_method = KMIP_PADDING_METHOD_PKCS1_V1_5,
        .hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256,
        .digital_signature_algorithm = KMIP_DIGITAL_SIGNATURE_ALGORITHM_SHA_256_WITH_RSA_ENCRYPTION,
        .cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA};
    return digested(s, private, public, local_rsa(), kit_parameters(s, &parameters),
                    LOCAL_RSA_PKCS1);
}

static bool digested_ec(session *s, const void *argument)
{
    (void)argument;
    int curve = NID_X9_62_prime256v1;
    const char *private = NULL, *public = NULL;
    if (!register_ec(s, curve, &private, &public)) {
        return false;
    }
    return digested(s, private, public, local_ec(curve),
                    kit_padded(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_ECDSA, 0,
                               KMIP_HASHING_ALGORITHM_SHA_256),
                    LOCAL_NO_SCHEME);
}

static void signatures(session *s)
{
    for (size_t i = 0; i < COUNT(RSA_SIGNATURES); i++) {
        /* [signatures/rsa]
         * OpenSSL verifies what the server signs with an RSA key that was registered, and the
         * server what OpenSSL signs. A signature of other data is not Valid.
         * It makes 11 checks: RSASSA-PSS, SHA-256: Padding Method PSS and Hashing Algorithm |
         * RSASSA-PSS, SHA-256: Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm |
         * RSASSA-PSS, SHA-384: Padding Method PSS and Hashing Algorithm | RSASSA-PSS, SHA-512:
         * Padding Method PSS and Hashing Algorithm | and more.
         * KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
         * 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18
         * in 3.0).
         * It sends, in KMIP 2.1, for RSASSA-PSS, SHA-256: Padding Method PSS and Hashing Algorithm
         * (in the others change CryptographicAlgorithm, DigitalSignatureAlgorithm,
         * HashingAlgorithm, MaskGenerator, MaskGeneratorHashingAlgorithm and more):
         *   <Operation type="Enumeration" value="Sign"/>
         *   <RequestPayload>
         *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
         *     <CryptographicParameters>
         *       <PaddingMethod type="Enumeration" value="PSS"/>
         *       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
         *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
         *       <SaltLength type="Integer" value="32"/>
         *       <MaskGenerator type="Enumeration" value="MGF1"/>
         *       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
         *     </CryptographicParameters>
         *     <Data type="ByteString" value="(26 bytes)"/>
         *   </RequestPayload> */
        check(s, AREA_SIGNATURE, RSA_SIGNATURES[i].row, RSA_SIGNATURES[i].variant,
              "Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign "
              "with OpenSSL and Signature Verify; Signature Verify of other data",
              sign_with_local_key, &RSA_SIGNATURES[i]);
    }
    /* [signatures/rsassa-pss-without-the-hash-of-the-mask]
     * The same without the hash of the mask, which KMIP says is SHA-1 then: the report says whether
     * the server took that one or the hash of the signature.
     * KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
     * 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Sign"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <PaddingMethod type="Enumeration" value="PSS"/>
     *       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
     *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *       <SaltLength type="Integer" value="32"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(26 bytes)"/>
     *   </RequestPayload> */
    check(s, AREA_SIGNATURE, "RSASSA-PSS, SHA-256", "without Mask Generator Hashing Algorithm",
          "The same with nothing of the mask in the Cryptographic Parameters: it is SHA-1 or "
          "SHA-256",
          pss_maskless, NULL);
    for (size_t i = 0; i < COUNT(EC_SIGNATURES); i++) {
        /* [signatures/ec]
         * OpenSSL verifies what the server signs with an EC key that was registered, and the server
         * what OpenSSL signs. A signature of other data is not Valid.
         * It makes 8 checks: ECDSA P-256, SHA-256: Cryptographic Algorithm ECDSA and Hashing
         * Algorithm | ECDSA P-256, SHA-256: Digital Signature Algorithm ECDSA with SHA256 | ECDSA
         * P-256, SHA-256: no Cryptographic Parameters | ECDSA P-384, SHA-384: Cryptographic
         * Algorithm ECDSA and Hashing Algorithm | and more.
         * KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
         * 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18
         * in 3.0).
         * It sends, in KMIP 2.1, for ECDSA P-256, SHA-256: Cryptographic Algorithm ECDSA and
         * Hashing Algorithm (in the others change CryptographicAlgorithm,
         * DigitalSignatureAlgorithm, HashingAlgorithm):
         *   <Operation type="Enumeration" value="Sign"/>
         *   <RequestPayload>
         *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
         *     <CryptographicParameters>
         *       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
         *       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
         *     </CryptographicParameters>
         *     <Data type="ByteString" value="(26 bytes)"/>
         *   </RequestPayload> */
        check(s, AREA_SIGNATURE, EC_SIGNATURES[i].row, EC_SIGNATURES[i].variant,
              "Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with "
              "OpenSSL and Signature Verify; Signature Verify of other data",
              sign_with_local_key, &EC_SIGNATURES[i]);
    }

    static const server_signer EDWARDS[] = {
        {"Ed25519", "a pair the server generates", KMIP_CRYPTOGRAPHIC_ALGORITHM_ED25519, 256,
         true, false},
        {"Ed448", "a pair the server generates", KMIP_CRYPTOGRAPHIC_ALGORITHM_ED448, 456, true, false},
    };
    for (size_t i = 0; i < COUNT(EDWARDS); i++) {
        /* [signatures/edwards-curves]
         * OpenSSL verifies the signature with the public key of a pair that the server made. The
         * key says how to sign: the request has no parameters.
         * It makes 2 checks: Ed25519 | Ed448.
         * KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
         * 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0).
         * It sends, in KMIP 2.1, for Ed25519:
         *   <Operation type="Enumeration" value="Sign"/>
         *   <RequestPayload>
         *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
         *     <Data type="ByteString" value="(28 bytes)"/>
         *   </RequestPayload> */
        check(s, AREA_SIGNATURE, EDWARDS[i].row, EDWARDS[i].variant,
              "Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; "
              "Get the public key and verify with OpenSSL; Signature Verify (valid, then other "
              "data)",
              sign_with_server_key, &EDWARDS[i]);
    }

    /* [signatures/digested-data/rsassa-pss]
     * The server signs a digest that is computed here, and does not hash it again: OpenSSL verifies
     * the signature over the message.
     * KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
     * 6.1.56 in 2.1, 6.1.63 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Sign"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <PaddingMethod type="Enumeration" value="PSS"/>
     *       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
     *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *       <SaltLength type="Integer" value="32"/>
     *       <MaskGenerator type="Enumeration" value="MGF1"/>
     *       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
     *     </CryptographicParameters>
     *     <DigestedData type="ByteString" value="(32 bytes)"/>
     *   </RequestPayload> */
    check(s, AREA_SIGNATURE, "Digested Data (RSASSA-PSS, SHA-256)", "the digest computed here",
          "Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PSS, "
          "SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data)",
          digested_rsa, NULL);
    /* [signatures/digested-data/rsa-pkcs-1-v1-5]
     * The server signs a digest that is computed here, and does not hash it again: OpenSSL verifies
     * the signature over the message.
     * KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
     * 6.1.56 in 2.1, 6.1.63 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Sign"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
     *       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
     *       <DigitalSignatureAlgorithm type="Enumeration" value="SHA_256WithRSAEncryption"/>
     *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *     </CryptographicParameters>
     *     <DigestedData type="ByteString" value="(32 bytes)"/>
     *   </RequestPayload> */
    check(s, AREA_SIGNATURE, "Digested Data (RSA PKCS#1 v1.5, SHA-256)", "the digest computed here",
          "Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; "
          "PKCS#1 v1.5, SHA-256, also by the Digital Signature Algorithm); verify with OpenSSL "
          "over the message; Signature Verify (Digested Data)",
          digested_rsa_pkcs1, NULL);
    /* [signatures/digested-data/ecdsa]
     * The server signs a digest that is computed here, and does not hash it again: OpenSSL verifies
     * the signature over the message.
     * KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
     * 6.1.56 in 2.1, 6.1.63 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Sign"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
     *       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
     *     </CryptographicParameters>
     *     <DigestedData type="ByteString" value="(32 bytes)"/>
     *   </RequestPayload> */
    check(s, AREA_SIGNATURE, "Digested Data (ECDSA P-256, SHA-256)", "the digest computed here",
          "Register an EC P-256 pair; Activate; Sign (Digested Data: SHA-256 of the message; "
          "ECDSA, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested "
          "Data)",
          digested_ec, NULL);

    static const server_signer POST_QUANTUM[] = {
        {"ML-DSA-65", "by name", KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_DSA_65, 0, false, false},
        {"ML-DSA-65", BY_VALUE, KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_DSA_65, 0, false, true},
        {"SLH-DSA-SHA2-128s", "by name", KMIP_CRYPTOGRAPHIC_ALGORITHM_SLH_DSA_SHA2_128S, 0, false,
         false},
        {"SLH-DSA-SHA2-128s", BY_VALUE, KMIP_CRYPTOGRAPHIC_ALGORITHM_SLH_DSA_SHA2_128S, 0, false,
         true},
    };
    for (size_t i = 0; i < COUNT(POST_QUANTUM); i++) {
        char *sent = format_text("Create Key Pair (%s); Activate; Sign with no Cryptographic "
                                 "Parameters; Signature Verify (valid, then other data)",
                                 POST_QUANTUM[i].row);
        /* [signatures/post-quantum]
         * A signature of a pair that the server made is Valid for its data, and is not for other
         * data. In KMIP 2.x the algorithm has no name: a check sends the number it has in 3.0.
         * It makes 4 checks: ML-DSA-65: by name | ML-DSA-65: by the KMIP 3.0 value, in this
         * version's message | SLH-DSA-SHA2-128s: by name | SLH-DSA-SHA2-128s: by the KMIP 3.0
         * value, in this version's message.
         * KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
         * 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0); Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11 in
         * 3.0).
         * It sends, in KMIP 2.1, for ML-DSA-65: by the KMIP 3.0 value, in this version's message
         * (in the others change CryptographicAlgorithm, Name, NameType, NameValue):
         *   <Operation type="Enumeration" value="CreateKeyPair"/>
         *   <RequestPayload>
         *     <CommonAttributes>
         *       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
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
        check(s, AREA_SIGNATURE, POST_QUANTUM[i].row, POST_QUANTUM[i].variant, sent,
              sign_with_server_key, &POST_QUANTUM[i]);
        free(sent);
    }

    static const jws_signer JWS[] = {
        {"JWS: RS256", "RS256", KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, 0},
        {"JWS: PS256", "PS256", KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, 0},
        {"JWS: ES256", "ES256", KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256, KMIP_RECOMMENDED_CURVE_P_256},
        {"JWS: EdDSA (Ed25519)", "EdDSA", KMIP_CRYPTOGRAPHIC_ALGORITHM_ED25519, 256, 0},
    };
    for (size_t i = 0; i < COUNT(JWS); i++) {
        /* [signing-tokens/generated-pair]
         * With a key of the KMS and the parameters of docs/jwt.md, the signature is the one of a
         * JSON Web Token of that algorithm: OpenSSL verifies it with the public key.
         * It makes 4 checks: JWS: RS256 | JWS: PS256 | JWS: ES256 | JWS: EdDSA (Ed25519).
         * KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Cryptographic Parameters (4.16
         * in 2.0 and 2.1, 4.18 in 3.0).
         * It sends, in KMIP 2.1, for JWS: RS256 (in the others change CryptographicAlgorithm,
         * CryptographicParameters, DigitalSignatureAlgorithm, HashingAlgorithm, MaskGenerator and
         * more):
         *   <Operation type="Enumeration" value="Sign"/>
         *   <RequestPayload>
         *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
         *     <CryptographicParameters>
         *       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
         *       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
         *       <DigitalSignatureAlgorithm type="Enumeration" value="SHA_256WithRSAEncryption"/>
         *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
         *     </CryptographicParameters>
         *     <Data type="ByteString" value="(39 bytes)"/>
         *   </RequestPayload> */
        check(s, AREA_TOKENS, JWS[i].row, "a pair the server generates",
              "Create Key Pair; Activate; Get the public key; Sign (the parameters docs/jwt.md "
              "gives); verify with OpenSSL the signature as JWS writes it",
              sign_token, &JWS[i]);
    }
}

/* ---- MAC and MAC Verify ------------------------------------------------------- */

/* MAC Verify of the right data, and then of other data. `parameters` may be
 * NULL. */
static bool mac_verify(session *s, const char *id, kmip_bytes data, kmip_bytes mac,
                       const kmip_item *parameters)
{
    kmip_mac_verify_request request = KMIP_MAC_VERIFY_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.cryptographic_parameters = parameters;
    request.data = data_of(data);
    request.mac_data = mac;
    kmip_mac_verify_response verified = KMIP_MAC_VERIFY_RESPONSE_INIT;
    if (!GO(s, "MAC Verify", kmip_mac_verify, &request, &verified) ||
        !ensure(s, verified.validity_indicator == KMIP_VALIDITY_INDICATOR_VALID,
                "a valid MAC gives %s", validity_text(s, verified.validity_indicator))) {
        return false;
    }
    request.data = data_of(text_bytes("other data"));
    kmip_mac_verify_response answer = KMIP_MAC_VERIFY_RESPONSE_INIT;
    bool sent = GO(s, "MAC Verify of other data", kmip_mac_verify, &request, &answer);
    return invalid_or_refused(s, sent, answer.validity_indicator, "the MAC of other data");
}

/* MAC: the code, which the response must have. */
static bool mac_of(session *s, const char *id, kmip_bytes data, const kmip_item *parameters,
                   kmip_bytes *mac)
{
    kmip_mac_request request = KMIP_MAC_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.cryptographic_parameters = parameters;
    request.data = data_of(data);
    kmip_mac_response answer = KMIP_MAC_RESPONSE_INIT;
    if (!GO(s, "MAC", kmip_mac, &request, &answer)) {
        return false;
    }
    if (answer.mac_data.data == NULL) {
        return fail_wrong(s, "no MAC Data");
    }
    *mac = answer.mac_data;
    return true;
}

typedef struct hmac_row {
    const char *row;
    uint32_t algorithm;
    uint32_t hash;
} hmac_row;

static const hmac_row HMACS[] = {
    {"HMAC-MD5", KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_MD5, KMIP_HASHING_ALGORITHM_MD5},
    {"HMAC-SHA1", KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA1, KMIP_HASHING_ALGORITHM_SHA_1},
    {"HMAC-SHA224", KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA224, KMIP_HASHING_ALGORITHM_SHA_224},
    {"HMAC-SHA256", KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA256, KMIP_HASHING_ALGORITHM_SHA_256},
    {"HMAC-SHA384", KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA384, KMIP_HASHING_ALGORITHM_SHA_384},
    {"HMAC-SHA512", KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA512, KMIP_HASHING_ALGORITHM_SHA_512},
    {"HMAC-SHA3-224", KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA3_224, KMIP_HASHING_ALGORITHM_SHA3_224},
    {"HMAC-SHA3-256", KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA3_256, KMIP_HASHING_ALGORITHM_SHA3_256},
    {"HMAC-SHA3-384", KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA3_384, KMIP_HASHING_ALGORITHM_SHA3_384},
    {"HMAC-SHA3-512", KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA3_512, KMIP_HASHING_ALGORITHM_SHA3_512},
};

/* How the request says which HMAC it wants. */
typedef enum hmac_naming {
    HMAC_BY_ALGORITHM, /* Cryptographic Algorithm in the parameters */
    HMAC_BY_KEY,       /* no Cryptographic Parameters */
    HMAC_BY_HASH,      /* Hashing Algorithm in the parameters */
    HMAC_NAMING_COUNT
} hmac_naming;

static const char *const HMAC_VARIANTS[HMAC_NAMING_COUNT] = {
    "Cryptographic Algorithm in the parameters",
    "no Cryptographic Parameters: the key's algorithm",
    "Hashing Algorithm in the parameters",
};

typedef struct hmac_case {
    const hmac_row *hmac;
    hmac_naming naming;
} hmac_case;

static bool hmac_both_ways(session *s, const void *argument)
{
    const hmac_case *wanted = argument;
    const kmip_item *parameters = NULL;
    if (wanted->naming == HMAC_BY_ALGORITHM) {
        parameters = kit_padded(s, wanted->hmac->algorithm, 0, 0);
    } else if (wanted->naming == HMAC_BY_HASH) {
        parameters = kit_padded(s, 0, 0, wanted->hmac->hash);
    }
    kmip_bytes material = kit_bytes(s, 60, 32);
    const char *id = NULL;
    if (!kit_register_symmetric(s, wanted->hmac->algorithm, material, MAC_USAGE, &id)) {
        return false;
    }
    kmip_bytes data = text_bytes("the data both ends authenticate");
    kmip_bytes mac, expected;
    if (!mac_of(s, id, data, parameters, &mac)) {
        return false;
    }
    if (!local_hmac(s, wanted->hmac->hash, material, data, &expected)) {
        return fail_wrong(s, "this OpenSSL does not have the hash");
    }
    if (!ensure(s, same_bytes(mac, expected), "MAC Data is %s, OpenSSL computes %s",
                kit_hex(s, mac), kit_hex(s, expected))) {
        return false;
    }
    return mac_verify(s, id, data, expected, parameters);
}

static bool cmac_both_ways(session *s, const void *argument)
{
    const size_t *bytes = argument;
    kmip_bytes material = kit_bytes(s, 61, *bytes);
    const char *id = NULL;
    if (!kit_register_symmetric(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, material, MAC_USAGE, &id)) {
        return false;
    }
    kmip_bytes data = text_bytes("the data both ends authenticate");
    const kmip_item *parameters =
        kit_mode(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, KMIP_BLOCK_CIPHER_MODE_CMAC, 0);
    kmip_bytes mac, expected;
    if (!mac_of(s, id, data, parameters, &mac) ||
        !local_ok(s, local_cmac(s, material, data, &expected)) ||
        !ensure(s, same_bytes(mac, expected), "MAC Data is %s, OpenSSL computes %s",
                kit_hex(s, mac), kit_hex(s, expected))) {
        return false;
    }
    return mac_verify(s, id, data, expected, parameters);
}

static bool gmac(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes material = kit_bytes(s, 62, 32);
    const char *id = NULL;
    if (!kit_register_symmetric(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, material, MAC_USAGE, &id)) {
        return false;
    }
    kmip_bytes data = text_bytes("the data both ends authenticate");
    const kmip_item *parameters =
        kit_mode(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, KMIP_BLOCK_CIPHER_MODE_GCM, 0);
    kmip_bytes mac;
    if (!mac_of(s, id, data, parameters, &mac) ||
        !ensure(s, mac.len == 28, "MAC Data has %zu bytes, expected IV (12) and tag (16)",
                mac.len)) {
        return false;
    }
    kmip_bytes iv = slice(mac, 0, 12), tag = slice(mac, 12, 16);
    /* GMAC is GCM over no plaintext, with the data as additional data. */
    kmip_bytes nothing, expected;
    if (!local_ok(s, local_seal(s, EVP_aes_256_gcm(), material, iv, data, text_bytes(""),
                                &nothing, &expected)) ||
        !ensure(s, same_bytes(tag, expected), "the tag is not the GMAC OpenSSL computes")) {
        return false;
    }
    return mac_verify(s, id, data, mac, parameters);
}

static void macs(session *s)
{
    for (size_t i = 0; i < COUNT(HMACS); i++) {
        for (int naming = 0; naming < HMAC_NAMING_COUNT; naming++) {
            hmac_case wanted = {&HMACS[i], (hmac_naming)naming};
            /* [macs/hmac]
             * The MAC is the one that OpenSSL computes with the same key, and MAC Verify says Valid
             * for it and not for other data. The algorithm is said in one of three ways.
             * It makes 30 checks: HMAC-MD5: Cryptographic Algorithm in the parameters | HMAC-MD5:
             * no Cryptographic Parameters: the key's algorithm | HMAC-MD5: Hashing Algorithm in the
             * parameters | HMAC-SHA1: Cryptographic Algorithm in the parameters | and more.
             * KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0); MAC Verify (6.1.32 in 2.0,
             * 6.1.33 in 2.1, 6.1.39 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in
             * 3.0).
             * It sends, in KMIP 2.1, for HMAC-MD5: Cryptographic Algorithm in the parameters (in
             * the others change CryptographicAlgorithm, CryptographicParameters, HashingAlgorithm):
             *   <Operation type="Enumeration" value="MAC"/>
             *   <RequestPayload>
             *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
             *     <CryptographicParameters>
             *       <CryptographicAlgorithm type="Enumeration" value="HMAC_MD5"/>
             *     </CryptographicParameters>
             *     <Data type="ByteString" value="(31 bytes)"/>
             *   </RequestPayload> */
            check(s, AREA_MAC, HMACS[i].row, HMAC_VARIANTS[naming],
                  "Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with "
                  "OpenSSL; MAC Verify (valid, then other data)",
                  hmac_both_ways, &wanted);
        }
    }

    static const size_t CMAC_KEY_BYTES[] = {16, 24, 32};
    for (size_t i = 0; i < COUNT(CMAC_KEY_BYTES); i++) {
        char variant[16];
        snprintf(variant, sizeof variant, "AES-%zu", CMAC_KEY_BYTES[i] * 8);
        /* [macs/aes-cmac]
         * The MAC is the one that OpenSSL computes with the same key, and MAC Verify says Valid for
         * it and not for other data.
         * It makes 3 checks: AES-128 | AES-192 | AES-256.
         * KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0); MAC Verify (6.1.32 in 2.0,
         * 6.1.33 in 2.1, 6.1.39 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in
         * 3.0).
         * It sends, in KMIP 2.1, for AES-128:
         *   <Operation type="Enumeration" value="MAC"/>
         *   <RequestPayload>
         *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
         *     <CryptographicParameters>
         *       <BlockCipherMode type="Enumeration" value="CMAC"/>
         *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
         *     </CryptographicParameters>
         *     <Data type="ByteString" value="(31 bytes)"/>
         *   </RequestPayload> */
        check(s, AREA_MAC, "AES-CMAC", variant,
              "Register (AES key, MAC Generate | MAC Verify); Activate; MAC (AES, Block Cipher "
              "Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data)",
              cmac_both_ways, &CMAC_KEY_BYTES[i]);
    }

    /* The answer of MAC has no place for an IV: where it goes is its own. */
    /* [vendor-cosmian/aes-gmac-the-iv-before-the-tag]
     * Cosmian KMS puts the IV before the tag in the MAC, since the answer of KMIP has no place for
     * it: OpenSSL computes the same tag with that IV.
     * KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0); MAC Verify (6.1.32 in 2.0, 6.1.33 in
     * 2.1, 6.1.39 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="MAC"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(31 bytes)"/>
     *   </RequestPayload> */
    check(s, AREA_VENDOR_COSMIAN, "AES-GMAC, the IV before the tag", "AES-256",
          "Register (AES-256 key, MAC Generate | MAC Verify); Activate; MAC (AES, Block Cipher "
          "Mode GCM); check IV || tag with OpenSSL; MAC Verify (valid, then other data)",
          gmac, NULL);
}

/* ---- Hash --------------------------------------------------------------------- */

typedef struct hash_row {
    const char *row;
    uint32_t algorithm;
} hash_row;

static const hash_row HASHES[] = {
    {"MD5", KMIP_HASHING_ALGORITHM_MD5},
    {"SHA-1", KMIP_HASHING_ALGORITHM_SHA_1},
    {"SHA-224", KMIP_HASHING_ALGORITHM_SHA_224},
    {"SHA-256", KMIP_HASHING_ALGORITHM_SHA_256},
    {"SHA-384", KMIP_HASHING_ALGORITHM_SHA_384},
    {"SHA-512", KMIP_HASHING_ALGORITHM_SHA_512},
    {"SHA-512/224", KMIP_HASHING_ALGORITHM_SHA_512_224},
    {"SHA-512/256", KMIP_HASHING_ALGORITHM_SHA_512_256},
    {"SHA3-224", KMIP_HASHING_ALGORITHM_SHA3_224},
    {"SHA3-256", KMIP_HASHING_ALGORITHM_SHA3_256},
    {"SHA3-384", KMIP_HASHING_ALGORITHM_SHA3_384},
    {"SHA3-512", KMIP_HASHING_ALGORITHM_SHA3_512},
    {"RIPEMD-160", KMIP_HASHING_ALGORITHM_RIPEMD_160},
};

static bool hash_one_request(session *s, const void *argument)
{
    const hash_row *wanted = argument;
    kmip_bytes data = text_bytes("The quick brown fox jumps over the lazy dog");
    kmip_hash_request request = KMIP_HASH_REQUEST_INIT;
    request.cryptographic_parameters = kit_padded(s, 0, 0, wanted->algorithm);
    request.data = data_of(data);
    kmip_hash_response hashed = KMIP_HASH_RESPONSE_INIT;
    if (!GO(s, "Hash", kmip_hash, &request, &hashed)) {
        return false;
    }
    if (hashed.data.data == NULL) {
        return fail_wrong(s, "no Data");
    }
    kmip_bytes expected;
    if (!local_hashed(s, wanted->algorithm, data, &expected)) {
        note(s, "this OpenSSL does not have the algorithm: the digest is not compared");
        return true;
    }
    return ensure(s, same_bytes(hashed.data, expected), "the digest is %s, OpenSSL computes %s",
                  kit_hex(s, hashed.data), kit_hex(s, expected));
}

static void hashes(session *s)
{
    for (size_t i = 0; i < COUNT(HASHES); i++) {
        /* [hashes/one-request]
         * The hash is the one that OpenSSL computes of the same data.
         * It makes 13 checks: MD5 | SHA-1 | SHA-224 | SHA-256 | and more.
         * KMIP: Hash (6.1.23 in 2.0, 6.1.24 in 2.1, 6.1.30 in 3.0); Hashing Algorithm Enumeration
         * (11.21 in 2.0 and 2.1, 11.23 in 3.0).
         * It sends, in KMIP 2.1, for MD5 (in the others change HashingAlgorithm):
         *   <Operation type="Enumeration" value="Hash"/>
         *   <RequestPayload>
         *     <CryptographicParameters>
         *       <HashingAlgorithm type="Enumeration" value="MD5"/>
         *     </CryptographicParameters>
         *     <Data type="ByteString" value="(43 bytes)"/>
         *   </RequestPayload> */
        check(s, AREA_HASH, HASHES[i].row, "one request",
              "Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL",
              hash_one_request, &HASHES[i]);
    }
}

/* ---- Derive Key --------------------------------------------------------------- */

/* A Derivation Parameters structure, kept by the session. What is NULL (or
 * has NULL `data`) is left out. */
static kmip_item *derivation_parameters(session *s, const crypto_parameters *cryptographic,
                                        kmip_bytes initialization_vector,
                                        kmip_bytes derivation_data, kmip_bytes salt,
                                        const int32_t *iteration_count)
{
    kmip_item *item = keep_item(s, kmip_item_structure(KMIP_TAG_DERIVATION_PARAMETERS));
    if (cryptographic != NULL) {
        kmip_item_add(item, make_parameters(cryptographic));
    }
    if (initialization_vector.data != NULL) {
        kmip_item_add(item, kmip_item_bytes(KMIP_TAG_INITIALIZATION_VECTOR,
                                            initialization_vector.data,
                                            initialization_vector.len));
    }
    if (derivation_data.data != NULL) {
        kmip_item_add(item, kmip_item_bytes(KMIP_TAG_DERIVATION_DATA, derivation_data.data,
                                            derivation_data.len));
    }
    if (salt.data != NULL) {
        kmip_item_add(item, kmip_item_bytes(KMIP_TAG_SALT, salt.data, salt.len));
    }
    if (iteration_count != NULL) {
        kmip_item_add(item, kmip_item_integer(KMIP_TAG_ITERATION_COUNT, *iteration_count));
    }
    return item;
}

/* Derive Key: an AES key of `bits` bits from `base`, and its bytes. */
static bool derive(session *s, const char *base, uint32_t method, const kmip_item *parameters,
                   int32_t bits, kmip_bytes *key)
{
    kmip_id bases[] = {{base, KMIP_ID_TEXT, 0}};
    kmip_derive_key_request request = KMIP_DERIVE_KEY_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.unique_identifiers.items = bases;
    request.unique_identifiers.count = COUNT(bases);
    request.derivation_method = method;
    request.derivation_parameters = parameters;
    request.attributes = kit_key_attributes(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, bits,
                                            CIPHER_USAGE);
    kmip_derive_key_response derived = KMIP_DERIVE_KEY_RESPONSE_INIT;
    if (!GO(s, "Derive Key", kmip_derive_key, &request, &derived)) {
        return false;
    }
    track(s, derived.unique_identifier.text);
    return kit_get_bytes(s, derived.unique_identifier.text, key);
}

/* A 256-bit AES key the check knows, allowed to derive keys. */
static bool derivation_base(session *s, kmip_bytes material, const char **id)
{
    return kit_register_symmetric(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, material,
                                  KMIP_CRYPTOGRAPHIC_USAGE_MASK_DERIVE_KEY | CIPHER_USAGE, id);
}

/* A row of the table whose derivation takes a hash. */
typedef struct hashed_derivation {
    const char *row;
    uint32_t hash;
} hashed_derivation;

static bool derive_pbkdf2(session *s, const void *argument)
{
    const hashed_derivation *wanted = argument;
    kmip_bytes password = text_bytes("correct horse battery staple");
    const char *base = NULL;
    if (!register_password(s, password, &base)) {
        return false;
    }
    kmip_bytes salt = kit_bytes(s, 70, 16);
    crypto_parameters hashing = {.hashing_algorithm = wanted->hash};
    const kmip_item *parameters =
        derivation_parameters(s, &hashing, NO_BYTES, NO_BYTES, salt, &(int32_t){1000});
    kmip_bytes key, expected;
    if (!derive(s, base, KMIP_DERIVATION_METHOD_PBKDF2, parameters, 256, &key)) {
        return false;
    }
    bool could = local_pbkdf2(s, wanted->hash, password, salt, 1000, 32, &expected);
    return ensure(s, could && same_bytes(key, expected),
                  "the derived key is not what OpenSSL derives");
}

static bool derive_hkdf(session *s, const void *argument)
{
    const hashed_derivation *wanted = argument;
    kmip_bytes material = kit_bytes(s, 71, 32);
    const char *base = NULL;
    if (!derivation_base(s, material, &base)) {
        return false;
    }
    kmip_bytes salt = kit_bytes(s, 72, 16);
    kmip_bytes info = text_bytes("kmipkit-interop");
    crypto_parameters hashing = {.hashing_algorithm = wanted->hash};
    const kmip_item *parameters = derivation_parameters(s, &hashing, NO_BYTES, info, salt, NULL);
    kmip_bytes key, expected;
    if (!derive(s, base, KMIP_DERIVATION_METHOD_HKDF, parameters, 256, &key) ||
        !local_ok(s, local_hkdf(s, wanted->hash, material, salt, info, 32, &expected))) {
        return false;
    }
    return ensure(s, same_bytes(key, expected), "the derived key is not what OpenSSL derives");
}

static bool derive_hash(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes material = kit_bytes(s, 73, 32);
    const char *base = NULL;
    if (!derivation_base(s, material, &base)) {
        return false;
    }
    crypto_parameters hashing = {.hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256};
    const kmip_item *parameters =
        derivation_parameters(s, &hashing, NO_BYTES, NO_BYTES, NO_BYTES, NULL);
    kmip_bytes key, expected;
    if (!derive(s, base, KMIP_DERIVATION_METHOD_HASH, parameters, 128, &key) ||
        !local_ok(s, local_hashed(s, KMIP_HASHING_ALGORITHM_SHA_256, material, &expected))) {
        return false;
    }
    return ensure(s, same_bytes(key, slice(expected, 0, 16)),
                  "the derived key is not the truncated hash of the base key");
}

static bool derive_hmac(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes material = kit_bytes(s, 74, 32);
    const char *base = NULL;
    if (!derivation_base(s, material, &base)) {
        return false;
    }
    kmip_bytes data = text_bytes("kmipkit-interop");
    crypto_parameters hashing = {.hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256};
    const kmip_item *parameters =
        derivation_parameters(s, &hashing, NO_BYTES, data, NO_BYTES, NULL);
    kmip_bytes key, expected;
    if (!derive(s, base, KMIP_DERIVATION_METHOD_HMAC, parameters, 128, &key) ||
        !local_ok(s, local_hmac(s, KMIP_HASHING_ALGORITHM_SHA_256, material, data, &expected))) {
        return false;
    }
    return ensure(s, same_bytes(key, slice(expected, 0, 16)),
                  "the derived key is not the truncated HMAC of the derivation data");
}

/* One side of a key agreement: the shared secret of a private key and the
 * other side's public key, and a key derived from it. */
static bool agree(session *s, const char *private, const char *public, kmip_bytes *key)
{
    kmip_id keys[] = {{private, KMIP_ID_TEXT, 0}, {public, KMIP_ID_TEXT, 0}};
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                             KMIP_CRYPTOGRAPHIC_USAGE_MASK_DERIVE_KEY);
    kmip_derive_key_request request = KMIP_DERIVE_KEY_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SECRET_DATA;
    request.unique_identifiers.items = keys;
    request.unique_identifiers.count = COUNT(keys);
    request.derivation_method = KMIP_DERIVATION_METHOD_ASYMMETRIC_KEY;
    request.derivation_parameters =
        derivation_parameters(s, NULL, NO_BYTES, NO_BYTES, NO_BYTES, NULL);
    request.attributes = attributes;
    kmip_derive_key_response derived = KMIP_DERIVE_KEY_RESPONSE_INIT;
    if (!GO(s, "Derive Key", kmip_derive_key, &request, &derived)) {
        return false;
    }
    const char *secret = derived.unique_identifier.text;
    track(s, secret);
    if (!kit_activate(s, secret)) {
        return false;
    }
    /* The server does not let the shared secret out (Not Extractable), so a
     * key derived from it is compared. */
    crypto_parameters hashing = {.hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256};
    const kmip_item *parameters = derivation_parameters(
        s, &hashing, NO_BYTES, text_bytes("kmipkit-interop"), kit_bytes(s, 78, 16), NULL);
    return derive(s, secret, KMIP_DERIVATION_METHOD_HKDF, parameters, 256, key);
}

static bool derive_by_agreement(session *s, const void *argument)
{
    (void)argument;
    uint32_t usage =
        KMIP_CRYPTOGRAPHIC_USAGE_MASK_KEY_AGREEMENT | KMIP_CRYPTOGRAPHIC_USAGE_MASK_DERIVE_KEY;
    const char *private_a = NULL, *public_a = NULL, *private_b = NULL, *public_b = NULL;
    const char *private_c = NULL, *public_c = NULL;
    if (!kit_key_pair(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_ECDH, 256,
                      KMIP_RECOMMENDED_CURVE_CURVE25519, usage, usage, &private_a, &public_a) ||
        !kit_key_pair(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_ECDH, 256,
                      KMIP_RECOMMENDED_CURVE_CURVE25519, usage, usage, &private_b, &public_b)) {
        return false;
    }
    kmip_bytes one, other, third;
    return agree(s, private_a, public_b, &one) && agree(s, private_b, public_a, &other) &&
           ensure(s, one.len == 32 && same_bytes(one, other),
                  "the two sides derive different keys") &&
           kit_key_pair(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_ECDH, 256,
                        KMIP_RECOMMENDED_CURVE_CURVE25519, usage, usage, &private_c,
                        &public_c) &&
           agree(s, private_a, public_c, &third) &&
           ensure(s, !same_bytes(third, one), "the key agreed with a third pair is the same");
}

/* A row of the table for one of the other derivation methods. The standard
 * leaves open what they give (the counter, the label), but for ENCRYPT. */
typedef struct other_derivation {
    const char *row;
    uint32_t method;
} other_derivation;

/* The Derivation Data of AWS Signature Version 4 are three, in order: the Date,
 * the Region and the Service (KMIP 2.1, 7.12). It is HMAC with SHA-256. */
static kmip_item *aws_parameters(session *s, const char *region)
{
    crypto_parameters hash = {.hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256};
    kmip_item *item = derivation_parameters(s, &hash, NO_BYTES, NO_BYTES, NO_BYTES, NULL);
    const char *parts[] = {"20150830", region, "iam"};
    for (size_t i = 0; i < COUNT(parts); i++) {
        kmip_item_add(item, kmip_item_bytes(KMIP_TAG_DERIVATION_DATA, (const uint8_t *)parts[i],
                                            strlen(parts[i])));
    }
    return item;
}

static bool derive_other(session *s, const void *argument)
{
    const other_derivation *wanted = argument;
    kmip_bytes material = kit_bytes(s, 75, 32);
    const char *base = NULL;
    if (!derivation_base(s, material, &base)) {
        return false;
    }
    crypto_parameters cryptographic = {.block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_CBC,
                                       .hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256,
                                       .cryptographic_algorithm =
                                           KMIP_CRYPTOGRAPHIC_ALGORITHM_AES};
    kmip_bytes iv = kit_bytes(s, 76, 16), data = kit_bytes(s, 77, 16);
    kmip_bytes key, expected, again, other;
    bool aws = wanted->method == KMIP_DERIVATION_METHOD_AWS_SIGNATURE_VERSION_4;
    if (!derive(s, base, wanted->method,
                aws ? aws_parameters(s, "us-east-1")
                    : derivation_parameters(s, &cryptographic, iv, data, NO_BYTES, NULL),
                128, &key) ||
        !ensure(s, key.len == 16, "the derived key has %zu bytes", key.len)) {
        return false;
    }
    if (wanted->method == KMIP_DERIVATION_METHOD_ENCRYPT) {
        return local_ok(s, local_crypt(s, EVP_aes_256_cbc(), true, material, iv, data, false,
                                       &expected)) &&
               ensure(s, same_bytes(key, expected),
                      "the derived key is not the Derivation Data encrypted with the base key");
    }
    if (!derive(s, base, wanted->method,
                aws ? aws_parameters(s, "us-east-1")
                    : derivation_parameters(s, &cryptographic, iv, data, NO_BYTES, NULL),
                128, &again) ||
        !ensure(s, same_bytes(key, again), "the same request gives another key")) {
        return false;
    }
    data = kit_bytes(s, 79, 16);
    return derive(s, base, wanted->method,
                  aws ? aws_parameters(s, "eu-west-1")
                      : derivation_parameters(s, &cryptographic, iv, data, NO_BYTES, NULL),
                  128, &other) &&
           ensure(s, other.len == 16, "the derived key has %zu bytes", other.len) &&
           ensure(s, !same_bytes(key, other), "other Derivation Data gives the same key");
}

static void derivations(session *s)
{
    static const hashed_derivation PBKDF2[] = {
        {"PBKDF2, SHA-1", KMIP_HASHING_ALGORITHM_SHA_1},
        {"PBKDF2, SHA-256", KMIP_HASHING_ALGORITHM_SHA_256},
        {"PBKDF2, SHA-512", KMIP_HASHING_ALGORITHM_SHA_512},
    };
    for (size_t i = 0; i < COUNT(PBKDF2); i++) {
        /* [derivations/pbkdf2]
         * The key derived from a password is the one that OpenSSL derives with the same salt,
         * iterations and hash.
         * It makes 3 checks: PBKDF2, SHA-1 | PBKDF2, SHA-256 | PBKDF2, SHA-512.
         * KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in
         * 2.0, 7.12 in 2.1, 7.13 in 3.0).
         * It sends, in KMIP 2.1, for PBKDF2, SHA-1 (in the others change HashingAlgorithm):
         *   <Operation type="Enumeration" value="DeriveKey"/>
         *   <RequestPayload>
         *     <ObjectType type="Enumeration" value="SymmetricKey"/>
         *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
         *     <DerivationMethod type="Enumeration" value="PBKDF2"/>
         *     <DerivationParameters>
         *       <CryptographicParameters>
         *         <HashingAlgorithm type="Enumeration" value="SHA_1"/>
         *       </CryptographicParameters>
         *       <Salt type="ByteString" value="466584A3C2E1001F3E5D7C9BBAD9F817"/>
         *       <IterationCount type="Integer" value="1000"/>
         *     </DerivationParameters>
         *     <Attributes>
         *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
         *       <CryptographicLength type="Integer" value="256"/>
         *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
         *     </Attributes>
         *   </RequestPayload> */
        check(s, AREA_DERIVATION, PBKDF2[i].row, "from Secret Data, 1000 iterations",
              "Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing "
              "Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL",
              derive_pbkdf2, &PBKDF2[i]);
    }

    static const hashed_derivation HKDF[] = {
        {"HKDF, SHA-256", KMIP_HASHING_ALGORITHM_SHA_256},
        {"HKDF, SHA-512", KMIP_HASHING_ALGORITHM_SHA_512},
    };
    for (size_t i = 0; i < COUNT(HKDF); i++) {
        /* [derivations/hkdf]
         * The key is the one that OpenSSL derives with the same salt and hash. The Derivation Data
         * are the `info` of HKDF.
         * It makes 2 checks: HKDF, SHA-256 | HKDF, SHA-512.
         * KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in
         * 2.0, 7.12 in 2.1, 7.13 in 3.0).
         * It sends, in KMIP 2.1, for HKDF, SHA-256 (in the others change HashingAlgorithm):
         *   <Operation type="Enumeration" value="DeriveKey"/>
         *   <RequestPayload>
         *     <ObjectType type="Enumeration" value="SymmetricKey"/>
         *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
         *     <DerivationMethod type="Enumeration" value="HKDF"/>
         *     <DerivationParameters>
         *       <CryptographicParameters>
         *         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
         *       </CryptographicParameters>
         *       <DerivationData type="ByteString" value="6B6D69706B69742D696E7465726F70"/>
         *       <Salt type="ByteString" value="486786A5C4E30221405F7E9DBCDBFA19"/>
         *     </DerivationParameters>
         *     <Attributes>
         *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
         *       <CryptographicLength type="Integer" value="256"/>
         *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
         *     </Attributes>
         *   </RequestPayload> */
        check(s, AREA_DERIVATION, HKDF[i].row, "with Salt and Derivation Data as info",
              "Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing "
              "Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL",
              derive_hkdf, &HKDF[i]);
    }

    /* [derivations/hash-sha-256]
     * The key is the start of the hash of the base key.
     * KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
     * 7.12 in 2.1, 7.13 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="DeriveKey"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <DerivationMethod type="Enumeration" value="HASH"/>
     *     <DerivationParameters>
     *       <CryptographicParameters>
     *         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
     *       </CryptographicParameters>
     *     </DerivationParameters>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="128"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA_DERIVATION, "HASH, SHA-256", "the hash of the base key",
          "Register (AES-256, Derive Key); Activate; Derive Key (HASH, SHA-256; AES-128); Get; "
          "compare with the first 16 bytes of SHA-256 of the key",
          derive_hash, NULL);
    /* [derivations/hmac-sha-256]
     * The key is the start of the HMAC of the Derivation Data with the base key.
     * KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
     * 7.12 in 2.1, 7.13 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="DeriveKey"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <DerivationMethod type="Enumeration" value="HMAC"/>
     *     <DerivationParameters>
     *       <CryptographicParameters>
     *         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
     *       </CryptographicParameters>
     *       <DerivationData type="ByteString" value="6B6D69706B69742D696E7465726F70"/>
     *     </DerivationParameters>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="128"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA_DERIVATION, "HMAC, SHA-256", "HMAC of the Derivation Data under the base key",
          "Register (AES-256, Derive Key); Activate; Derive Key (HMAC, SHA-256, Derivation Data; "
          "AES-128); Get; compare with the first 16 bytes of the HMAC",
          derive_hmac, NULL);

    /* [derivations/asymmetric-key]
     * Two pairs agree on one secret, from both sides, and another pair does not get it. It is
     * looked at in the keys derived from it, because the secret may not leave the server.
     * KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
     * 7.12 in 2.1, 7.13 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="CreateKeyPair"/>
     *   <RequestPayload>
     *     <CommonAttributes>
     *       <CryptographicAlgorithm type="Enumeration" value="ECDH"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicDomainParameters>
     *         <RecommendedCurve type="Enumeration" value="CURVE25519"/>
     *       </CryptographicDomainParameters>
     *     </CommonAttributes>
     *     <PrivateKeyAttributes>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0-private"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *       <CryptographicUsageMask type="Integer" value="DeriveKey KeyAgreement"/>
     *     </PrivateKeyAttributes>
     *     <PublicKeyAttributes>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0-public"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *       <CryptographicUsageMask type="Integer" value="DeriveKey KeyAgreement"/>
     *     </PublicKeyAttributes>
     *   </RequestPayload> */
    check(s, AREA_DERIVATION, "Asymmetric Key",
          "key agreement between two X25519 pairs, from both sides",
          "Create Key Pair twice (ECDH, CURVE25519, Key Agreement | Derive Key); Activate; "
          "Derive Key (Asymmetric Key; private key of one, public key of the other; Secret Data "
          "of 256 bits) from each side; Derive Key (HKDF, SHA-256; AES-256) from each secret; "
          "Get both keys; compare; the same from the first side with a third pair, which must "
          "give another key",
          derive_by_agreement, NULL);

    static const other_derivation OTHERS[] = {
        {"ENCRYPT", KMIP_DERIVATION_METHOD_ENCRYPT},
        {"NIST 800-108-C", KMIP_DERIVATION_METHOD_NIST800_108_C},
        {"NIST 800-108-F", KMIP_DERIVATION_METHOD_NIST800_108_F},
        {"NIST 800-108-DPI", KMIP_DERIVATION_METHOD_NIST800_108_DPI},
        {"AWS Signature Version 4", KMIP_DERIVATION_METHOD_AWS_SIGNATURE_VERSION_4},
    };
    for (size_t i = 0; i < COUNT(OTHERS); i++) {
        char *sent = format_text(
            "Register (AES-256, Derive Key); Activate; Derive Key (%s; AES-128); %s",
            OTHERS[i].method == KMIP_DERIVATION_METHOD_AWS_SIGNATURE_VERSION_4
                ? "the method, SHA-256, Derivation Data: a date, a region and a service"
                : "the method, AES CBC / SHA-256 parameters, Initialization Vector, "
                  "Derivation Data",
            OTHERS[i].method == KMIP_DERIVATION_METHOD_ENCRYPT
                ? "Get; compare with OpenSSL"
                : "Get; the same request again, which must give the same key; the same with "
                  "other Derivation Data, which must give another key");
        /* [derivations/from-a-key]
         * The key is the one that is computed here in the same way if KMIP says enough to do it; if
         * not, the same request gives the same key, and other data another one.
         * It makes 5 checks: ENCRYPT | NIST 800-108-C | NIST 800-108-F | NIST 800-108-DPI | and
         * more.
         * KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in
         * 2.0, 7.12 in 2.1, 7.13 in 3.0).
         * It sends, in KMIP 2.1, for ENCRYPT (in the others change BlockCipherMode, DerivationData,
         * DerivationMethod, InitializationVector):
         *   <Operation type="Enumeration" value="DeriveKey"/>
         *   <RequestPayload>
         *     <ObjectType type="Enumeration" value="SymmetricKey"/>
         *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
         *     <DerivationMethod type="Enumeration" value="ENCRYPT"/>
         *     <DerivationParameters>
         *       <CryptographicParameters>
         *         <BlockCipherMode type="Enumeration" value="CBC"/>
         *         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
         *         <CryptographicAlgorithm type="Enumeration" value="AES"/>
         *       </CryptographicParameters>
         *       <InitializationVector type="ByteString" value="4C6B8AA9C8E70625446382A1C0DFFE1D"/>
         *       <DerivationData type="ByteString" value="4D6C8BAAC9E80726456483A2C1E0FF1E"/>
         *     </DerivationParameters>
         *     <Attributes>
         *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
         *       <CryptographicLength type="Integer" value="128"/>
         *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
         *     </Attributes>
         *   </RequestPayload> */
        check(s, AREA_DERIVATION, OTHERS[i].row, "from an AES-256 key", sent, derive_other,
              &OTHERS[i]);
        free(sent);
    }
}

/* ---- Key wrapping ------------------------------------------------------------- */

/* An Encryption Key Information or MAC/Signature Key Information structure
 * (`tag`), owned by nobody. `parameters` may be NULL. */
static kmip_item *key_information(session *s, uint32_t tag, const char *key,
                                  const crypto_parameters *parameters)
{
    kmip_item *information = kmip_item_structure(tag);
    kmip_item_add(information, kmip_item_unique_identifier(KMIP_TAG_UNIQUE_IDENTIFIER, key,
                                                           session_version(s)));
    if (parameters != NULL) {
        kmip_item_add(information, make_parameters(parameters));
    }
    return information;
}

/* A Key Wrapping Specification that encrypts with `kek`, kept by the
 * session. `parameters` may be NULL, and `encoding` 0: not given. */
static kmip_item *specification(session *s, const char *kek, const crypto_parameters *parameters,
                                uint32_t encoding)
{
    kmip_item *item = keep_item(s, kmip_item_structure(KMIP_TAG_KEY_WRAPPING_SPECIFICATION));
    kmip_item_add(item,
                  kmip_item_enumeration(KMIP_TAG_WRAPPING_METHOD, KMIP_WRAPPING_METHOD_ENCRYPT));
    kmip_item_add(item,
                  key_information(s, KMIP_TAG_ENCRYPTION_KEY_INFORMATION, kek, parameters));
    if (encoding != 0) {
        kmip_item_add(item, kmip_item_enumeration(KMIP_TAG_ENCODING_OPTION, encoding));
    }
    return item;
}

/* The wrapped bytes of a key block, which must say how it was wrapped:
 * `data` receives its Key Wrapping Data. */
static bool wrapped_bytes(session *s, const kmip_item *object, kmip_bytes *wrapped,
                          const kmip_item **data)
{
    const kmip_item *block = kit_key_block(object);
    if (block == NULL) {
        return fail_wrong(s, "the response has no key block");
    }
    *data = kmip_item_child(block, KMIP_TAG_KEY_WRAPPING_DATA);
    if (*data == NULL) {
        return fail_wrong(s, "the key block has no Key Wrapping Data: the key came unwrapped");
    }
    const kmip_item *value = kmip_item_child(block, KMIP_TAG_KEY_VALUE);
    if (kmip_item_type(value) != KMIP_ITEM_TYPE_BYTE_STRING) {
        return fail_wrong(s, "the key block has Key Wrapping Data, and a Key Value that is a "
                             "structure instead of the wrapped bytes");
    }
    *wrapped = kmip_item_get_bytes(value);
    return true;
}

/* Get with a Key Wrapping Specification: the wrapped bytes and the Key
 * Wrapping Data of what comes back. */
static bool get_wrapped(session *s, const char *key, const kmip_item *spec, const kmip_item **object,
                        kmip_bytes *wrapped, const kmip_item **data)
{
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = key;
    request.key_wrapping_specification = spec;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    if (!GO(s, "Get", kmip_get, &request, &got)) {
        return false;
    }
    *object = got.object;
    return wrapped_bytes(s, got.object, wrapped, data);
}

/* Key Wrapping Data must say how the key was encoded before it was wrapped:
 * without an Encoding Option, in TTLV (2.1 section 3.1, Key Wrapping Data). */
static bool expect_encoding(session *s, const kmip_item *data, uint32_t expected)
{
    uint32_t option = child_enumeration(data, KMIP_TAG_ENCODING_OPTION);
    uint32_t said = option != 0 ? option : KMIP_ENCODING_OPTION_TTLV_ENCODING;
    return ensure(s, said == expected,
                  "Key Wrapping Data says %s%s, and the key is wrapped with %s",
                  enum_name(s, KMIP_TAG_ENCODING_OPTION, said),
                  option == 0 ? " (it has no Encoding Option)" : "",
                  enum_name(s, KMIP_TAG_ENCODING_OPTION, expected));
}

/* A symmetric wrapping scheme to check against OpenSSL. */
typedef enum wrap_scheme {
    SCHEME_KEY_WRAP,
    SCHEME_KEY_WRAP_PADDED,
    /* The IV in Key Wrapping Data, "if required by the wrapping method" (KMIP
     * 2.1, 3.3), and the tag after the ciphertext. */
    SCHEME_GCM,
    /* The IV before the ciphertext, and nothing in Key Wrapping Data. */
    SCHEME_GCM_IV_INSIDE
} wrap_scheme;

static crypto_parameters scheme_parameters(wrap_scheme scheme)
{
    crypto_parameters parameters = {0};
    parameters.cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_AES;
    parameters.block_cipher_mode = scheme == SCHEME_KEY_WRAP ? KMIP_BLOCK_CIPHER_MODE_NISTKEYWRAP
                                   : scheme == SCHEME_KEY_WRAP_PADDED
                                       ? KMIP_BLOCK_CIPHER_MODE_AESKEYWRAPPADDING
                                       : KMIP_BLOCK_CIPHER_MODE_GCM;
    static const int32_t tag_length = 16; /* as kit_mode() */
    bool gcm = parameters.block_cipher_mode == KMIP_BLOCK_CIPHER_MODE_GCM;
    parameters.tag_length = gcm ? &tag_length : NULL;
    return parameters;
}

/* Unwraps with OpenSSL what the server wrapped; `data` is its Key Wrapping
 * Data. */
static bool scheme_unwrap(session *s, wrap_scheme scheme, kmip_bytes kek, kmip_bytes wrapped,
                          const kmip_item *data, kmip_bytes *out)
{
    bool could;
    switch (scheme) {
    case SCHEME_KEY_WRAP:
        could = local_aes_unwrap(s, kek, wrapped, false, out);
        ERR_clear_error();
        return could ||
               fail_wrong(s, "OpenSSL cannot unwrap the key with AES Key Wrap (RFC 3394)");
    case SCHEME_KEY_WRAP_PADDED:
        could = local_aes_unwrap(s, kek, wrapped, true, out);
        ERR_clear_error();
        return could || fail_wrong(s, "OpenSSL cannot unwrap the key with AES Key Wrap with "
                                      "Padding (RFC 5649)");
    case SCHEME_GCM:
    case SCHEME_GCM_IV_INSIDE:
        break;
    }
    if (scheme == SCHEME_GCM) {
        kmip_bytes iv = child_bytes(data, KMIP_TAG_IV_COUNTER_NONCE);
        if (!ensure(s, iv.data != NULL,
                    "no IV/Counter/Nonce in Key Wrapping Data: nobody can unwrap it")) {
            return false;
        }
        size_t body = wrapped.len > 16 ? wrapped.len - 16 : 0;
        if (!is_sealed(s, iv, slice(wrapped, body, wrapped.len - body))) {
            return false;
        }
        could = local_open(s, EVP_aes_256_gcm(), kek, iv, NO_BYTES, slice(wrapped, 0, body),
                           slice(wrapped, body, wrapped.len - body), out);
        ERR_clear_error();
        return could || fail_wrong(s, "OpenSSL cannot open the wrapped key with the IV of Key "
                                      "Wrapping Data");
    }
    if (!ensure(s, wrapped.len > 28, "the wrapped key is too short")) {
        return false;
    }
    could = local_open(s, EVP_aes_256_gcm(), kek, slice(wrapped, 0, 12), NO_BYTES,
                       slice(wrapped, 12, wrapped.len - 28), slice(wrapped, wrapped.len - 16, 16),
                       out);
    ERR_clear_error();
    return could ||
           fail_wrong(s, "OpenSSL cannot open the wrapped key as IV || ciphertext || tag");
}

/* Wraps with OpenSSL, the way the server is expected to unwrap; `iv` receives
 * that of Key Wrapping Data, if it has one. */
static bool scheme_wrap(session *s, wrap_scheme scheme, kmip_bytes kek, kmip_bytes key,
                        kmip_bytes *wrapped, kmip_bytes *iv)
{
    *iv = NO_BYTES;
    if (scheme == SCHEME_KEY_WRAP || scheme == SCHEME_KEY_WRAP_PADDED) {
        return local_ok(s, local_aes_wrap(s, kek, key, scheme == SCHEME_KEY_WRAP_PADDED,
                                          wrapped));
    }
    kmip_bytes made = kit_bytes(s, 80, 12);
    kmip_bytes ciphertext, tag;
    if (!local_ok(s, local_seal(s, EVP_aes_256_gcm(), kek, made, NO_BYTES, key, &ciphertext,
                                &tag))) {
        return false;
    }
    size_t before = scheme == SCHEME_GCM_IV_INSIDE ? made.len : 0;
    uint8_t *all = keep_new(s, before + ciphertext.len + tag.len);
    memcpy(all, made.data, before);
    memcpy(all + before, ciphertext.data, ciphertext.len);
    memcpy(all + before + ciphertext.len, tag.data, tag.len);
    *wrapped = bytes_of(all, before + ciphertext.len + tag.len);
    if (before == 0) {
        *iv = made;
    }
    return true;
}

/* Registers the key encryption key and the key to wrap, both known here. */
static bool wrapping_pair(session *s, wrap_scheme scheme, const char **kek,
                          kmip_bytes *kek_material, const char **key, kmip_bytes *key_material)
{
    /* A server wraps only with Cryptographic Parameters that the wrapping key
     * has as an attribute (KMIP 2.1, 7.18): those of the scheme. */
    crypto_parameters parameters = scheme_parameters(scheme);
    *kek_material = kit_bytes(s, 81, 32);
    *key_material = kit_bytes(s, 82, 32);
    return kit_register_symmetric_with(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, *kek_material,
                                       WRAP_USAGE, &parameters, kek) &&
           kit_register_symmetric(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, *key_material,
                                  CIPHER_USAGE, key);
}

/* A Symmetric Key whose key block holds a wrapped key and says how it was
 * wrapped; kept by the session. `iv.data` is NULL if there is none. */
static const kmip_item *wrapped_key(session *s, const char *kek,
                                    const crypto_parameters *parameters, kmip_bytes wrapped,
                                    kmip_bytes iv)
{
    kmip_item *data = kmip_item_structure(KMIP_TAG_KEY_WRAPPING_DATA);
    kmip_item_add(data,
                  kmip_item_enumeration(KMIP_TAG_WRAPPING_METHOD, KMIP_WRAPPING_METHOD_ENCRYPT));
    kmip_item_add(data,
                  key_information(s, KMIP_TAG_ENCRYPTION_KEY_INFORMATION, kek, parameters));
    if (iv.data != NULL) {
        kmip_item_add(data, kmip_item_bytes(KMIP_TAG_IV_COUNTER_NONCE, iv.data, iv.len));
    }
    kmip_item_add(data, kmip_item_enumeration(KMIP_TAG_ENCODING_OPTION,
                                              KMIP_ENCODING_OPTION_NO_ENCODING));

    kmip_item *block = kmip_item_structure(KMIP_TAG_KEY_BLOCK);
    kmip_item_add(block,
                  kmip_item_enumeration(KMIP_TAG_KEY_FORMAT_TYPE, KMIP_KEY_FORMAT_TYPE_RAW));
    /* The Key Value of a wrapped key is the wrapped bytes themselves. */
    kmip_item_add(block, kmip_item_bytes(KMIP_TAG_KEY_VALUE, wrapped.data, wrapped.len));
    kmip_item_add(block, kmip_item_enumeration(KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                               KMIP_CRYPTOGRAPHIC_ALGORITHM_AES));
    kmip_item_add(block, kmip_item_integer(KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256));
    kmip_item_add(block, data);
    return keep_item(s, make_key(KMIP_TAG_SYMMETRIC_KEY, block));
}

/* Import of a wrapped key the server is to unwrap, and Get of the result:
 * its key bytes must be `key_material`. */
static bool import_unwrapping(session *s, const kmip_item *object, kmip_bytes key_material)
{
    kmip_import_request request = KMIP_IMPORT_REQUEST_INIT;
    request.unique_identifier.text = new_name(s);
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.key_wrap_type = KMIP_KEY_WRAP_TYPE_NOT_WRAPPED;
    request.attributes =
        kit_key_attributes(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 256, CIPHER_USAGE);
    request.object = object;
    kmip_import_response imported = KMIP_IMPORT_RESPONSE_INIT;
    if (!GO(s, "Import", kmip_import, &request, &imported)) {
        return false;
    }
    track(s, imported.unique_identifier.text);
    const kmip_item *got = NULL;
    if (!kit_get(s, imported.unique_identifier.text, &got)) {
        return false;
    }
    kmip_bytes bytes;
    return ensure(s, kit_key_bytes(s, got, &bytes) && same_bytes(bytes, key_material),
                  "Get returned %s", kit_describe(s, got));
}

/* Get with a Key Wrap Type: the object. */
static bool get_as(session *s, const char *step, const char *id, uint32_t key_wrap_type,
                   const kmip_item **object)
{
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.key_wrap_type = key_wrap_type;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    if (!GO(s, step, kmip_get, &request, &got)) {
        return false;
    }
    *object = got.object;
    return true;
}

typedef struct symmetric_wrapping {
    area area;
    const char *row;
    wrap_scheme scheme;
} symmetric_wrapping;

static bool get_wrapped_and_unwrap(session *s, const void *argument)
{
    const symmetric_wrapping *wanted = argument;
    const char *kek = NULL, *key = NULL;
    kmip_bytes kek_material, key_material;
    if (!wrapping_pair(s, wanted->scheme, &kek, &kek_material, &key, &key_material)) {
        return false;
    }
    crypto_parameters parameters = scheme_parameters(wanted->scheme);
    const kmip_item *spec =
        specification(s, kek, &parameters, KMIP_ENCODING_OPTION_NO_ENCODING);
    const kmip_item *object = NULL, *data = NULL;
    kmip_bytes wrapped, unwrapped;
    if (!get_wrapped(s, key, spec, &object, &wrapped, &data)) {
        return false;
    }
    uint32_t method = child_enumeration(data, KMIP_TAG_WRAPPING_METHOD);
    if (!ensure(s, method == KMIP_WRAPPING_METHOD_ENCRYPT, "the Wrapping Method is %s",
                enum_name(s, KMIP_TAG_WRAPPING_METHOD, method)) ||
        !expect_encoding(s, data, KMIP_ENCODING_OPTION_NO_ENCODING) ||
        !scheme_unwrap(s, wanted->scheme, kek_material, wrapped, data, &unwrapped)) {
        return false;
    }
    return ensure(s, same_bytes(unwrapped, key_material),
                  "what OpenSSL unwraps (%zu bytes) is not the key", unwrapped.len);
}

static bool export_wrapped_and_unwrap(session *s, const void *argument)
{
    const symmetric_wrapping *wanted = argument;
    const char *kek = NULL, *key = NULL;
    kmip_bytes kek_material, key_material;
    if (!wrapping_pair(s, wanted->scheme, &kek, &kek_material, &key, &key_material)) {
        return false;
    }
    crypto_parameters parameters = scheme_parameters(wanted->scheme);
    kmip_export_request request = KMIP_EXPORT_REQUEST_INIT;
    request.unique_identifier.text = key;
    request.key_wrapping_specification =
        specification(s, kek, &parameters, KMIP_ENCODING_OPTION_NO_ENCODING);
    exported out;
    const kmip_item *data = NULL;
    kmip_bytes wrapped, unwrapped;
    if (!kit_export(s, &request, &out) || !wrapped_bytes(s, out.object, &wrapped, &data) ||
        !expect_encoding(s, data, KMIP_ENCODING_OPTION_NO_ENCODING) ||
        !scheme_unwrap(s, wanted->scheme, kek_material, wrapped, data, &unwrapped)) {
        return false;
    }
    return ensure(s, same_bytes(unwrapped, key_material), "what OpenSSL unwraps is not the key");
}

static bool register_wrapped(session *s, const void *argument)
{
    const symmetric_wrapping *wanted = argument;
    kmip_bytes kek_material = kit_bytes(s, 83, 32);
    const char *kek = NULL;
    if (!kit_register_symmetric(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, kek_material, WRAP_USAGE,
                                &kek)) {
        return false;
    }
    kmip_bytes key_material = kit_bytes(s, 84, 32);
    kmip_bytes wrapped, iv;
    if (!scheme_wrap(s, wanted->scheme, kek_material, key_material, &wrapped, &iv)) {
        return false;
    }
    crypto_parameters parameters = scheme_parameters(wanted->scheme);
    const kmip_item *object = wrapped_key(s, kek, &parameters, wrapped, iv);
    const char *id = NULL;
    if (!kit_register(s, object,
                      kit_key_attributes(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 256, CIPHER_USAGE),
                      &id)) {
        return false;
    }
    const kmip_item *plain = NULL, *registered = NULL, *data = NULL;
    kmip_bytes bytes;
    if (!get_as(s, "Get (Not Wrapped)", id, KMIP_KEY_WRAP_TYPE_NOT_WRAPPED, &plain) ||
        !ensure(s, kit_key_bytes(s, plain, &bytes) && same_bytes(bytes, key_material),
                "Get (Not Wrapped) returned %s", kit_describe(s, plain)) ||
        !get_as(s, "Get (As Registered)", id, KMIP_KEY_WRAP_TYPE_AS_REGISTERED, &registered) ||
        !wrapped_bytes(s, registered, &bytes, &data)) {
        return false;
    }
    return ensure(s, same_bytes(bytes, wrapped),
                  "Get (As Registered) returned other bytes than the ones registered");
}

static bool import_wrapped(session *s, const void *argument)
{
    const symmetric_wrapping *wanted = argument;
    kmip_bytes kek_material = kit_bytes(s, 85, 32);
    const char *kek = NULL;
    if (!kit_register_symmetric(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, kek_material, WRAP_USAGE,
                                &kek)) {
        return false;
    }
    kmip_bytes key_material = kit_bytes(s, 86, 32);
    kmip_bytes wrapped, iv;
    if (!scheme_wrap(s, wanted->scheme, kek_material, key_material, &wrapped, &iv)) {
        return false;
    }
    crypto_parameters parameters = scheme_parameters(wanted->scheme);
    return import_unwrapping(s, wrapped_key(s, kek, &parameters, wrapped, iv),
                             key_material);
}

/* An Encoding Option of a response as the Rust verifier prints it. */
static const char *encoding_text(session *s, const kmip_item *data)
{
    uint32_t encoding = child_enumeration(data, KMIP_TAG_ENCODING_OPTION);
    switch (encoding) {
    case 0:
        return "None";
    case KMIP_ENCODING_OPTION_NO_ENCODING:
        return "Some(NoEncoding)";
    case KMIP_ENCODING_OPTION_TTLV_ENCODING:
        return "Some(TtlvEncoding)";
    default:
        return keep_format(s, "Some(Unknown(%u))", (unsigned)encoding);
    }
}

/* The unwrapped bytes must be the TTLV encoding of a Key Value with the
 * key. */
static bool expect_ttlv_key_value(session *s, kmip_bytes unwrapped, kmip_bytes key_material)
{
    kmip_item *decoded = NULL;
    kmip_error *error = NULL;
    if (kmip_item_decode(KMIP_ENCODING_TTLV, unwrapped.data, unwrapped.len, NULL, &decoded,
                         &error) !=
        KMIP_STATUS_OK) {
        const char *why = keep_text(s, kmip_error_message(error));
        kmip_error_free(error);
        return fail_wrong(s, "the unwrapped data (%zu bytes) is not TTLV: %s", unwrapped.len,
                          why);
    }
    const kmip_item *item = keep_item(s, decoded);
    if (!ensure(s, kmip_item_tag(item) == KMIP_TAG_KEY_VALUE,
                "the unwrapped TTLV is a %s, expected a Key Value",
                tag_label(s, kmip_item_tag(item)))) {
        return false;
    }
    const kmip_item *material = kmip_item_child(item, KMIP_TAG_KEY_MATERIAL);
    if (material == NULL) {
        return fail_wrong(s, "the Key Value has no Key Material");
    }
    note(s, "the unwrapped data is a TTLV-encoded Key Value");
    if (kmip_item_type(material) == KMIP_ITEM_TYPE_BYTE_STRING) {
        return ensure(s, same_bytes(kmip_item_get_bytes(material), key_material),
                      "the Key Material is not the key");
    }
    const kmip_item *inner = kmip_item_child(material, KMIP_TAG_KEY);
    return ensure(s,
                  kmip_item_type(inner) == KMIP_ITEM_TYPE_BYTE_STRING &&
                      same_bytes(kmip_item_get_bytes(inner), key_material),
                  "the Key Material structure does not hold the key");
}

/* Get wrapped with AES Key Wrap with Padding and this Encoding Option (0:
 * none), unwrapped with OpenSSL. */
static bool get_encoded(session *s, uint32_t encoding, kmip_bytes *key_material,
                        const kmip_item **data, kmip_bytes *unwrapped, bool note_encoding)
{
    const char *kek = NULL, *key = NULL;
    kmip_bytes kek_material;
    if (!wrapping_pair(s, SCHEME_KEY_WRAP_PADDED, &kek, &kek_material, &key, key_material)) {
        return false;
    }
    crypto_parameters parameters = scheme_parameters(SCHEME_KEY_WRAP_PADDED);
    const kmip_item *object = NULL;
    kmip_bytes wrapped;
    if (!get_wrapped(s, key, specification(s, kek, &parameters, encoding), &object, &wrapped,
                     data)) {
        return false;
    }
    if (note_encoding) {
        note(s, "Encoding Option in the response: %s", encoding_text(s, *data));
    }
    return scheme_unwrap(s, SCHEME_KEY_WRAP_PADDED, kek_material, wrapped, *data, unwrapped);
}

static bool ttlv_encoding_asked(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes key_material, unwrapped;
    const kmip_item *data = NULL;
    if (!get_encoded(s, KMIP_ENCODING_OPTION_TTLV_ENCODING, &key_material, &data, &unwrapped,
                     false)) {
        return false;
    }
    return expect_encoding(s, data, KMIP_ENCODING_OPTION_TTLV_ENCODING) &&
           expect_ttlv_key_value(s, unwrapped, key_material);
}

static bool ttlv_encoding_by_default(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes key_material, unwrapped;
    const kmip_item *data = NULL;
    if (!get_encoded(s, 0, &key_material, &data, &unwrapped, true)) {
        return false;
    }
    if (same_bytes(unwrapped, key_material)) {
        if (!expect_encoding(s, data, KMIP_ENCODING_OPTION_NO_ENCODING)) {
            return false;
        }
        note(s, "the server chose No Encoding and said so");
        return true;
    }
    return expect_encoding(s, data, KMIP_ENCODING_OPTION_TTLV_ENCODING) &&
           expect_ttlv_key_value(s, unwrapped, key_material);
}

/* A way of wrapping with an RSA key. */
typedef struct rsa_wrapping {
    area area;
    const char *row;
    const char *variant;
    crypto_parameters parameters;
} rsa_wrapping;

static const rsa_wrapping RSA_WRAPPING[] = {
    {AREA_WRAPPING, "RSA-OAEP", "SHA-256", OAEP(SHA_256)},
    {AREA_WRAPPING, "RSA-OAEP", "SHA-1", OAEP(SHA_1)},
    {AREA_WRAPPING, "RSA PKCS#1 v1.5", "Padding Method PKCS1 v1.5",
     RSA_PADDED(KMIP_PADDING_METHOD_PKCS1_V1_5, 0)},
    {AREA_VENDOR_COSMIAN, "Key wrapping: RSA-AES (CKM_RSA_AES_KEY_WRAP)",
     "Padding Method None, SHA-256",
     RSA_PADDED(KMIP_PADDING_METHOD_NONE, KMIP_HASHING_ALGORITHM_SHA_256)},
};

static bool rsa_get_wrapped(session *s, const void *argument)
{
    const rsa_wrapping *wanted = argument;
    const char *public = NULL, *key = NULL;
    if (!register_rsa_public(s, &wanted->parameters, &public)) {
        return false;
    }
    kmip_bytes key_material = kit_bytes(s, 87, 32);
    if (!kit_register_symmetric(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, key_material, CIPHER_USAGE,
                                &key)) {
        return false;
    }
    const kmip_item *spec =
        specification(s, public, &wanted->parameters, KMIP_ENCODING_OPTION_NO_ENCODING);
    const kmip_item *object = NULL, *data = NULL;
    kmip_bytes wrapped, unwrapped;
    if (!get_wrapped(s, key, spec, &object, &wrapped, &data) ||
        !expect_encoding(s, data, KMIP_ENCODING_OPTION_NO_ENCODING)) {
        return false;
    }
    uint32_t hash = wanted->parameters.hashing_algorithm;
    bool could;
    if (wanted->parameters.padding_method == KMIP_PADDING_METHOD_NONE) {
        /* RSA-OAEP of an AES key, then that key wrapping ours with RFC 5649. */
        if (!ensure(s, wrapped.len > 256, "the wrapped key has only %zu bytes", wrapped.len)) {
            return false;
        }
        kmip_bytes aes;
        could = local_rsa_decrypt(s, local_rsa(), hash, slice(wrapped, 0, 256), &aes);
        ERR_clear_error();
        if (!could) {
            return fail_wrong(s, "OpenSSL cannot decrypt the first 256 bytes with RSA-OAEP");
        }
        could = local_aes_unwrap(s, aes, slice(wrapped, 256, wrapped.len - 256), true,
                                 &unwrapped);
        ERR_clear_error();
        if (!could) {
            return fail_wrong(s, "OpenSSL cannot unwrap the rest with RFC 5649");
        }
    } else {
        could = local_rsa_decrypt(s, local_rsa(), hash, wrapped, &unwrapped);
        ERR_clear_error();
        if (!could) {
            return fail_wrong(s,
                              "OpenSSL cannot decrypt the wrapped key with these parameters");
        }
    }
    return ensure(s, same_bytes(unwrapped, key_material), "what OpenSSL unwraps is not the key");
}

/* A private key wrapped through the library, which asks for the two wrappings
 * and reads nothing: OpenSSL opens them. */
static bool wrapped_for_a_cloud(session *s, const void *argument)
{
    (void)argument;
    const char *private = NULL, *public = NULL;
    kmip_bytes cloud, aes, unwrapped;
    if (!register_rsa(s, &private, &public) ||
        !local_ok(s, local_public_key_to_der(s, local_rsa(), &cloud)) ||
        session_client(s) == NULL) {
        return false;
    }
    kmip_buffer buffer = KMIP_BUFFER_INIT;
    if (!session_settle(s, "Wrap for a cloud",
                        kmip_byok_wrap(s->client, &(kmip_id){.text = private}, KMIP_CLOUD_AWS,
                                       cloud.data, cloud.len, NULL, &buffer, &s->error),
                        NULL)) {
        return false;
    }
    const kmip_bytes wrapped = keep_buffer(s, buffer);
    if (!ensure(s, wrapped.len > 256, "the wrapped key has only %zu bytes", wrapped.len)) {
        return false;
    }
    bool could = local_rsa_decrypt(s, local_rsa(), KMIP_HASHING_ALGORITHM_SHA_256,
                                   slice(wrapped, 0, 256), &aes);
    ERR_clear_error();
    if (!could) {
        return fail_wrong(s, "OpenSSL cannot decrypt the first 256 bytes with RSA-OAEP");
    }
    could = local_aes_unwrap(s, aes, slice(wrapped, 256, wrapped.len - 256), true, &unwrapped);
    ERR_clear_error();
    if (!could) {
        return fail_wrong(s, "OpenSSL cannot unwrap the rest with RFC 5649");
    }
    /* Its bytes may be others: PKCS#8 has more than one way to write a key. */
    EVP_PKEY *key = private_of(s, keep_item(s, make_key_block(KMIP_KEY_FORMAT_TYPE_PKCS_8, unwrapped,
                                                              KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA,
                                                              2048)));
    return key != NULL && ensure(s, EVP_PKEY_eq(key, local_rsa()) == 1,
                                 "what OpenSSL unwraps is not the key");
}

static bool rsa_register_wrapped(session *s, const void *argument)
{
    (void)argument;
    const char *private = NULL, *public = NULL;
    if (!register_rsa(s, &private, &public)) {
        return false;
    }
    kmip_bytes key_material = kit_bytes(s, 88, 32);
    kmip_bytes wrapped;
    if (!local_ok(s, local_rsa_encrypt(s, local_rsa(), KMIP_HASHING_ALGORITHM_SHA_256,
                                       key_material, &wrapped))) {
        return false;
    }
    crypto_parameters parameters = OAEP(SHA_256);
    const kmip_item *object = wrapped_key(s, private, &parameters, wrapped, NO_BYTES);
    const char *id = NULL;
    if (!kit_register(s, object,
                      kit_key_attributes(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 256, CIPHER_USAGE),
                      &id)) {
        return false;
    }
    const kmip_item *plain = NULL;
    kmip_bytes bytes;
    if (!get_as(s, "Get (Not Wrapped)", id, KMIP_KEY_WRAP_TYPE_NOT_WRAPPED, &plain)) {
        return false;
    }
    return ensure(s, kit_key_bytes(s, plain, &bytes) && same_bytes(bytes, key_material),
                  "Get (Not Wrapped) returned %s", kit_describe(s, plain));
}

/* Adds to `parent` a copy of the item `tag` of `source`, if it has one. */
static void copy_child(kmip_item *parent, const kmip_item *source, uint32_t tag)
{
    const kmip_item *child = kmip_item_child(source, tag);
    if (child != NULL) {
        kmip_item_add(parent, kmip_item_clone(child));
    }
}

/* A key pair the server generates to wrap with. */
typedef struct wrapping_pair_row {
    const char *row;
    const char *variant;
    uint32_t algorithm;
    uint32_t curve;
} wrapping_pair_row;

static bool wrap_with_pair(session *s, const void *argument)
{
    const wrapping_pair_row *wanted = argument;
    const char *private = NULL, *public = NULL, *key = NULL;
    if (!kit_key_pair(
            s, wanted->algorithm, 256, wanted->curve,
            KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT | KMIP_CRYPTOGRAPHIC_USAGE_MASK_UNWRAP_KEY,
            KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT | KMIP_CRYPTOGRAPHIC_USAGE_MASK_WRAP_KEY,
            &private, &public)) {
        return false;
    }
    kmip_bytes key_material = kit_bytes(s, 89, 32);
    if (!kit_register_symmetric(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, key_material, CIPHER_USAGE,
                                &key)) {
        return false;
    }
    const kmip_item *spec = specification(s, public, NULL, KMIP_ENCODING_OPTION_NO_ENCODING);
    const kmip_item *object = NULL, *data = NULL;
    kmip_bytes wrapped;
    if (!get_wrapped(s, key, spec, &object, &wrapped, &data) ||
        !expect_encoding(s, data, KMIP_ENCODING_OPTION_NO_ENCODING) ||
        !ensure(s, !same_bytes(wrapped, key_material), "the key came back unwrapped")) {
        return false;
    }
    /* The block as it came, with the private key named as the one that
     * unwraps it. */
    kmip_item *new_data = kmip_item_structure(KMIP_TAG_KEY_WRAPPING_DATA);
    copy_child(new_data, data, KMIP_TAG_WRAPPING_METHOD);
    kmip_item_add(new_data,
                  key_information(s, KMIP_TAG_ENCRYPTION_KEY_INFORMATION, private, NULL));
    copy_child(new_data, data, KMIP_TAG_MAC_SIGNATURE_KEY_INFORMATION);
    copy_child(new_data, data, KMIP_TAG_MAC_SIGNATURE);
    copy_child(new_data, data, KMIP_TAG_IV_COUNTER_NONCE);
    copy_child(new_data, data, KMIP_TAG_ENCODING_OPTION);
    const kmip_item *block = kit_key_block(object);
    kmip_item *new_block = kmip_item_structure(KMIP_TAG_KEY_BLOCK);
    copy_child(new_block, block, KMIP_TAG_KEY_FORMAT_TYPE);
    copy_child(new_block, block, KMIP_TAG_KEY_COMPRESSION_TYPE);
    copy_child(new_block, block, KMIP_TAG_KEY_VALUE);
    copy_child(new_block, block, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM);
    copy_child(new_block, block, KMIP_TAG_CRYPTOGRAPHIC_LENGTH);
    kmip_item_add(new_block, new_data);
    const kmip_item *again = keep_item(s, make_key(KMIP_TAG_SYMMETRIC_KEY, new_block));
    return import_unwrapping(s, again, key_material);
}

static bool get_with_mac(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes mac_material = kit_bytes(s, 90, 32), key_material = kit_bytes(s, 91, 32);
    const char *mac_key = NULL, *key = NULL;
    crypto_parameters parameters = PLAIN(KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA256);
    if (!kit_register_symmetric_with(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA256, mac_material,
                                     MAC_USAGE, &parameters, &mac_key) ||
        !kit_register_symmetric(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, key_material, CIPHER_USAGE,
                                &key)) {
        return false;
    }
    kmip_item *spec = keep_item(s, kmip_item_structure(KMIP_TAG_KEY_WRAPPING_SPECIFICATION));
    kmip_item_add(spec,
                  kmip_item_enumeration(KMIP_TAG_WRAPPING_METHOD, KMIP_WRAPPING_METHOD_MAC_SIGN));
    kmip_item_add(spec, key_information(s, KMIP_TAG_MAC_SIGNATURE_KEY_INFORMATION, mac_key,
                                        &parameters));
    kmip_item_add(spec, kmip_item_enumeration(KMIP_TAG_ENCODING_OPTION,
                                              KMIP_ENCODING_OPTION_NO_ENCODING));
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = key;
    request.key_wrapping_specification = spec;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    if (!GO(s, "Get", kmip_get, &request, &got)) {
        return false;
    }
    const kmip_item *block = kit_key_block(got.object);
    if (block == NULL) {
        return fail_wrong(s, "no key block");
    }
    const kmip_item *data = kmip_item_child(block, KMIP_TAG_KEY_WRAPPING_DATA);
    if (data == NULL) {
        return fail_wrong(s, "the key block has no Key Wrapping Data");
    }
    uint32_t method = child_enumeration(data, KMIP_TAG_WRAPPING_METHOD);
    const char *named =
        child_text(s, kmip_item_child(data, KMIP_TAG_MAC_SIGNATURE_KEY_INFORMATION),
                   KMIP_TAG_UNIQUE_IDENTIFIER);
    if (!ensure(s, method == KMIP_WRAPPING_METHOD_MAC_SIGN, "the Wrapping Method is %s",
                enum_name(s, KMIP_TAG_WRAPPING_METHOD, method)) ||
        !ensure(s, named != NULL && strcmp(named, mac_key) == 0,
                "Key Wrapping Data does not name the MAC key")) {
        return false;
    }
    /* Nothing is encrypted: the key is there, as it is. */
    const kmip_item *value = kmip_item_child(block, KMIP_TAG_KEY_VALUE);
    kmip_bytes found, expected;
    if (kmip_item_type(value) == KMIP_ITEM_TYPE_BYTE_STRING) {
        found = kmip_item_get_bytes(value);
    } else if (!kit_block_bytes(s, block, &found)) {
        return false;
    }
    return ensure(s, same_bytes(found, key_material), "Get returned other key material") &&
           local_ok(s, local_hmac(s, KMIP_HASHING_ALGORITHM_SHA_256, mac_material, key_material,
                                  &expected)) &&
           ensure(s, same_bytes(child_bytes(data, KMIP_TAG_MAC_SIGNATURE), expected),
                  "the MAC/Signature is not the HMAC-SHA256 of the key");
}

static void wrapping(session *s)
{
    static const symmetric_wrapping SYMMETRIC_WRAPPING[] = {
        {AREA_WRAPPING, "AES Key Wrap (RFC 3394)", SCHEME_KEY_WRAP},
        {AREA_WRAPPING, "AES Key Wrap with Padding (RFC 5649)", SCHEME_KEY_WRAP_PADDED},
        {AREA_WRAPPING, "AES-GCM", SCHEME_GCM},
        {AREA_VENDOR_COSMIAN, "Key wrapping: AES-GCM, the IV inside the wrapped key",
         SCHEME_GCM_IV_INSIDE},
    };
    for (size_t i = 0; i < COUNT(SYMMETRIC_WRAPPING); i++) {
        const symmetric_wrapping *wanted = &SYMMETRIC_WRAPPING[i];
        /* [wrapping/aes-get]
         * OpenSSL unwraps with the wrapping key what Get gives, and has the bytes of the key.
         * It makes 6 checks: AES Key Wrap (RFC 3394) | Key Wrapping Data | Key Wrapping
         * Specification | AES Key Wrap with Padding (RFC 5649) | and more.
         * KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in
         * 2.0, 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
         * It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change BlockCipherMode,
         * TagLength):
         *   <Operation type="Enumeration" value="Get"/>
         *   <RequestPayload>
         *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
         *     <KeyWrappingSpecification>
         *       <WrappingMethod type="Enumeration" value="Encrypt"/>
         *       <EncryptionKeyInformation>
         *         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
         *         <CryptographicParameters>
         *           <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
         *           <CryptographicAlgorithm type="Enumeration" value="AES"/>
         *         </CryptographicParameters>
         *       </EncryptionKeyInformation>
         *       <EncodingOption type="Enumeration" value="NoEncoding"/>
         *     </KeyWrappingSpecification>
         *   </RequestPayload> */
        check(s, wanted->area, wanted->row,
              "Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL",
              "Register a wrapping key (with the parameters as its Cryptographic Parameters) "
              "and a key (AES-256); Activate; Get (Key Wrapping "
              "Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with "
              "OpenSSL",
              get_wrapped_and_unwrap, wanted);
        if (wanted->scheme == SCHEME_KEY_WRAP) {
            also(s, AREA_BASE_OBJECT, "Key Wrapping Data");
            also(s, AREA_BASE_OBJECT, "Key Wrapping Specification");
        }
        /* [wrapping/aes-export]
         * OpenSSL unwraps with the wrapping key what Export gives, and has the bytes of the key.
         * It makes 4 checks: AES Key Wrap (RFC 3394) | AES Key Wrap with Padding (RFC 5649) |
         * AES-GCM | Key wrapping: AES-GCM, the IV inside the wrapped key.
         * KMIP: Export (6.1.18 in 2.0 and 2.1, 6.1.24 in 3.0); Key Wrapping Specification (7.14 in
         * 2.0, 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
         * It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change BlockCipherMode,
         * TagLength):
         *   <Operation type="Enumeration" value="Export"/>
         *   <RequestPayload>
         *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
         *     <KeyWrappingSpecification>
         *       <WrappingMethod type="Enumeration" value="Encrypt"/>
         *       <EncryptionKeyInformation>
         *         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
         *         <CryptographicParameters>
         *           <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
         *           <CryptographicAlgorithm type="Enumeration" value="AES"/>
         *         </CryptographicParameters>
         *       </EncryptionKeyInformation>
         *       <EncodingOption type="Enumeration" value="NoEncoding"/>
         *     </KeyWrappingSpecification>
         *   </RequestPayload> */
        check(s, wanted->area, wanted->row,
              "Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL",
              "Register a wrapping key (with the parameters as its Cryptographic Parameters) "
              "and a key (AES-256); Activate; Export (Key Wrapping "
              "Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with "
              "OpenSSL",
              export_wrapped_and_unwrap, wanted);
        /* [wrapping/aes-register]
         * The server unwraps a key that OpenSSL wrapped: Get gives its bytes if it is asked for it
         * not wrapped, and the wrapped ones if it is asked for it as it was registered.
         * It makes 4 checks: AES Key Wrap (RFC 3394) | AES Key Wrap with Padding (RFC 5649) |
         * AES-GCM | Key wrapping: AES-GCM, the IV inside the wrapped key.
         * KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Wrapping Data (3.3);
         * Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0).
         * It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change BlockCipherMode,
         * IVCounterNonce, KeyValue, TagLength):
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
         *         <KeyValue type="ByteString" value="(40 bytes)"/>
         *         <CryptographicAlgorithm type="Enumeration" value="AES"/>
         *         <CryptographicLength type="Integer" value="256"/>
         *         <KeyWrappingData>
         *           <WrappingMethod type="Enumeration" value="Encrypt"/>
         *           <EncryptionKeyInformation>
         *             <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
         *             <CryptographicParameters>
         *               <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
         *               <CryptographicAlgorithm type="Enumeration" value="AES"/>
         *             </CryptographicParameters>
         *           </EncryptionKeyInformation>
         *           <EncodingOption type="Enumeration" value="NoEncoding"/>
         *         </KeyWrappingData>
         *       </KeyBlock>
         *     </SymmetricKey>
         *   </RequestPayload> */
        check(s, wanted->area, wanted->row,
              "Register a key wrapped with OpenSSL; Get it unwrapped and as registered",
              "Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the "
              "wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No "
              "Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered)",
              register_wrapped, wanted);
        /* [wrapping/aes-import]
         * Import takes a key that OpenSSL wrapped, and keeps it not wrapped: Get gives its bytes.
         * It makes 4 checks: AES Key Wrap (RFC 3394) | AES Key Wrap with Padding (RFC 5649) |
         * AES-GCM | Key wrapping: AES-GCM, the IV inside the wrapped key.
         * KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Key Wrapping Data (3.3).
         * It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change BlockCipherMode,
         * IVCounterNonce, KeyValue, TagLength):
         *   <Operation type="Enumeration" value="Import"/>
         *   <RequestPayload>
         *     <UniqueIdentifier type="TextString" value="$NAME_0"/>
         *     <ObjectType type="Enumeration" value="SymmetricKey"/>
         *     <KeyWrapType type="Enumeration" value="NotWrapped"/>
         *     <Attributes>
         *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
         *       <CryptographicLength type="Integer" value="256"/>
         *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
         *     </Attributes>
         *     <SymmetricKey>
         *       <KeyBlock>
         *         <KeyFormatType type="Enumeration" value="Raw"/>
         *         <KeyValue type="ByteString" value="(40 bytes)"/>
         *         <CryptographicAlgorithm type="Enumeration" value="AES"/>
         *         <CryptographicLength type="Integer" value="256"/>
         *         <KeyWrappingData>
         *           <WrappingMethod type="Enumeration" value="Encrypt"/>
         *           <EncryptionKeyInformation>
         *             <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
         *             <CryptographicParameters>
         *               <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
         *               <CryptographicAlgorithm type="Enumeration" value="AES"/>
         *             </CryptographicParameters>
         *           </EncryptionKeyInformation>
         *           <EncodingOption type="Enumeration" value="NoEncoding"/>
         *         </KeyWrappingData>
         *       </KeyBlock>
         *     </SymmetricKey>
         *   </RequestPayload> */
        check(s, wanted->area, wanted->row,
              "Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)",
              "Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not "
              "Wrapped; the wrapped key block); Get",
              import_wrapped, wanted);
    }

    /* [wrapping/encoding-option-ttlv-encoding/get-wrapped-encoding-option-ttlv]
     * What is wrapped is the whole Key Value, in TTLV: OpenSSL unwraps it, and it can be read and
     * has the bytes of the key.
     * KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0,
     * 7.18 in 2.1, 7.19 in 3.0); Encoding Option Enumeration (11.18 in 2.0 and 2.1, 11.19 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <KeyWrappingSpecification>
     *       <WrappingMethod type="Enumeration" value="Encrypt"/>
     *       <EncryptionKeyInformation>
     *         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
     *         <CryptographicParameters>
     *           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
     *           <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *         </CryptographicParameters>
     *       </EncryptionKeyInformation>
     *       <EncodingOption type="Enumeration" value="TTLVEncoding"/>
     *     </KeyWrappingSpecification>
     *   </RequestPayload> */
    check(s, AREA_WRAPPING, "Encoding Option: TTLV Encoding",
          "Get wrapped, Encoding Option TTLV Encoding",
          "Register a wrapping key (with the parameters as its Cryptographic Parameters) "
          "and a key; Activate; Get (Key Wrapping Specification: "
          "Encrypt, AES Key Wrap with Padding, TTLV Encoding); unwrap with OpenSSL; decode the "
          "TTLV",
          ttlv_encoding_asked, NULL);
    /* [wrapping/encoding-option-ttlv-encoding/get-wrapped-with-no-encoding-option]
     * With no Encoding Option it is TTLV Encoding, as KMIP says: what is wrapped is the whole Key
     * Value.
     * KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0,
     * 7.18 in 2.1, 7.19 in 3.0); Encoding Option Enumeration (11.18 in 2.0 and 2.1, 11.19 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <KeyWrappingSpecification>
     *       <WrappingMethod type="Enumeration" value="Encrypt"/>
     *       <EncryptionKeyInformation>
     *         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
     *         <CryptographicParameters>
     *           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
     *           <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *         </CryptographicParameters>
     *       </EncryptionKeyInformation>
     *     </KeyWrappingSpecification>
     *   </RequestPayload> */
    check(s, AREA_WRAPPING, "Encoding Option: TTLV Encoding",
          "Get wrapped with no Encoding Option (the standard's default is TTLV Encoding)",
          "Register a wrapping key (with the parameters as its Cryptographic Parameters) "
          "and a key; Activate; Get (Key Wrapping Specification: "
          "Encrypt, AES Key Wrap with Padding, no Encoding Option); unwrap with OpenSSL; decode "
          "the TTLV",
          ttlv_encoding_by_default, NULL);

    for (size_t i = 0; i < COUNT(RSA_WRAPPING); i++) {
        char *variant =
            format_text("Get wrapped (%s); unwrap with OpenSSL", RSA_WRAPPING[i].variant);
        /* [wrapping/rsa-get]
         * OpenSSL decrypts with the private key what Get gives wrapped with the public one, and has
         * the bytes of the key.
         * It makes 4 checks: RSA-OAEP: Get wrapped (SHA-256); unwrap with OpenSSL | RSA-OAEP: Get
         * wrapped (SHA-1); unwrap with OpenSSL | RSA PKCS#1 v1.5: Get wrapped (Padding Method PKCS1
         * v1.5); unwrap with OpenSSL | Key wrapping: RSA-AES (CKM_RSA_AES_KEY_WRAP): Get wrapped
         * (Padding Method None, SHA-256); unwrap with OpenSSL.
         * KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in
         * 2.0, 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
         * It sends, in KMIP 2.1, for RSA-OAEP: Get wrapped (SHA-256); unwrap with OpenSSL (in the
         * others change HashingAlgorithm, MaskGenerator, MaskGeneratorHashingAlgorithm,
         * PaddingMethod):
         *   <Operation type="Enumeration" value="Get"/>
         *   <RequestPayload>
         *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
         *     <KeyWrappingSpecification>
         *       <WrappingMethod type="Enumeration" value="Encrypt"/>
         *       <EncryptionKeyInformation>
         *         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
         *         <CryptographicParameters>
         *           <PaddingMethod type="Enumeration" value="OAEP"/>
         *           <HashingAlgorithm type="Enumeration" value="SHA_256"/>
         *           <CryptographicAlgorithm type="Enumeration" value="RSA"/>
         *           <MaskGenerator type="Enumeration" value="MGF1"/>
         *           <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
         *         </CryptographicParameters>
         *       </EncryptionKeyInformation>
         *       <EncodingOption type="Enumeration" value="NoEncoding"/>
         *     </KeyWrappingSpecification>
         *   </RequestPayload> */
        check(s, RSA_WRAPPING[i].area, RSA_WRAPPING[i].row, variant,
              "Register an RSA-2048 public key made here (with the parameters as its Cryptographic Parameters) "
              "and an AES-256 key; Activate; Get (Key "
              "Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); "
              "unwrap with OpenSSL",
              rsa_get_wrapped, &RSA_WRAPPING[i]);
        free(variant);
    }
    /* [wrapping/wrapped-for-a-cloud-rsa-oaep-then-rfc]
     * A private key goes out as the clouds take it: wrapped by a new AES key, and that one by an
     * RSA key. OpenSSL opens both, and has the key.
     * KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0,
     * 7.18 in 2.1, 7.19 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <KeyFormatType type="Enumeration" value="PKCS_8"/>
     *     <KeyWrappingSpecification>
     *       <WrappingMethod type="Enumeration" value="Encrypt"/>
     *       <EncryptionKeyInformation>
     *         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
     *         <CryptographicParameters>
     *           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
     *           <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *         </CryptographicParameters>
     *       </EncryptionKeyInformation>
     *       <EncodingOption type="Enumeration" value="NoEncoding"/>
     *     </KeyWrappingSpecification>
     *   </RequestPayload> */
    check(s, AREA_WRAPPING, "Wrapped for a cloud (RSA-OAEP, then RFC 5649)",
          "a private key, PKCS#8; unwrap with OpenSSL",
          "Register an RSA-2048 pair made here; Activate; Register a public key; Create an AES-256 "
          "key; Get it wrapped (RSA-OAEP, SHA-256); Get the private key wrapped by it (PKCS#8, AES "
          "Key Wrap with Padding); unwrap both with OpenSSL",
          wrapped_for_a_cloud, NULL);
    /* [wrapping/rsa-oaep]
     * The server unwraps with its private key what OpenSSL wrapped with the public one: Get gives
     * the bytes of the key.
     * KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Wrapping Data (3.3).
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
     *         <KeyValue type="ByteString" value="(bytes)"/>
     *         <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *         <CryptographicLength type="Integer" value="256"/>
     *         <KeyWrappingData>
     *           <WrappingMethod type="Enumeration" value="Encrypt"/>
     *           <EncryptionKeyInformation>
     *             <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *             <CryptographicParameters>
     *               <PaddingMethod type="Enumeration" value="OAEP"/>
     *               <HashingAlgorithm type="Enumeration" value="SHA_256"/>
     *               <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *               <MaskGenerator type="Enumeration" value="MGF1"/>
     *               <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
     *             </CryptographicParameters>
     *           </EncryptionKeyInformation>
     *           <EncodingOption type="Enumeration" value="NoEncoding"/>
     *         </KeyWrappingData>
     *       </KeyBlock>
     *     </SymmetricKey>
     *   </RequestPayload> */
    check(s, AREA_WRAPPING, "RSA-OAEP",
          "Register a key wrapped with OpenSSL (SHA-256); Get it unwrapped",
          "Register an RSA-2048 pair made here; wrap a key with OpenSSL (RSA-OAEP, SHA-256); "
          "Register (the wrapped bytes; Key Wrapping Data naming the private key); Get (Key Wrap "
          "Type Not Wrapped)",
          rsa_register_wrapped, NULL);

    static const wrapping_pair_row PAIRS[] = {
        {"ECIES (NIST curves)", "P-256", KMIP_CRYPTOGRAPHIC_ALGORITHM_EC,
         KMIP_RECOMMENDED_CURVE_P_256},
        {"Salsa sealed box (X25519)", "X25519", KMIP_CRYPTOGRAPHIC_ALGORITHM_ECDH,
         KMIP_RECOMMENDED_CURVE_CURVE25519},
    };
    for (size_t i = 0; i < COUNT(PAIRS); i++) {
        char *variant = format_text(
            "Get wrapped with a %s public key; Import it back with the private key",
            PAIRS[i].variant);
        /* [vendor-cosmian/wrapped-with-a-public-key]
         * Cosmian KMS wraps a key with a public key of a curve, with a scheme that KMIP does not
         * have, and unwraps it with the private one: the key is the same.
         * It makes 2 checks: ECIES (NIST curves): Get wrapped with a P-256 public key; Import it
         * back with the private key | Salsa sealed box (X25519): Get wrapped with a X25519 public
         * key; Import it back with the private key.
         * KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Import (6.1.24 in 2.0, 6.1.25 in 2.1,
         * 6.1.31 in 3.0); Key Wrapping Specification (7.14 in 2.0, 7.18 in 2.1, 7.19 in 3.0).
         * It sends, in KMIP 2.1, for ECIES (NIST curves): Get wrapped with a P-256 public key;
         * Import it back with the private key:
         *   <Operation type="Enumeration" value="Get"/>
         *   <RequestPayload>
         *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
         *     <KeyWrappingSpecification>
         *       <WrappingMethod type="Enumeration" value="Encrypt"/>
         *       <EncryptionKeyInformation>
         *         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
         *       </EncryptionKeyInformation>
         *       <EncodingOption type="Enumeration" value="NoEncoding"/>
         *     </KeyWrappingSpecification>
         *   </RequestPayload> */
        check(s, AREA_VENDOR_COSMIAN, PAIRS[i].row, variant,
              "Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping "
              "Specification: Encrypt, the public key, No Encoding); Import (Key Wrap Type Not "
              "Wrapped; the wrapped block naming the private key); Get",
              wrap_with_pair, &PAIRS[i]);
        free(variant);
    }

    /* [wrapping/wrapping-method-mac-sign]
     * Get gives the key with a MAC over it, which is the one that OpenSSL computes.
     * KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0,
     * 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <KeyWrappingSpecification>
     *       <WrappingMethod type="Enumeration" value="MACSign"/>
     *       <MACSignatureKeyInformation>
     *         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
     *         <CryptographicParameters>
     *           <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
     *         </CryptographicParameters>
     *       </MACSignatureKeyInformation>
     *       <EncodingOption type="Enumeration" value="NoEncoding"/>
     *     </KeyWrappingSpecification>
     *   </RequestPayload> */
    check(s, AREA_WRAPPING, "Wrapping Method: MAC/sign", "Get with a MAC over the key",
          "Register an HMAC-SHA256 key (with the parameters as its Cryptographic Parameters) "
          "and an AES-256 key; Activate; Get (Key Wrapping "
          "Specification: MAC/sign, MAC/Signature Key Information, No Encoding); compare the key "
          "and the MAC with OpenSSL",
          get_with_mac, NULL);
}

void checks_algorithms(session *s)
{
    key_generation(s);
    key_pairs(s);
    symmetric_encryption(s);
    asymmetric_encryption(s);
    signatures(s);
    macs(s);
    hashes(s);
    derivations(s);
    wrapping(s);
}
