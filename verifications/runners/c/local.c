/*
 * Cryptography done on this side with OpenSSL: see local.h.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/kdf.h>
#include <openssl/objects.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509v3.h>

#include "local.h"

bool local_ok(session *s, bool worked)
{
    if (!worked) {
        char reason[256] = "no error was recorded";
        unsigned long code = ERR_get_error();
        if (code != 0) {
            ERR_error_string_n(code, reason, sizeof reason);
        }
        fail_wrong(s, "the local OpenSSL computation failed: %s", reason);
    }
    ERR_clear_error();
    return worked;
}

const char *local_reason(session *s)
{
    char reason[256] = "no error was recorded";
    unsigned long code = ERR_peek_last_error();
    if (code != 0) {
        ERR_error_string_n(code, reason, sizeof reason);
    }
    ERR_clear_error();
    return keep_text(s, reason);
}

/* Copies `length` bytes of `data` into bytes the session keeps. */
static kmip_bytes kept_copy(session *s, const unsigned char *data, size_t length)
{
    return keep_bytes(s, data, length);
}

const EVP_MD *local_digest(uint32_t hashing_algorithm)
{
    const char *name;
    switch (hashing_algorithm) {
    case KMIP_HASHING_ALGORITHM_MD5:
        name = "MD5";
        break;
    case KMIP_HASHING_ALGORITHM_SHA_1:
        name = "SHA1";
        break;
    case KMIP_HASHING_ALGORITHM_SHA_224:
        name = "SHA224";
        break;
    case KMIP_HASHING_ALGORITHM_SHA_256:
        name = "SHA256";
        break;
    case KMIP_HASHING_ALGORITHM_SHA_384:
        name = "SHA384";
        break;
    case KMIP_HASHING_ALGORITHM_SHA_512:
        name = "SHA512";
        break;
    case KMIP_HASHING_ALGORITHM_SHA_512_224:
        name = "SHA512-224";
        break;
    case KMIP_HASHING_ALGORITHM_SHA_512_256:
        name = "SHA512-256";
        break;
    case KMIP_HASHING_ALGORITHM_SHA3_224:
        name = "SHA3-224";
        break;
    case KMIP_HASHING_ALGORITHM_SHA3_256:
        name = "SHA3-256";
        break;
    case KMIP_HASHING_ALGORITHM_SHA3_384:
        name = "SHA3-384";
        break;
    case KMIP_HASHING_ALGORITHM_SHA3_512:
        name = "SHA3-512";
        break;
    case KMIP_HASHING_ALGORITHM_RIPEMD_160:
        name = "RIPEMD160";
        break;
    default:
        return NULL;
    }
    return EVP_get_digestbyname(name);
}

bool local_hashed(session *s, uint32_t hashing_algorithm, kmip_bytes data, kmip_bytes *out)
{
    const EVP_MD *md = local_digest(hashing_algorithm);
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;
    if (md == NULL || EVP_Digest(data.data, data.len, digest, &length, md, NULL) != 1) {
        ERR_clear_error();
        return false;
    }
    *out = kept_copy(s, digest, length);
    return true;
}

bool local_random(session *s, size_t length, kmip_bytes *out)
{
    unsigned char bytes[64];
    if (length > sizeof bytes || RAND_bytes(bytes, (int)length) != 1) {
        return false;
    }
    *out = kept_copy(s, bytes, length);
    return true;
}

/* A MAC of `data` with the algorithm `name` ("HMAC", "CMAC") and the digest
 * or cipher `detail` names. */
static bool mac(session *s, const char *name, const char *detail_key, const char *detail,
                kmip_bytes key, kmip_bytes data, kmip_bytes *out)
{
    bool done = false;
    EVP_MAC *algorithm = EVP_MAC_fetch(NULL, name, NULL);
    EVP_MAC_CTX *ctx = algorithm != NULL ? EVP_MAC_CTX_new(algorithm) : NULL;
    char detail_copy[64];
    snprintf(detail_copy, sizeof detail_copy, "%s", detail);
    OSSL_PARAM parameters[] = {
        OSSL_PARAM_construct_utf8_string(detail_key, detail_copy, 0),
        OSSL_PARAM_construct_end(),
    };
    unsigned char result[EVP_MAX_MD_SIZE];
    size_t length = 0;
    if (ctx != NULL && EVP_MAC_init(ctx, key.data, key.len, parameters) == 1 &&
        EVP_MAC_update(ctx, data.data, data.len) == 1 &&
        EVP_MAC_final(ctx, result, &length, sizeof result) == 1) {
        *out = kept_copy(s, result, length);
        done = true;
    }
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(algorithm);
    return done;
}

bool local_hmac(session *s, uint32_t hashing_algorithm, kmip_bytes key, kmip_bytes data,
                kmip_bytes *out)
{
    const EVP_MD *md = local_digest(hashing_algorithm);
    bool done = md != NULL &&
                mac(s, "HMAC", OSSL_MAC_PARAM_DIGEST, EVP_MD_get0_name(md), key, data, out);
    if (!done) {
        ERR_clear_error();
    }
    return done;
}

bool local_cmac(session *s, kmip_bytes key, kmip_bytes data, kmip_bytes *out)
{
    const char *cipher =
        key.len == 16 ? "AES-128-CBC" : key.len == 24 ? "AES-192-CBC" : "AES-256-CBC";
    return mac(s, "CMAC", OSSL_MAC_PARAM_CIPHER, cipher, key, data, out);
}

bool local_crypt(session *s, const EVP_CIPHER *cipher, bool encrypt, kmip_bytes key,
                 kmip_bytes iv, kmip_bytes data, bool padding, kmip_bytes *out)
{
    bool done = false;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char *buffer = allocate(data.len + EVP_MAX_BLOCK_LENGTH + 16);
    int written = 0, more = 0;
    if (ctx != NULL && cipher != NULL && (size_t)EVP_CIPHER_get_key_length(cipher) == key.len &&
        EVP_CipherInit_ex(ctx, cipher, NULL, key.data, iv.data, encrypt ? 1 : 0) == 1 &&
        EVP_CIPHER_CTX_set_padding(ctx, padding ? 1 : 0) == 1 &&
        EVP_CipherUpdate(ctx, buffer, &written, data.data, (int)data.len) == 1 &&
        EVP_CipherFinal_ex(ctx, buffer + written, &more) == 1) {
        *out = kept_copy(s, buffer, (size_t)(written + more));
        done = true;
    }
    EVP_CIPHER_CTX_free(ctx);
    free(buffer);
    return done;
}

bool local_open(session *s, const EVP_CIPHER *cipher, kmip_bytes key, kmip_bytes iv,
                kmip_bytes aad, kmip_bytes ciphertext, kmip_bytes tag, kmip_bytes *out)
{
    bool done = false;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char *buffer = allocate(ciphertext.len + EVP_MAX_BLOCK_LENGTH);
    int written = 0, more = 0, ignored = 0;
    /* The tag is copied because OpenSSL wants it writable. */
    unsigned char tag_copy[64];
    if (ctx != NULL && cipher != NULL && tag.len <= sizeof tag_copy) {
        if (tag.len > 0) {
            memcpy(tag_copy, tag.data, tag.len);
        }
        /* CCM has rules of its own in OpenSSL: the tag goes in before the
         * key, the length of the text is announced before the associated
         * data, and the one update both decrypts and verifies (there is no
         * final step). */
        bool ccm = EVP_CIPHER_get_mode(cipher) == EVP_CIPH_CCM_MODE;
        done = EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL) == 1 &&
               EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, (int)iv.len, NULL) == 1 &&
               (!ccm ||
                EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, (int)tag.len, tag_copy) == 1) &&
               EVP_DecryptInit_ex(ctx, NULL, NULL, key.data, iv.data) == 1 &&
               (ccm ||
                EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, (int)tag.len, tag_copy) == 1) &&
               (!ccm ||
                EVP_DecryptUpdate(ctx, NULL, &ignored, NULL, (int)ciphertext.len) == 1) &&
               (aad.len == 0 ||
                EVP_DecryptUpdate(ctx, NULL, &ignored, aad.data, (int)aad.len) == 1) &&
               EVP_DecryptUpdate(ctx, buffer, &written, ciphertext.data, (int)ciphertext.len) ==
                   1 &&
               (ccm || EVP_DecryptFinal_ex(ctx, buffer + written, &more) == 1);
    }
    if (done) {
        *out = kept_copy(s, buffer, (size_t)(written + more));
    }
    EVP_CIPHER_CTX_free(ctx);
    free(buffer);
    return done;
}

bool local_seal(session *s, const EVP_CIPHER *cipher, kmip_bytes key, kmip_bytes iv,
                kmip_bytes aad, kmip_bytes plaintext, kmip_bytes *ciphertext, kmip_bytes *tag)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char *buffer = allocate(plaintext.len + EVP_MAX_BLOCK_LENGTH);
    unsigned char tag_bytes[16];
    int written = 0, more = 0, ignored = 0;
    /* CCM wants the length of the tag before the key and the length of the
     * text before the associated data; the other modes want neither. */
    bool ccm = cipher != NULL && EVP_CIPHER_get_mode(cipher) == EVP_CIPH_CCM_MODE;
    bool done =
        ctx != NULL && cipher != NULL && EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, (int)iv.len, NULL) == 1 &&
        (!ccm ||
         EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, (int)sizeof tag_bytes, NULL) == 1) &&
        EVP_EncryptInit_ex(ctx, NULL, NULL, key.data, iv.data) == 1 &&
        (!ccm || EVP_EncryptUpdate(ctx, NULL, &ignored, NULL, (int)plaintext.len) == 1) &&
        (aad.len == 0 || EVP_EncryptUpdate(ctx, NULL, &ignored, aad.data, (int)aad.len) == 1) &&
        EVP_EncryptUpdate(ctx, buffer, &written, plaintext.data, (int)plaintext.len) == 1 &&
        EVP_EncryptFinal_ex(ctx, buffer + written, &more) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, (int)sizeof tag_bytes, tag_bytes) == 1;
    if (done) {
        *ciphertext = kept_copy(s, buffer, (size_t)(written + more));
        *tag = kept_copy(s, tag_bytes, sizeof tag_bytes);
    }
    EVP_CIPHER_CTX_free(ctx);
    free(buffer);
    return done;
}

const EVP_CIPHER *local_aes_gcm(kmip_bytes key)
{
    return key.len == 16 ? EVP_aes_128_gcm() : key.len == 24 ? EVP_aes_192_gcm()
                                                              : EVP_aes_256_gcm();
}

static const EVP_CIPHER *aes_key_wrap(kmip_bytes kek, bool padded)
{
    if (padded) {
        return kek.len == 16   ? EVP_aes_128_wrap_pad()
               : kek.len == 24 ? EVP_aes_192_wrap_pad()
                               : EVP_aes_256_wrap_pad();
    }
    return kek.len == 16 ? EVP_aes_128_wrap() : kek.len == 24 ? EVP_aes_192_wrap()
                                                               : EVP_aes_256_wrap();
}

static bool key_wrap(session *s, bool wrap, kmip_bytes kek, kmip_bytes input, bool padded,
                     kmip_bytes *out)
{
    bool done = false;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char *buffer = allocate(input.len + 32);
    int written = 0, more = 0;
    if (ctx != NULL) {
        /* OpenSSL refuses these modes unless it is told they are wanted. */
        EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
        if (EVP_CipherInit_ex(ctx, aes_key_wrap(kek, padded), NULL, kek.data, NULL,
                              wrap ? 1 : 0) == 1 &&
            EVP_CipherUpdate(ctx, buffer, &written, input.data, (int)input.len) == 1 &&
            EVP_CipherFinal_ex(ctx, buffer + written, &more) == 1) {
            *out = kept_copy(s, buffer, (size_t)(written + more));
            done = true;
        }
    }
    EVP_CIPHER_CTX_free(ctx);
    free(buffer);
    return done;
}

bool local_aes_unwrap(session *s, kmip_bytes kek, kmip_bytes wrapped, bool padded,
                      kmip_bytes *out)
{
    return key_wrap(s, false, kek, wrapped, padded, out);
}

bool local_aes_wrap(session *s, kmip_bytes kek, kmip_bytes key, bool padded, kmip_bytes *out)
{
    return key_wrap(s, true, kek, key, padded, out);
}

bool local_pbkdf2(session *s, uint32_t hashing_algorithm, kmip_bytes password, kmip_bytes salt,
                  int iterations, size_t length, kmip_bytes *out)
{
    const EVP_MD *md = local_digest(hashing_algorithm);
    unsigned char *derived = keep_new(s, length);
    if (md == NULL || PKCS5_PBKDF2_HMAC((const char *)password.data, (int)password.len, salt.data,
                                        (int)salt.len, iterations, md, (int)length,
                                        derived) != 1) {
        ERR_clear_error();
        return false;
    }
    out->data = derived;
    out->len = length;
    return true;
}

bool local_hkdf(session *s, uint32_t hashing_algorithm, kmip_bytes key, kmip_bytes salt,
                kmip_bytes info, size_t length, kmip_bytes *out)
{
    const EVP_MD *md;
    switch (hashing_algorithm) {
    case KMIP_HASHING_ALGORITHM_SHA_1:
        md = EVP_sha1();
        break;
    case KMIP_HASHING_ALGORITHM_SHA_384:
        md = EVP_sha384();
        break;
    case KMIP_HASHING_ALGORITHM_SHA_512:
        md = EVP_sha512();
        break;
    default:
        md = EVP_sha256();
        break;
    }
    unsigned char *derived = keep_new(s, length);
    size_t derived_length = length;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    bool done = ctx != NULL && EVP_PKEY_derive_init(ctx) == 1 &&
                EVP_PKEY_CTX_set_hkdf_md(ctx, md) == 1 &&
                EVP_PKEY_CTX_set1_hkdf_key(ctx, key.data, (int)key.len) == 1 &&
                (salt.len == 0 || EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt.data, (int)salt.len) == 1) &&
                (info.len == 0 || EVP_PKEY_CTX_add1_hkdf_info(ctx, info.data, (int)info.len) == 1) &&
                EVP_PKEY_derive(ctx, derived, &derived_length) == 1;
    EVP_PKEY_CTX_free(ctx);
    out->data = derived;
    out->len = derived_length;
    return done;
}

/* ---- Keys made once for the whole run -------------------------------------- */

static EVP_PKEY *run_keys[8];
static size_t run_key_count = 0;

static void free_run_keys(void)
{
    for (size_t i = 0; i < run_key_count; i++) {
        EVP_PKEY_free(run_keys[i]);
    }
    run_key_count = 0;
}

/* Remembers a key made for the whole run, to free it when the program ends.
 * A key that could not be made ends the program: this OpenSSL cannot do
 * what the verification needs. */
static EVP_PKEY *for_the_run(EVP_PKEY *key, const char *what)
{
    if (key == NULL) {
        fprintf(stderr, "kmipkit-verify-c: OpenSSL cannot make %s\n", what);
        exit(1);
    }
    if (run_key_count == 0) {
        atexit(free_run_keys);
    }
    run_keys[run_key_count++] = key;
    return key;
}

EVP_PKEY *local_rsa(void)
{
    static EVP_PKEY *key = NULL;
    if (key == NULL) {
        key = for_the_run(EVP_RSA_gen(2048), "an RSA key");
    }
    return key;
}

EVP_PKEY *local_rsa_of_a_cloud(void)
{
    static EVP_PKEY *key = NULL;
    if (key == NULL) {
        key = for_the_run(EVP_RSA_gen(3072), "an RSA key");
    }
    return key;
}

EVP_PKEY *local_ec(int curve)
{
    static EVP_PKEY *p256 = NULL, *p384 = NULL, *p521 = NULL, *k256 = NULL;
    EVP_PKEY **cell = curve == NID_X9_62_prime256v1 ? &p256
                      : curve == NID_secp384r1      ? &p384
                      : curve == NID_secp521r1      ? &p521
                                                    : &k256;
    if (*cell == NULL) {
        *cell = for_the_run(EVP_EC_gen(OBJ_nid2sn(curve)), "an EC key");
    }
    return *cell;
}

EVP_PKEY *local_dsa(void)
{
    static EVP_PKEY *key = NULL;
    if (key == NULL) {
        EVP_PKEY *parameters = NULL, *made = NULL;
        EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "DSA", NULL);
        if (ctx != NULL && EVP_PKEY_paramgen_init(ctx) == 1 &&
            EVP_PKEY_CTX_set_dsa_paramgen_bits(ctx, 2048) == 1) {
            EVP_PKEY_paramgen(ctx, &parameters);
        }
        EVP_PKEY_CTX_free(ctx);
        ctx = parameters != NULL ? EVP_PKEY_CTX_new_from_pkey(NULL, parameters, NULL) : NULL;
        if (ctx != NULL && EVP_PKEY_keygen_init(ctx) == 1) {
            EVP_PKEY_keygen(ctx, &made);
        }
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(parameters);
        key = for_the_run(made, "a DSA key");
    }
    return key;
}

static void free_key(void *key)
{
    EVP_PKEY_free(key);
}

EVP_PKEY *local_keep_key(session *s, EVP_PKEY *key)
{
    if (key != NULL) {
        keep_other(s, key, free_key);
    }
    return key;
}

bool local_ec_point(session *s, EVP_PKEY *key, kmip_bytes *out)
{
    unsigned char *point = NULL;
    size_t length = EVP_PKEY_get1_encoded_public_key(key, &point);
    if (length == 0) {
        return false;
    }
    *out = kept_copy(s, point, length);
    OPENSSL_free(point);
    return true;
}

EVP_PKEY *local_ec_public(session *s, int curve, kmip_bytes point)
{
    EVP_PKEY *key = NULL;
    char group[64];
    snprintf(group, sizeof group, "%s", OBJ_nid2sn(curve));
    OSSL_PARAM parameters[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)(uintptr_t)point.data,
                                          point.len),
        OSSL_PARAM_construct_end(),
    };
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) != 1 ||
        EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, parameters) != 1) {
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return local_keep_key(s, key);
}

EVP_PKEY *local_rsa_public(session *s, kmip_bytes modulus, kmip_bytes exponent)
{
    EVP_PKEY *key = NULL;
    BIGNUM *n = BN_bin2bn(modulus.data, (int)modulus.len, NULL);
    BIGNUM *e = BN_bin2bn(exponent.data, (int)exponent.len, NULL);
    OSSL_PARAM_BLD *builder = OSSL_PARAM_BLD_new();
    OSSL_PARAM *parameters = NULL;
    if (n != NULL && e != NULL && builder != NULL &&
        OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_N, n) == 1 &&
        OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_E, e) == 1) {
        parameters = OSSL_PARAM_BLD_to_param(builder);
    }
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    if (parameters == NULL || ctx == NULL || EVP_PKEY_fromdata_init(ctx) != 1 ||
        EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, parameters) != 1) {
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(parameters);
    OSSL_PARAM_BLD_free(builder);
    BN_free(n);
    BN_free(e);
    return local_keep_key(s, key);
}

/* A key of `type` ("RSA", "EC") from the parameters in `builder`; NULL if
 * OpenSSL does not take them. */
static EVP_PKEY *key_from(const char *type, OSSL_PARAM_BLD *builder)
{
    EVP_PKEY *key = NULL;
    OSSL_PARAM *parameters = OSSL_PARAM_BLD_to_param(builder);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, type, NULL);
    if (parameters == NULL || ctx == NULL || EVP_PKEY_fromdata_init(ctx) != 1 ||
        EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_KEYPAIR, parameters) != 1) {
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(parameters);
    return key;
}

EVP_PKEY *local_rsa_private(session *s, const kmip_bytes numbers[LOCAL_RSA_NUMBERS])
{
    static const char *const names[LOCAL_RSA_NUMBERS] = {
        OSSL_PKEY_PARAM_RSA_N,         OSSL_PKEY_PARAM_RSA_E,
        OSSL_PKEY_PARAM_RSA_D,         OSSL_PKEY_PARAM_RSA_FACTOR1,
        OSSL_PKEY_PARAM_RSA_FACTOR2,   OSSL_PKEY_PARAM_RSA_EXPONENT1,
        OSSL_PKEY_PARAM_RSA_EXPONENT2, OSSL_PKEY_PARAM_RSA_COEFFICIENT1,
    };
    /* Without the CRT values OpenSSL can still hold the key. */
    size_t given = LOCAL_RSA_NUMBERS;
    for (size_t i = 0; i < LOCAL_RSA_NUMBERS; i++) {
        if (numbers[i].data == NULL) {
            given = 3;
        }
    }
    BIGNUM *held[LOCAL_RSA_NUMBERS] = {NULL};
    OSSL_PARAM_BLD *builder = OSSL_PARAM_BLD_new();
    bool pushed = builder != NULL;
    for (size_t i = 0; pushed && i < given; i++) {
        held[i] = BN_bin2bn(numbers[i].data, (int)numbers[i].len, NULL);
        pushed = held[i] != NULL && OSSL_PARAM_BLD_push_BN(builder, names[i], held[i]) == 1;
    }
    EVP_PKEY *key = pushed ? key_from("RSA", builder) : NULL;
    OSSL_PARAM_BLD_free(builder);
    for (size_t i = 0; i < given; i++) {
        BN_clear_free(held[i]);
    }
    return local_keep_key(s, key);
}

EVP_PKEY *local_ec_private(session *s, int nid, kmip_bytes d)
{
    EVP_PKEY *key = NULL;
    EC_GROUP *group = EC_GROUP_new_by_curve_name(nid);
    BIGNUM *secret = BN_bin2bn(d.data, (int)d.len, NULL);
    EC_POINT *point = group != NULL ? EC_POINT_new(group) : NULL;
    unsigned char encoded[1 + 2 * 66]; /* an uncompressed point of P-521 fits */
    size_t length = 0;
    if (secret != NULL && point != NULL &&
        EC_POINT_mul(group, point, secret, NULL, NULL, NULL) == 1) {
        length = EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED, encoded,
                                    sizeof encoded, NULL);
    }
    OSSL_PARAM_BLD *builder = OSSL_PARAM_BLD_new();
    if (length > 0 && builder != NULL &&
        OSSL_PARAM_BLD_push_utf8_string(builder, OSSL_PKEY_PARAM_GROUP_NAME, OBJ_nid2sn(nid),
                                        0) == 1 &&
        OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_PRIV_KEY, secret) == 1 &&
        OSSL_PARAM_BLD_push_octet_string(builder, OSSL_PKEY_PARAM_PUB_KEY, encoded, length) ==
            1) {
        key = key_from("EC", builder);
    }
    OSSL_PARAM_BLD_free(builder);
    EC_POINT_free(point);
    BN_clear_free(secret);
    EC_GROUP_free(group);
    return local_keep_key(s, key);
}

EVP_PKEY *local_dh(session *s)
{
    EVP_PKEY *key = NULL;
    char group[] = "dh_2048_256";
    OSSL_PARAM parameters[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
        OSSL_PARAM_construct_end(),
    };
    /* "DHX" is the kind of key that keeps the Q of its group. */
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "DHX", NULL);
    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) != 1 ||
        EVP_PKEY_CTX_set_params(ctx, parameters) != 1 || EVP_PKEY_keygen(ctx, &key) != 1) {
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return local_keep_key(s, key);
}

EVP_PKEY *local_public_key_from_der(session *s, kmip_bytes der)
{
    const unsigned char *cursor = der.data;
    return local_keep_key(s, d2i_PUBKEY(NULL, &cursor, (long)der.len));
}

EVP_PKEY *local_private_key_from_der(session *s, uint32_t key_format_type, kmip_bytes der)
{
    const unsigned char *cursor = der.data;
    if (key_format_type != KMIP_KEY_FORMAT_TYPE_PKCS_1 &&
        key_format_type != KMIP_KEY_FORMAT_TYPE_PKCS_8 &&
        key_format_type != KMIP_KEY_FORMAT_TYPE_ECPRIVATEKEY) {
        return local_keep_key(s, d2i_AutoPrivateKey(NULL, &cursor, (long)der.len));
    }
    PKCS8_PRIV_KEY_INFO *info = d2i_PKCS8_PRIV_KEY_INFO(NULL, &cursor, (long)der.len);
    EVP_PKEY *key = NULL;
    if (key_format_type == KMIP_KEY_FORMAT_TYPE_PKCS_8) {
        key = info != NULL ? EVP_PKCS82PKEY(info) : NULL;
    } else if (info == NULL) {
        /* d2i_PrivateKey() takes a PKCS#8 structure too, which this is not. */
        ERR_clear_error();
        cursor = der.data;
        key = d2i_PrivateKey(
            key_format_type == KMIP_KEY_FORMAT_TYPE_PKCS_1 ? EVP_PKEY_RSA : EVP_PKEY_EC, NULL,
            &cursor, (long)der.len);
    }
    PKCS8_PRIV_KEY_INFO_free(info);
    return local_keep_key(s, key);
}

bool local_private_key_works(session *s, EVP_PKEY *key, bool *works)
{
    ERR_clear_error();
    int type = EVP_PKEY_get_base_id(key);
    BIGNUM *prime = NULL;
    bool has_primes = type == EVP_PKEY_RSA &&
                      EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_FACTOR1, &prime) == 1;
    BN_clear_free(prime);
    if (type == EVP_PKEY_EC || has_primes) {
        EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
        *works = ctx != NULL && EVP_PKEY_check(ctx) == 1;
        EVP_PKEY_CTX_free(ctx);
        /* As Rust: for RSA the reason OpenSSL gives is the failure. */
        bool told = *works || type == EVP_PKEY_EC || ERR_peek_error() == 0;
        if (told) {
            ERR_clear_error();
        }
        return told;
    }
    if (type != EVP_PKEY_RSA) {
        return false;
    }
    ERR_clear_error();
    /* Without the primes there is nothing to check the numbers with. */
    kmip_bytes data = {(const uint8_t *)"signed with the key returned", 28};
    kmip_bytes signature, public_der;
    if (!local_sign(s, key, KMIP_HASHING_ALGORITHM_SHA_256, LOCAL_RSA_PKCS1, data, &signature) ||
        !local_public_key_to_der(s, key, &public_der)) {
        return false;
    }
    EVP_PKEY *public_key = local_public_key_from_der(s, public_der);
    return public_key != NULL &&
           local_verify(s, public_key, KMIP_HASHING_ALGORITHM_SHA_256, LOCAL_RSA_PKCS1, data,
                        signature, works);
}

bool local_public_key_to_der(session *s, EVP_PKEY *key, kmip_bytes *out)
{
    unsigned char *der = NULL;
    int length = i2d_PUBKEY(key, &der);
    if (length <= 0) {
        return false;
    }
    *out = kept_copy(s, der, (size_t)length);
    OPENSSL_free(der);
    return true;
}

bool local_private_key_to_pkcs8(session *s, EVP_PKEY *key, kmip_bytes *out)
{
    unsigned char *der = NULL;
    PKCS8_PRIV_KEY_INFO *info = EVP_PKEY2PKCS8(key);
    int length = info != NULL ? i2d_PKCS8_PRIV_KEY_INFO(info, &der) : 0;
    PKCS8_PRIV_KEY_INFO_free(info);
    if (length <= 0) {
        return false;
    }
    *out = kept_copy(s, der, (size_t)length);
    OPENSSL_clear_free(der, (size_t)length);
    return true;
}

bool local_private_key_to_der(session *s, EVP_PKEY *key, kmip_bytes *out)
{
    unsigned char *der = NULL;
    int length = i2d_PrivateKey(key, &der);
    if (length <= 0) {
        return false;
    }
    *out = keep_bytes(s, der, (size_t)length);
    OPENSSL_free(der);
    return true;
}

bool local_public_key_to_pkcs1(session *s, EVP_PKEY *key, kmip_bytes *out)
{
    unsigned char *der = NULL;
    int length = i2d_PublicKey(key, &der);
    if (length <= 0) {
        return false;
    }
    *out = keep_bytes(s, der, (size_t)length);
    OPENSSL_free(der);
    return true;
}

bool local_key_number(session *s, EVP_PKEY *key, const char *parameter, kmip_bytes *out)
{
    BIGNUM *number = NULL;
    if (EVP_PKEY_get_bn_param(key, parameter, &number) != 1) {
        return false;
    }
    size_t length = (size_t)BN_num_bytes(number);
    unsigned char *bytes = keep_new(s, length);
    BN_bn2bin(number, bytes);
    BN_clear_free(number);
    out->data = bytes;
    out->len = length;
    return true;
}

kmip_bytes local_signed_number(session *s, kmip_bytes number)
{
    if (number.len == 0 || (number.data[0] & 0x80) == 0) {
        return number;
    }
    uint8_t *bytes = keep_new(s, number.len + 1);
    memcpy(bytes + 1, number.data, number.len);
    return (kmip_bytes){bytes, number.len + 1};
}

int local_curve(EVP_PKEY *key)
{
    char name[80];
    size_t length = 0;
    int curve = NID_undef;
    if (EVP_PKEY_get_base_id(key) == EVP_PKEY_EC &&
        EVP_PKEY_get_utf8_string_param(key, OSSL_PKEY_PARAM_GROUP_NAME, name, sizeof name,
                                       &length) == 1) {
        curve = OBJ_txt2nid(name);
    }
    ERR_clear_error();
    return curve;
}

/* ---- Signatures and RSA encryption ----------------------------------------- */

/* Sets the padding of an RSA signature; `salt_length` is what PSS uses. */
static bool set_scheme(EVP_PKEY_CTX *ctx, local_rsa_scheme scheme, int salt_length)
{
    switch (scheme) {
    case LOCAL_RSA_PKCS1:
        return EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) == 1;
    case LOCAL_RSA_PSS:
    case LOCAL_RSA_PSS_SHA1_MASK:
        return EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PSS_PADDING) == 1 &&
               EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx, salt_length) == 1 &&
               (scheme == LOCAL_RSA_PSS ||
                EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha1()) == 1);
    default:
        return true;
    }
}

bool local_verify(session *s, EVP_PKEY *key, uint32_t hashing_algorithm, local_rsa_scheme scheme,
                  kmip_bytes data, kmip_bytes signature, bool *valid)
{
    (void)s;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX *key_ctx = NULL;
    const EVP_MD *md = hashing_algorithm != 0 ? local_digest(hashing_algorithm) : NULL;
    /* Any salt length is accepted: the server chooses it. */
    bool ready = ctx != NULL && key != NULL &&
                 EVP_DigestVerifyInit(ctx, &key_ctx, md, NULL, key) == 1 &&
                 set_scheme(key_ctx, scheme, RSA_PSS_SALTLEN_AUTO);
    if (ready) {
        int result = EVP_DigestVerify(ctx, signature.data, signature.len, data.data, data.len);
        *valid = result == 1;
        /* A signature that does not verify is an answer, not a failure. */
        ERR_clear_error();
    }
    EVP_MD_CTX_free(ctx);
    return ready;
}

bool local_verify_any(session *s, EVP_PKEY *key, uint32_t hash, local_rsa_scheme scheme,
                      kmip_bytes data, kmip_bytes signature, bool *valid)
{
    *valid = false;
    bool good = false;
    if (local_verify(s, key, hash, scheme, data, signature, &good) && good) {
        *valid = true;
        return true;
    }
    ERR_clear_error();
    /* Each number has the bytes of the order of the curve. */
    if (EVP_PKEY_get_base_id(key) == EVP_PKEY_EC &&
        signature.len == 2 * (((size_t)EVP_PKEY_get_bits(key) + 7) / 8)) {
        size_t half = signature.len / 2;
        BIGNUM *r = BN_bin2bn(signature.data, (int)half, NULL);
        BIGNUM *t = BN_bin2bn(signature.data + half, (int)half, NULL);
        ECDSA_SIG *numbers = ECDSA_SIG_new();
        unsigned char *der = NULL;
        int der_length = -1;
        if (r != NULL && t != NULL && numbers != NULL && ECDSA_SIG_set0(numbers, r, t) == 1) {
            /* The structure owns the numbers now. */
            r = NULL;
            t = NULL;
            der_length = i2d_ECDSA_SIG(numbers, &der);
        }
        BN_free(r);
        BN_free(t);
        ECDSA_SIG_free(numbers);
        if (!local_ok(s, der_length > 0)) {
            OPENSSL_free(der);
            return false;
        }
        kmip_bytes structure = keep_bytes(s, der, (size_t)der_length);
        OPENSSL_free(der);
        if (local_verify(s, key, hash, scheme, data, structure, &good) && good) {
            note(s, "the ECDSA signature is r || s, not the DER structure");
            *valid = true;
            return true;
        }
        ERR_clear_error();
    }
    return true;
}

bool local_sign(session *s, EVP_PKEY *key, uint32_t hashing_algorithm, local_rsa_scheme scheme,
                kmip_bytes data, kmip_bytes *out)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX *key_ctx = NULL;
    const EVP_MD *md = hashing_algorithm != 0 ? local_digest(hashing_algorithm) : NULL;
    size_t length = 0;
    unsigned char *signature = NULL;
    bool done = ctx != NULL && key != NULL &&
                EVP_DigestSignInit(ctx, &key_ctx, md, NULL, key) == 1 &&
                set_scheme(key_ctx, scheme, RSA_PSS_SALTLEN_DIGEST) &&
                EVP_DigestSign(ctx, NULL, &length, data.data, data.len) == 1;
    if (done) {
        signature = allocate(length);
        done = EVP_DigestSign(ctx, signature, &length, data.data, data.len) == 1;
    }
    if (done) {
        *out = kept_copy(s, signature, length);
    }
    free(signature);
    EVP_MD_CTX_free(ctx);
    return done;
}

static bool rsa_crypt(session *s, bool encrypt, EVP_PKEY *key, uint32_t hashing_algorithm,
                      uint32_t mask, kmip_bytes data, kmip_bytes *out)
{
    const EVP_MD *md = hashing_algorithm != 0 ? local_digest(hashing_algorithm) : NULL;
    EVP_PKEY_CTX *ctx = key != NULL ? EVP_PKEY_CTX_new(key, NULL) : NULL;
    bool done = ctx != NULL &&
                (encrypt ? EVP_PKEY_encrypt_init(ctx) : EVP_PKEY_decrypt_init(ctx)) == 1;
    if (done && md != NULL) {
        done = EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) == 1 &&
               EVP_PKEY_CTX_set_rsa_oaep_md(ctx, md) == 1 &&
               EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, local_digest(mask)) == 1;
    } else if (done) {
        done = EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) == 1;
    }
    size_t length = 0;
    unsigned char *result = NULL;
    if (done) {
        done = (encrypt ? EVP_PKEY_encrypt(ctx, NULL, &length, data.data, data.len)
                        : EVP_PKEY_decrypt(ctx, NULL, &length, data.data, data.len)) == 1;
    }
    if (done) {
        result = allocate(length);
        done = (encrypt ? EVP_PKEY_encrypt(ctx, result, &length, data.data, data.len)
                        : EVP_PKEY_decrypt(ctx, result, &length, data.data, data.len)) == 1;
    }
    if (done) {
        *out = kept_copy(s, result, length);
    }
    free(result);
    EVP_PKEY_CTX_free(ctx);
    return done;
}

bool local_rsa_encrypt(session *s, EVP_PKEY *key, uint32_t hashing_algorithm, kmip_bytes data,
                       kmip_bytes *out)
{
    return rsa_crypt(s, true, key, hashing_algorithm, hashing_algorithm, data, out);
}

bool local_rsa_decrypt(session *s, EVP_PKEY *key, uint32_t hashing_algorithm, kmip_bytes data,
                       kmip_bytes *out)
{
    return rsa_crypt(s, false, key, hashing_algorithm, hashing_algorithm, data, out);
}

bool local_rsa_encrypt_masked(session *s, EVP_PKEY *key, uint32_t hashing_algorithm, uint32_t mask,
                              kmip_bytes data, kmip_bytes *out)
{
    return rsa_crypt(s, true, key, hashing_algorithm, mask, data, out);
}

bool local_rsa_decrypt_masked(session *s, EVP_PKEY *key, uint32_t hashing_algorithm, uint32_t mask,
                              kmip_bytes data, kmip_bytes *out)
{
    return rsa_crypt(s, false, key, hashing_algorithm, mask, data, out);
}

/* ---- Certificates ------------------------------------------------------------ */

static bool add_entry(X509_NAME *name, const char *field, const char *value)
{
    return X509_NAME_add_entry_by_txt(name, field, MBSTRING_UTF8, (const unsigned char *)value,
                                      -1, -1, 0) == 1;
}

/* C=ES, O=KMIPKit interoperability, CN=<common name>. */
static X509_NAME *subject(const char *common_name)
{
    X509_NAME *name = X509_NAME_new();
    if (name != NULL && add_entry(name, "C", "ES") &&
        add_entry(name, "O", "KMIPKit interoperability") && add_entry(name, "CN", common_name)) {
        return name;
    }
    X509_NAME_free(name);
    return NULL;
}

/* A self-signed certificate for `key`, valid for 30 days from now. */
static X509 *self_signed(EVP_PKEY *key, const char *common_name)
{
    X509 *certificate = X509_new();
    X509_NAME *name = subject(common_name);
    bool done = certificate != NULL && name != NULL && X509_set_version(certificate, 2) == 1 &&
                ASN1_INTEGER_set(X509_get_serialNumber(certificate), 0x12345678) == 1 &&
                X509_set_subject_name(certificate, name) == 1 &&
                X509_set_issuer_name(certificate, name) == 1 &&
                X509_set_pubkey(certificate, key) == 1 &&
                X509_gmtime_adj(X509_getm_notBefore(certificate), 0) != NULL &&
                X509_gmtime_adj(X509_getm_notAfter(certificate), 30L * 24 * 3600) != NULL &&
                X509_sign(certificate, key, EVP_sha256()) > 0;
    X509_NAME_free(name);
    if (!done) {
        X509_free(certificate);
        return NULL;
    }
    return certificate;
}

bool local_certificate(session *s, EVP_PKEY *key, const char *common_name, kmip_bytes *out)
{
    X509 *certificate = self_signed(key, common_name);
    unsigned char *der = NULL;
    int length = certificate != NULL ? i2d_X509(certificate, &der) : 0;
    X509_free(certificate);
    if (length <= 0) {
        return false;
    }
    *out = kept_copy(s, der, (size_t)length);
    OPENSSL_free(der);
    return true;
}

bool local_certificate_request(session *s, EVP_PKEY *key, const char *common_name,
                               kmip_bytes *out)
{
    X509_REQ *request = X509_REQ_new();
    X509_NAME *name = subject(common_name);
    unsigned char *der = NULL;
    int length = 0;
    if (request != NULL && name != NULL && X509_REQ_set_version(request, 0) == 1 &&
        X509_REQ_set_subject_name(request, name) == 1 && X509_REQ_set_pubkey(request, key) == 1 &&
        X509_REQ_sign(request, key, EVP_sha256()) > 0) {
        length = i2d_X509_REQ(request, &der);
    }
    X509_NAME_free(name);
    X509_REQ_free(request);
    if (length <= 0) {
        return false;
    }
    *out = kept_copy(s, der, (size_t)length);
    OPENSSL_free(der);
    return true;
}

bool local_request_to_sign(session *s, EVP_PKEY *public_key, const char *common_name,
                           kmip_bytes *request, kmip_bytes *to_sign)
{
    X509_REQ *made = X509_REQ_new();
    X509_NAME *name = subject(common_name);
    unsigned char *whole = NULL, *part = NULL;
    int whole_length = 0, part_length = 0;
    /* OpenSSL writes a request with a key of its own, whose signature is left out. */
    if (made != NULL && name != NULL && X509_REQ_set_version(made, 0) == 1 &&
        X509_REQ_set_subject_name(made, name) == 1 && X509_REQ_set_pubkey(made, public_key) == 1 &&
        X509_REQ_sign(made, local_ec(NID_X9_62_prime256v1), EVP_sha256()) > 0) {
        whole_length = i2d_X509_REQ(made, &whole);
        part_length = i2d_re_X509_REQ_tbs(made, &part);
    }
    X509_NAME_free(name);
    X509_REQ_free(made);
    bool worked = whole_length > 0 && part_length > 0;
    if (worked) {
        *request = kept_copy(s, whole, (size_t)whole_length);
        *to_sign = kept_copy(s, part, (size_t)part_length);
    }
    OPENSSL_free(whole);
    OPENSSL_free(part);
    return worked;
}

bool local_request_signed(session *s, kmip_bytes request, kmip_bytes signature,
                          EVP_PKEY *public_key, bool *valid)
{
    (void)s;
    const unsigned char *cursor = request.data;
    X509_REQ *made = d2i_X509_REQ(NULL, &cursor, (long)request.len);
    ASN1_BIT_STRING *bits = ASN1_BIT_STRING_new();
    int verified = -1;
    if (made != NULL && bits != NULL &&
        ASN1_STRING_set(bits, signature.data, (int)signature.len) == 1) {
        X509_REQ_set0_signature(made, bits); /* it takes the signature */
        bits = NULL;
        verified = X509_REQ_verify(made, public_key);
    }
    ASN1_BIT_STRING_free(bits);
    X509_REQ_free(made);
    *valid = verified == 1;
    return verified >= 0;
}

bool local_pkcs12(session *s, EVP_PKEY *key, const char *password, kmip_bytes *out)
{
    X509 *certificate = self_signed(key, "kmipkit-interop-pkcs12");
    PKCS12 *archive = certificate != NULL ? PKCS12_create(password, "kmipkit-interop", key,
                                                          certificate, NULL, 0, 0, 0, 0, 0)
                                          : NULL;
    unsigned char *der = NULL;
    int length = archive != NULL ? i2d_PKCS12(archive, &der) : 0;
    PKCS12_free(archive);
    X509_free(certificate);
    if (length <= 0) {
        return false;
    }
    *out = kept_copy(s, der, (size_t)length);
    OPENSSL_free(der);
    return true;
}

bool local_pkcs12_certificate(session *s, kmip_bytes archive, const char *password,
                              kmip_bytes *out)
{
    const unsigned char *cursor = archive.data;
    PKCS12 *opened = d2i_PKCS12(NULL, &cursor, (long)archive.len);
    EVP_PKEY *key = NULL;
    X509 *certificate = NULL;
    unsigned char *der = NULL;
    int length = 0;
    if (opened != NULL && PKCS12_parse(opened, password, &key, &certificate, NULL) == 1) {
        length = i2d_X509(certificate, &der);
    }
    PKCS12_free(opened);
    EVP_PKEY_free(key);
    X509_free(certificate);
    if (length <= 0) {
        return false;
    }
    *out = kept_copy(s, der, (size_t)length);
    OPENSSL_free(der);
    return true;
}

static void free_certificate(void *certificate)
{
    X509_free(certificate);
}

X509 *local_x509_from_der(session *s, kmip_bytes der)
{
    const unsigned char *cursor = der.data;
    X509 *certificate = d2i_X509(NULL, &cursor, (long)der.len);
    if (certificate != NULL) {
        keep_other(s, certificate, free_certificate);
    }
    return certificate;
}

static const char *print_name(session *s, X509_NAME *name);

const char *local_subject(session *s, X509 *certificate)
{
    return print_name(s, X509_get_subject_name(certificate));
}

const char *local_issuer(session *s, X509 *certificate)
{
    return print_name(s, X509_get_issuer_name(certificate));
}

bool local_subject_has(X509 *certificate, int nid, const char *expected)
{
    X509_NAME *subject = X509_get_subject_name(certificate);
    int at = X509_NAME_get_index_by_NID(subject, nid, -1);
    if (at < 0 || X509_NAME_get_index_by_NID(subject, nid, at) >= 0) {
        return false;
    }
    const ASN1_STRING *value = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(subject, at));
    size_t length = strlen(expected);
    return (size_t)ASN1_STRING_length(value) == length &&
           memcmp(ASN1_STRING_get0_data(value), expected, length) == 0;
}

bool local_same_public_key(X509 *certificate, EVP_PKEY *key)
{
    EVP_PKEY *of_certificate = X509_get0_pubkey(certificate);
    bool same = of_certificate != NULL && EVP_PKEY_eq(of_certificate, key) == 1;
    ERR_clear_error();
    return same;
}

bool local_issued_by(X509 *certificate, X509 *authority)
{
    EVP_PKEY *key = X509_get0_pubkey(authority);
    return key != NULL && X509_verify(certificate, key) == 1;
}

/* What was written in memory, kept by the session; frees `memory`. */
static bool kept_text(session *s, BIO *memory, bool written, kmip_bytes *out)
{
    char *data = NULL;
    long length = written ? BIO_get_mem_data(memory, &data) : 0;
    if (length > 0) {
        *out = kept_copy(s, (const unsigned char *)data, (size_t)length);
    }
    BIO_free(memory);
    return length > 0;
}

static bool private_pem(session *s, EVP_PKEY *key, kmip_bytes *out)
{
    BIO *memory = BIO_new(BIO_s_mem());
    return kept_text(s, memory,
                     memory != NULL &&
                         PEM_write_bio_PKCS8PrivateKey(memory, key, NULL, NULL, 0, NULL, NULL) == 1,
                     out);
}

static bool add_extension(X509 *certificate, int nid, const char *value)
{
    X509V3_CTX context;
    X509V3_set_ctx(&context, certificate, certificate, NULL, NULL, 0);
    X509_EXTENSION *extension = X509V3_EXT_conf_nid(NULL, &context, nid, value);
    bool added = extension != NULL && X509_add_ext(certificate, extension, -1) == 1;
    X509_EXTENSION_free(extension);
    return added;
}

bool local_of_this_machine(session *s, kmip_bytes *certificate, kmip_bytes *key)
{
    EVP_PKEY *own = local_ec(NID_X9_62_prime256v1);
    X509 *made = X509_new();
    X509_NAME *name = subject("127.0.0.1");
    bool done = made != NULL && name != NULL && X509_set_version(made, 2) == 1 &&
                ASN1_INTEGER_set(X509_get_serialNumber(made), 1) == 1 &&
                X509_set_subject_name(made, name) == 1 && X509_set_issuer_name(made, name) == 1 &&
                X509_set_pubkey(made, own) == 1 &&
                X509_gmtime_adj(X509_getm_notBefore(made), 0) != NULL &&
                X509_gmtime_adj(X509_getm_notAfter(made), 24L * 3600) != NULL &&
                add_extension(made, NID_basic_constraints, "critical,CA:TRUE") &&
                add_extension(made, NID_subject_alt_name, "IP:127.0.0.1") &&
                X509_sign(made, own, EVP_sha256()) > 0;
    X509_NAME_free(name);
    BIO *memory = BIO_new(BIO_s_mem());
    done = kept_text(s, memory, done && memory != NULL && PEM_write_bio_X509(memory, made) == 1,
                     certificate) &&
           private_pem(s, own, key);
    X509_free(made);
    return done;
}

bool local_certificate_for(session *s, EVP_PKEY *public_key, const char *host, kmip_bytes *out)
{
    X509 *made = X509_new();
    X509_NAME *name = subject("kmipkit-interop authority");
    unsigned char *der = NULL;
    int length = 0;
    if (made != NULL && name != NULL && X509_set_version(made, 2) == 1 &&
        X509_set_issuer_name(made, name) == 1 && X509_set_pubkey(made, public_key) == 1 &&
        X509_gmtime_adj(X509_getm_notBefore(made), 0) != NULL &&
        X509_gmtime_adj(X509_getm_notAfter(made), 24L * 3600) != NULL &&
        add_extension(made, NID_subject_alt_name, keep_format(s, "DNS:%s", host)) &&
        X509_sign(made, local_ec(NID_X9_62_prime256v1), EVP_sha256()) > 0) {
        length = i2d_X509(made, &der);
    }
    X509_NAME_free(name);
    X509_free(made);
    if (length <= 0) {
        return false;
    }
    *out = kept_copy(s, der, (size_t)length);
    OPENSSL_free(der);
    return true;
}

bool local_ed25519_pem(session *s, kmip_bytes *private_key, kmip_bytes *public_key)
{
    EVP_PKEY *pair = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    BIO *memory = BIO_new(BIO_s_mem());
    bool done = kept_text(s, memory,
                          pair != NULL && memory != NULL && PEM_write_bio_PUBKEY(memory, pair) == 1,
                          public_key) &&
                private_pem(s, pair, private_key);
    EVP_PKEY_free(pair);
    return done;
}

static const char *print_name(session *s, X509_NAME *name)
{
    text printed = {0};
    text_add(&printed, "[");
    for (int i = 0; i < X509_NAME_entry_count(name); i++) {
        X509_NAME_ENTRY *entry = X509_NAME_get_entry(name, i);
        const char *field = OBJ_nid2ln(OBJ_obj2nid(X509_NAME_ENTRY_get_object(entry)));
        unsigned char *value = NULL;
        int length = ASN1_STRING_to_UTF8(&value, X509_NAME_ENTRY_get_data(entry));
        text_addf(&printed, "%s%s = \"%.*s\"", i > 0 ? ", " : "", field != NULL ? field : "?",
                  length > 0 ? length : 0, value != NULL ? (const char *)value : "");
        OPENSSL_free(value);
    }
    text_add(&printed, "]");
    return keep_memory(s, printed.data);
}
