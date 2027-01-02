/*
 * Cryptography done on this side with OpenSSL: see local.h. The bodies are
 * those of verifications/runners/c/local.c, with the results given to the caller
 * instead of to a session.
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
#include <openssl/pkcs12.h>
#include <openssl/rsa.h>

#include "local.h"

void lc_free(lc_bytes *bytes)
{
    if (bytes->data != NULL) {
        OPENSSL_cleanse(bytes->data, bytes->len);
        free(bytes->data);
    }
    bytes->data = NULL;
    bytes->len = 0;
}

void lc_error(char *reason, size_t size)
{
    snprintf(reason, size, "%s", "no error was recorded");
    unsigned long code = ERR_get_error();
    if (code != 0) {
        ERR_error_string_n(code, reason, size);
    }
    ERR_clear_error();
}

void lc_clear_error(void)
{
    ERR_clear_error();
}

/* A copy of `length` bytes into `out`; 0 if there is no memory. */
static int copy_out(lc_bytes *out, const unsigned char *data, size_t length)
{
    out->data = malloc(length > 0 ? length : 1);
    out->len = length;
    if (out->data == NULL) {
        return 0;
    }
    if (length > 0) {
        memcpy(out->data, data, length);
    }
    return 1;
}

const EVP_MD *lc_digest(const char *name)
{
    return EVP_get_digestbyname(name);
}

const EVP_CIPHER *lc_cipher(const char *name)
{
    return EVP_get_cipherbyname(name);
}

int lc_hashed(const EVP_MD *md, const uint8_t *data, size_t len, lc_bytes *out)
{
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;
    if (md == NULL || EVP_Digest(data, len, digest, &length, md, NULL) != 1) {
        ERR_clear_error();
        return 0;
    }
    return copy_out(out, digest, length);
}

/* A MAC of `data` with the algorithm `name` ("HMAC", "CMAC") and the digest
 * or cipher `detail` names. */
static int mac(const char *name, const char *detail_key, const char *detail, const uint8_t *key,
               size_t key_len, const uint8_t *data, size_t len, lc_bytes *out)
{
    int done = 0;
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
    if (ctx != NULL && EVP_MAC_init(ctx, key, key_len, parameters) == 1 &&
        EVP_MAC_update(ctx, data, len) == 1 &&
        EVP_MAC_final(ctx, result, &length, sizeof result) == 1) {
        done = copy_out(out, result, length);
    }
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(algorithm);
    return done;
}

int lc_hmac(const EVP_MD *md, const uint8_t *key, size_t key_len, const uint8_t *data,
            size_t len, lc_bytes *out)
{
    int done = md != NULL &&
               mac("HMAC", OSSL_MAC_PARAM_DIGEST, EVP_MD_get0_name(md), key, key_len, data, len, out);
    if (!done) {
        ERR_clear_error();
    }
    return done;
}

int lc_cmac(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len, lc_bytes *out)
{
    const char *cipher =
        key_len == 16 ? "AES-128-CBC" : key_len == 24 ? "AES-192-CBC" : "AES-256-CBC";
    return mac("CMAC", OSSL_MAC_PARAM_CIPHER, cipher, key, key_len, data, len, out);
}

int lc_crypt(const EVP_CIPHER *cipher, int encrypt, const uint8_t *key, size_t key_len,
             const uint8_t *iv, const uint8_t *data, size_t len, int padding, lc_bytes *out)
{
    int done = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char *buffer = malloc(len + EVP_MAX_BLOCK_LENGTH + 16);
    int written = 0, more = 0;
    if (ctx != NULL && buffer != NULL && cipher != NULL &&
        (size_t)EVP_CIPHER_get_key_length(cipher) == key_len &&
        EVP_CipherInit_ex(ctx, cipher, NULL, key, iv, encrypt ? 1 : 0) == 1 &&
        EVP_CIPHER_CTX_set_padding(ctx, padding ? 1 : 0) == 1 &&
        EVP_CipherUpdate(ctx, buffer, &written, data, (int)len) == 1 &&
        EVP_CipherFinal_ex(ctx, buffer + written, &more) == 1) {
        done = copy_out(out, buffer, (size_t)(written + more));
    }
    EVP_CIPHER_CTX_free(ctx);
    free(buffer);
    return done;
}

int lc_open(const EVP_CIPHER *cipher, const uint8_t *key, const uint8_t *iv, size_t iv_len,
            const uint8_t *aad, size_t aad_len, const uint8_t *ciphertext, size_t len,
            const uint8_t *tag, size_t tag_len, lc_bytes *out)
{
    int done = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char *buffer = malloc(len + EVP_MAX_BLOCK_LENGTH);
    int written = 0, more = 0, ignored = 0;
    /* The tag is copied because OpenSSL wants it writable. */
    unsigned char tag_copy[64];
    if (ctx != NULL && buffer != NULL && cipher != NULL && tag_len <= sizeof tag_copy) {
        if (tag_len > 0) {
            memcpy(tag_copy, tag, tag_len);
        }
        /* CCM has rules of its own in OpenSSL: the tag goes in before the
         * key, the length of the text is announced before the associated
         * data, and the one update both decrypts and verifies (there is no
         * final step). */
        int ccm = EVP_CIPHER_get_mode(cipher) == EVP_CIPH_CCM_MODE;
        done = EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL) == 1 &&
               EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, (int)iv_len, NULL) == 1 &&
               (!ccm ||
                EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, (int)tag_len, tag_copy) == 1) &&
               EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) == 1 &&
               (ccm ||
                EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, (int)tag_len, tag_copy) == 1) &&
               (!ccm || EVP_DecryptUpdate(ctx, NULL, &ignored, NULL, (int)len) == 1) &&
               (aad_len == 0 || EVP_DecryptUpdate(ctx, NULL, &ignored, aad, (int)aad_len) == 1) &&
               EVP_DecryptUpdate(ctx, buffer, &written, ciphertext, (int)len) == 1 &&
               (ccm || EVP_DecryptFinal_ex(ctx, buffer + written, &more) == 1);
    }
    if (done) {
        done = copy_out(out, buffer, (size_t)(written + more));
    }
    EVP_CIPHER_CTX_free(ctx);
    free(buffer);
    return done;
}

int lc_seal(const EVP_CIPHER *cipher, const uint8_t *key, const uint8_t *iv, size_t iv_len,
            const uint8_t *aad, size_t aad_len, const uint8_t *plaintext, size_t len,
            lc_bytes *ciphertext, lc_bytes *tag)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char *buffer = malloc(len + EVP_MAX_BLOCK_LENGTH);
    unsigned char tag_bytes[16];
    int written = 0, more = 0, ignored = 0;
    /* CCM wants the length of the tag before the key and the length of the
     * text before the associated data; the other modes want neither. */
    int ccm = cipher != NULL && EVP_CIPHER_get_mode(cipher) == EVP_CIPH_CCM_MODE;
    int done =
        ctx != NULL && buffer != NULL && cipher != NULL &&
        EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, (int)iv_len, NULL) == 1 &&
        (!ccm ||
         EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, (int)sizeof tag_bytes, NULL) == 1) &&
        EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) == 1 &&
        (!ccm || EVP_EncryptUpdate(ctx, NULL, &ignored, NULL, (int)len) == 1) &&
        (aad_len == 0 || EVP_EncryptUpdate(ctx, NULL, &ignored, aad, (int)aad_len) == 1) &&
        EVP_EncryptUpdate(ctx, buffer, &written, plaintext, (int)len) == 1 &&
        EVP_EncryptFinal_ex(ctx, buffer + written, &more) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, (int)sizeof tag_bytes, tag_bytes) == 1;
    if (done) {
        done = copy_out(ciphertext, buffer, (size_t)(written + more)) &&
               copy_out(tag, tag_bytes, sizeof tag_bytes);
    }
    EVP_CIPHER_CTX_free(ctx);
    free(buffer);
    return done;
}

static const EVP_CIPHER *aes_key_wrap(size_t kek_len, int padded)
{
    if (padded) {
        return kek_len == 16   ? EVP_aes_128_wrap_pad()
               : kek_len == 24 ? EVP_aes_192_wrap_pad()
                               : EVP_aes_256_wrap_pad();
    }
    return kek_len == 16 ? EVP_aes_128_wrap() : kek_len == 24 ? EVP_aes_192_wrap()
                                                               : EVP_aes_256_wrap();
}

int lc_key_wrap(int wrap, const uint8_t *kek, size_t kek_len, const uint8_t *input, size_t len,
                int padded, lc_bytes *out)
{
    int done = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char *buffer = malloc(len + 32);
    int written = 0, more = 0;
    if (ctx != NULL && buffer != NULL) {
        /* OpenSSL refuses these modes unless it is told they are wanted. */
        EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
        if (EVP_CipherInit_ex(ctx, aes_key_wrap(kek_len, padded), NULL, kek, NULL, wrap ? 1 : 0) ==
                1 &&
            EVP_CipherUpdate(ctx, buffer, &written, input, (int)len) == 1 &&
            EVP_CipherFinal_ex(ctx, buffer + written, &more) == 1) {
            done = copy_out(out, buffer, (size_t)(written + more));
        }
    }
    EVP_CIPHER_CTX_free(ctx);
    free(buffer);
    return done;
}

int lc_pbkdf2(const EVP_MD *md, const uint8_t *password, size_t password_len,
              const uint8_t *salt, size_t salt_len, int iterations, size_t length, lc_bytes *out)
{
    unsigned char *derived = malloc(length > 0 ? length : 1);
    if (derived == NULL || md == NULL ||
        PKCS5_PBKDF2_HMAC((const char *)password, (int)password_len, salt, (int)salt_len,
                          iterations, md, (int)length, derived) != 1) {
        free(derived);
        ERR_clear_error();
        return 0;
    }
    out->data = derived;
    out->len = length;
    return 1;
}

int lc_hkdf(const EVP_MD *md, const uint8_t *key, size_t key_len, const uint8_t *salt,
            size_t salt_len, const uint8_t *info, size_t info_len, size_t length, lc_bytes *out)
{
    unsigned char *derived = calloc(1, length > 0 ? length : 1);
    size_t derived_length = length;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    int done = derived != NULL && ctx != NULL && EVP_PKEY_derive_init(ctx) == 1 &&
               EVP_PKEY_CTX_set_hkdf_md(ctx, md) == 1 &&
               EVP_PKEY_CTX_set1_hkdf_key(ctx, key, (int)key_len) == 1 &&
               (salt_len == 0 || EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, (int)salt_len) == 1) &&
               (info_len == 0 || EVP_PKEY_CTX_add1_hkdf_info(ctx, info, (int)info_len) == 1) &&
               EVP_PKEY_derive(ctx, derived, &derived_length) == 1;
    EVP_PKEY_CTX_free(ctx);
    /* As the C verifier: the bytes are given even when it fails. */
    out->data = derived;
    out->len = derived != NULL ? derived_length : 0;
    return done;
}

/* ---- Keys -------------------------------------------------------------------- */

EVP_PKEY *lc_rsa_gen(unsigned bits)
{
    return EVP_RSA_gen(bits);
}

EVP_PKEY *lc_ec_gen(const char *curve)
{
    return EVP_EC_gen(curve);
}

EVP_PKEY *lc_dsa_gen(void)
{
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
    return made;
}

EVP_PKEY *lc_gen(const char *algorithm)
{
    return EVP_PKEY_Q_keygen(NULL, NULL, algorithm);
}

int lc_ec_point(EVP_PKEY *key, lc_bytes *out)
{
    unsigned char *point = NULL;
    size_t length = EVP_PKEY_get1_encoded_public_key(key, &point);
    if (length == 0) {
        return 0;
    }
    int done = copy_out(out, point, length);
    OPENSSL_free(point);
    return done;
}

EVP_PKEY *lc_ec_public(const char *curve, const uint8_t *point, size_t len)
{
    EVP_PKEY *key = NULL;
    char group[64];
    snprintf(group, sizeof group, "%s", curve);
    OSSL_PARAM parameters[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)(uintptr_t)point, len),
        OSSL_PARAM_construct_end(),
    };
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) != 1 ||
        EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, parameters) != 1) {
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

EVP_PKEY *lc_rsa_public(const uint8_t *modulus, size_t modulus_len, const uint8_t *exponent,
                        size_t exponent_len)
{
    const char *names[] = {OSSL_PKEY_PARAM_RSA_N, OSSL_PKEY_PARAM_RSA_E};
    const uint8_t *values[] = {modulus, exponent};
    const size_t lengths[] = {modulus_len, exponent_len};
    return lc_from_data("RSA", EVP_PKEY_PUBLIC_KEY, 2, names, "nn", values, lengths);
}

EVP_PKEY *lc_from_data(const char *algorithm, int selection, size_t count, const char **names,
                       const char *kinds, const uint8_t **values, const size_t *lengths)
{
    EVP_PKEY *key = NULL;
    OSSL_PARAM_BLD *builder = OSSL_PARAM_BLD_new();
    BIGNUM **numbers = calloc(count + 1, sizeof *numbers);
    char **texts = calloc(count + 1, sizeof *texts);
    int built = builder != NULL && numbers != NULL && texts != NULL;
    for (size_t i = 0; i < count && built; i++) {
        switch (kinds[i]) {
        case 'n':
            numbers[i] = BN_bin2bn(values[i], (int)lengths[i], NULL);
            built = numbers[i] != NULL &&
                    OSSL_PARAM_BLD_push_BN(builder, names[i], numbers[i]) == 1;
            break;
        case 't':
            texts[i] = calloc(1, lengths[i] + 1);
            built = texts[i] != NULL;
            if (built) {
                memcpy(texts[i], values[i], lengths[i]);
                built = OSSL_PARAM_BLD_push_utf8_string(builder, names[i], texts[i], 0) == 1;
            }
            break;
        default:
            built = OSSL_PARAM_BLD_push_octet_string(builder, names[i], values[i], lengths[i]) == 1;
            break;
        }
    }
    OSSL_PARAM *parameters = built ? OSSL_PARAM_BLD_to_param(builder) : NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, algorithm, NULL);
    if (parameters == NULL || ctx == NULL || EVP_PKEY_fromdata_init(ctx) != 1 ||
        EVP_PKEY_fromdata(ctx, &key, selection, parameters) != 1) {
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(parameters);
    OSSL_PARAM_BLD_free(builder);
    for (size_t i = 0; i < count && numbers != NULL && texts != NULL; i++) {
        BN_clear_free(numbers[i]);
        free(texts[i]);
    }
    free(numbers);
    free(texts);
    return key;
}

EVP_PKEY *lc_public_from_der(const uint8_t *der, size_t len)
{
    const unsigned char *cursor = der;
    return d2i_PUBKEY(NULL, &cursor, (long)len);
}

EVP_PKEY *lc_private_from_der(const uint8_t *der, size_t len)
{
    const unsigned char *cursor = der;
    return d2i_AutoPrivateKey(NULL, &cursor, (long)len);
}

int lc_public_to_der(EVP_PKEY *key, lc_bytes *out)
{
    unsigned char *der = NULL;
    int length = i2d_PUBKEY(key, &der);
    if (length <= 0) {
        return 0;
    }
    int done = copy_out(out, der, (size_t)length);
    OPENSSL_free(der);
    return done;
}

int lc_private_to_pkcs8(EVP_PKEY *key, lc_bytes *out)
{
    unsigned char *der = NULL;
    PKCS8_PRIV_KEY_INFO *info = EVP_PKEY2PKCS8(key);
    int length = info != NULL ? i2d_PKCS8_PRIV_KEY_INFO(info, &der) : 0;
    PKCS8_PRIV_KEY_INFO_free(info);
    if (length <= 0) {
        return 0;
    }
    int done = copy_out(out, der, (size_t)length);
    OPENSSL_clear_free(der, (size_t)length);
    return done;
}

int lc_public_key_der(EVP_PKEY *key, lc_bytes *out)
{
    unsigned char *der = NULL;
    int length = i2d_PublicKey(key, &der);
    if (length <= 0) {
        return 0;
    }
    int done = copy_out(out, der, (size_t)length);
    OPENSSL_free(der);
    return done;
}

int lc_private_key_der(EVP_PKEY *key, lc_bytes *out)
{
    unsigned char *der = NULL;
    int length = i2d_PrivateKey(key, &der);
    if (length <= 0) {
        return 0;
    }
    int done = copy_out(out, der, (size_t)length);
    OPENSSL_clear_free(der, (size_t)length);
    return done;
}

int lc_raw_public(EVP_PKEY *key, lc_bytes *out)
{
    size_t length = 0;
    if (EVP_PKEY_get_raw_public_key(key, NULL, &length) != 1) {
        return 0;
    }
    out->data = malloc(length > 0 ? length : 1);
    out->len = length;
    return out->data != NULL && EVP_PKEY_get_raw_public_key(key, out->data, &out->len) == 1;
}

int lc_raw_private(EVP_PKEY *key, lc_bytes *out)
{
    size_t length = 0;
    if (EVP_PKEY_get_raw_private_key(key, NULL, &length) != 1) {
        return 0;
    }
    out->data = malloc(length > 0 ? length : 1);
    out->len = length;
    return out->data != NULL && EVP_PKEY_get_raw_private_key(key, out->data, &out->len) == 1;
}

EVP_PKEY *lc_raw_key(const char *algorithm, int private_key, const uint8_t *data, size_t len)
{
    return private_key ? EVP_PKEY_new_raw_private_key_ex(NULL, algorithm, NULL, data, len)
                       : EVP_PKEY_new_raw_public_key_ex(NULL, algorithm, NULL, data, len);
}

int lc_key_number(EVP_PKEY *key, const char *parameter, lc_bytes *out)
{
    BIGNUM *number = NULL;
    if (EVP_PKEY_get_bn_param(key, parameter, &number) != 1) {
        return 0;
    }
    size_t length = (size_t)BN_num_bytes(number);
    out->data = malloc(length > 0 ? length : 1);
    out->len = length;
    if (out->data != NULL) {
        BN_bn2bin(number, out->data);
    }
    BN_clear_free(number);
    return out->data != NULL;
}

int lc_key_text(EVP_PKEY *key, const char *parameter, char *text, size_t size)
{
    return EVP_PKEY_get_utf8_string_param(key, parameter, text, size, NULL) == 1;
}

int lc_ec_multiply(const char *curve, const uint8_t *private_key, size_t len, lc_bytes *out)
{
    int done = 0;
    EC_GROUP *group = EC_GROUP_new_by_curve_name(OBJ_txt2nid(curve));
    EC_POINT *point = group != NULL ? EC_POINT_new(group) : NULL;
    BIGNUM *secret = BN_bin2bn(private_key, (int)len, NULL);
    unsigned char encoded[256];
    if (point != NULL && secret != NULL &&
        EC_POINT_mul(group, point, secret, NULL, NULL, NULL) == 1) {
        size_t length = EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED, encoded,
                                           sizeof encoded, NULL);
        done = length > 0 && copy_out(out, encoded, length);
    }
    BN_clear_free(secret);
    EC_POINT_free(point);
    EC_GROUP_free(group);
    return done;
}

int lc_ecdsa_der(const uint8_t *r, size_t r_len, const uint8_t *s, size_t s_len, lc_bytes *out)
{
    ECDSA_SIG *numbers = ECDSA_SIG_new();
    BIGNUM *big_r = BN_bin2bn(r, (int)r_len, NULL);
    BIGNUM *big_s = BN_bin2bn(s, (int)s_len, NULL);
    int done = 0;
    if (numbers != NULL && big_r != NULL && big_s != NULL &&
        ECDSA_SIG_set0(numbers, big_r, big_s) == 1) {
        big_r = big_s = NULL; /* the signature owns them now */
        unsigned char *der = NULL;
        int length = i2d_ECDSA_SIG(numbers, &der);
        done = length > 0 && copy_out(out, der, (size_t)length);
        OPENSSL_free(der);
    }
    BN_free(big_r);
    BN_free(big_s);
    ECDSA_SIG_free(numbers);
    return done;
}

/* ---- Signatures and RSA encryption --------------------------------------- */

/* Sets the padding of an RSA signature; `salt_length` is what PSS uses. */
static int set_scheme(EVP_PKEY_CTX *ctx, int scheme, int salt_length)
{
    switch (scheme) {
    case 1:
        return EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) == 1;
    case 2:
        return EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PSS_PADDING) == 1 &&
               EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx, salt_length) == 1;
    case 3: /* PSS with SHA-1 in the mask */
    case 4: /* and with SHA-256 */
        return set_scheme(ctx, 2, salt_length) &&
               EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, scheme == 3 ? EVP_sha1() : EVP_sha256()) == 1;
    default:
        return 1;
    }
}

int lc_verify(EVP_PKEY *key, const EVP_MD *md, int scheme, const uint8_t *data, size_t len,
              const uint8_t *signature, size_t signature_len, int *valid)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX *key_ctx = NULL;
    /* Any salt length is accepted: the server chooses it. */
    int ready = ctx != NULL && key != NULL &&
                EVP_DigestVerifyInit(ctx, &key_ctx, md, NULL, key) == 1 &&
                set_scheme(key_ctx, scheme, RSA_PSS_SALTLEN_AUTO);
    if (ready) {
        int result = EVP_DigestVerify(ctx, signature, signature_len, data, len);
        *valid = result == 1;
        /* A signature that does not verify is an answer, not a failure. */
        ERR_clear_error();
    }
    EVP_MD_CTX_free(ctx);
    return ready;
}

int lc_sign(EVP_PKEY *key, const EVP_MD *md, int scheme, const uint8_t *data, size_t len,
            lc_bytes *out)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX *key_ctx = NULL;
    size_t length = 0;
    unsigned char *signature = NULL;
    int done = ctx != NULL && key != NULL &&
               EVP_DigestSignInit(ctx, &key_ctx, md, NULL, key) == 1 &&
               set_scheme(key_ctx, scheme, RSA_PSS_SALTLEN_DIGEST) &&
               EVP_DigestSign(ctx, NULL, &length, data, len) == 1;
    if (done) {
        signature = malloc(length > 0 ? length : 1);
        done = signature != NULL && EVP_DigestSign(ctx, signature, &length, data, len) == 1;
    }
    if (done) {
        done = copy_out(out, signature, length);
    }
    free(signature);
    EVP_MD_CTX_free(ctx);
    return done;
}

int lc_rsa_crypt(int encrypt, EVP_PKEY *key, const EVP_MD *md, const EVP_MD *mask, const uint8_t *data, size_t len,
                 lc_bytes *out)
{
    EVP_PKEY_CTX *ctx = key != NULL ? EVP_PKEY_CTX_new(key, NULL) : NULL;
    int done = ctx != NULL && (encrypt ? EVP_PKEY_encrypt_init(ctx) : EVP_PKEY_decrypt_init(ctx)) == 1;
    if (done && md != NULL) {
        done = EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) == 1 &&
               EVP_PKEY_CTX_set_rsa_oaep_md(ctx, md) == 1 &&
               EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, mask) == 1;
    } else if (done) {
        done = EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) == 1;
    }
    size_t length = 0;
    unsigned char *result = NULL;
    if (done) {
        done = (encrypt ? EVP_PKEY_encrypt(ctx, NULL, &length, data, len)
                        : EVP_PKEY_decrypt(ctx, NULL, &length, data, len)) == 1;
    }
    if (done) {
        result = malloc(length > 0 ? length : 1);
        done = result != NULL &&
               (encrypt ? EVP_PKEY_encrypt(ctx, result, &length, data, len)
                        : EVP_PKEY_decrypt(ctx, result, &length, data, len)) == 1;
    }
    if (done) {
        done = copy_out(out, result, length);
    }
    if (result != NULL) {
        OPENSSL_cleanse(result, length);
    }
    free(result);
    EVP_PKEY_CTX_free(ctx);
    return done;
}

int lc_derive(EVP_PKEY *key, EVP_PKEY *peer, lc_bytes *out)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);
    size_t length = 0;
    int done = ctx != NULL && EVP_PKEY_derive_init(ctx) == 1 &&
               EVP_PKEY_derive_set_peer(ctx, peer) == 1 &&
               EVP_PKEY_derive(ctx, NULL, &length) == 1;
    if (done) {
        out->data = malloc(length > 0 ? length : 1);
        out->len = length;
        done = out->data != NULL && EVP_PKEY_derive(ctx, out->data, &out->len) == 1;
    }
    EVP_PKEY_CTX_free(ctx);
    return done;
}

/* ---- Certificates ---------------------------------------------------------- */

static int add_entry(X509_NAME *name, const char *field, const char *value)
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
    int done = certificate != NULL && name != NULL && X509_set_version(certificate, 2) == 1 &&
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

int lc_certificate(EVP_PKEY *key, const char *common_name, lc_bytes *out)
{
    X509 *certificate = self_signed(key, common_name);
    unsigned char *der = NULL;
    int length = certificate != NULL ? i2d_X509(certificate, &der) : 0;
    X509_free(certificate);
    if (length <= 0) {
        return 0;
    }
    int done = copy_out(out, der, (size_t)length);
    OPENSSL_free(der);
    return done;
}

int lc_certificate_request(EVP_PKEY *key, const char *common_name, lc_bytes *out)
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
        return 0;
    }
    int done = copy_out(out, der, (size_t)length);
    OPENSSL_free(der);
    return done;
}

int lc_pkcs12(EVP_PKEY *key, const char *password, lc_bytes *out)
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
        return 0;
    }
    int done = copy_out(out, der, (size_t)length);
    OPENSSL_free(der);
    return done;
}

X509 *lc_pkcs12_certificate(const uint8_t *der, size_t len, const char *password)
{
    const unsigned char *cursor = der;
    PKCS12 *archive = d2i_PKCS12(NULL, &cursor, (long)len);
    EVP_PKEY *key = NULL;
    X509 *certificate = NULL;
    if (archive != NULL) {
        PKCS12_parse(archive, password, &key, &certificate, NULL);
    }
    EVP_PKEY_free(key);
    PKCS12_free(archive);
    return certificate;
}

X509 *lc_x509_from_der(const uint8_t *der, size_t len)
{
    const unsigned char *cursor = der;
    return d2i_X509(NULL, &cursor, (long)len);
}

static char *print_name(X509_NAME *name);

char *lc_subject(X509 *certificate)
{
    return print_name(X509_get_subject_name(certificate));
}

char *lc_issuer(X509 *certificate)
{
    return print_name(X509_get_issuer_name(certificate));
}

int lc_subject_has(X509 *certificate, const char *field, const char *value)
{
    X509_NAME *name = X509_get_subject_name(certificate);
    int nid = OBJ_txt2nid(field);
    int at = X509_NAME_get_index_by_NID(name, nid, -1);
    if (at < 0 || X509_NAME_get_index_by_NID(name, nid, at) >= 0) {
        return 0;
    }
    unsigned char *found = NULL;
    int length = ASN1_STRING_to_UTF8(&found, X509_NAME_ENTRY_get_data(X509_NAME_get_entry(name, at)));
    int same = length >= 0 && (size_t)length == strlen(value) &&
               memcmp(found, value, (size_t)length) == 0;
    OPENSSL_free(found);
    return same;
}

int lc_x509_to_der(X509 *certificate, lc_bytes *out)
{
    unsigned char *der = NULL;
    int length = i2d_X509(certificate, &der);
    if (length <= 0) {
        return 0;
    }
    int done = copy_out(out, der, (size_t)length);
    OPENSSL_free(der);
    return done;
}

int lc_same_public_key(X509 *certificate, EVP_PKEY *key)
{
    EVP_PKEY *of_certificate = X509_get0_pubkey(certificate);
    int same = of_certificate != NULL && EVP_PKEY_eq(of_certificate, key) == 1;
    ERR_clear_error();
    return same;
}

static char *print_name(X509_NAME *name)
{
    size_t size = 2, used = 0;
    char *printed = malloc(size);
    if (printed == NULL) {
        return NULL;
    }
    printed[used++] = '[';
    printed[used] = '\0';
    for (int i = 0; i < X509_NAME_entry_count(name); i++) {
        X509_NAME_ENTRY *entry = X509_NAME_get_entry(name, i);
        const char *field = OBJ_nid2ln(OBJ_obj2nid(X509_NAME_ENTRY_get_object(entry)));
        unsigned char *value = NULL;
        int length = ASN1_STRING_to_UTF8(&value, X509_NAME_ENTRY_get_data(entry));
        const char *shown_field = field != NULL ? field : "?";
        size_t more = strlen(shown_field) + (size_t)(length > 0 ? length : 0) + 16;
        char *grown = realloc(printed, size + more);
        if (grown == NULL) {
            OPENSSL_free(value);
            free(printed);
            return NULL;
        }
        printed = grown;
        size += more;
        used += (size_t)snprintf(printed + used, size - used, "%s%s = \"%.*s\"",
                                 i > 0 ? ", " : "", shown_field, length > 0 ? length : 0,
                                 value != NULL ? (const char *)value : "");
        OPENSSL_free(value);
    }
    char *grown = realloc(printed, used + 2);
    if (grown == NULL) {
        free(printed);
        return NULL;
    }
    grown[used] = ']';
    grown[used + 1] = '\0';
    return grown;
}

int lc_x509_verify(X509 *certificate, EVP_PKEY *key)
{
    int verified = X509_verify(certificate, key);
    ERR_clear_error();
    return verified == 1;
}

EVP_PKEY *lc_x509_public_key(X509 *certificate)
{
    EVP_PKEY *key = X509_get0_pubkey(certificate);
    if (key != NULL) {
        EVP_PKEY_up_ref(key);
    }
    return key;
}
