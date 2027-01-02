/*
 * Cryptography done on this side with OpenSSL, for local.go: the functions
 * of verifications/runners/c/local.c without the session of the C verifier. Every
 * function that gives bytes writes them in `out`, allocated with malloc,
 * for the caller (local.go) to copy and free with lc_free. Every function
 * returns 1 if it could, 0 if not; lc_error says why.
 *
 * Why OpenSSL and not Go's crypto/*: the checks compute what Go's standard
 * library does not have (Ed448, X448, secp256k1, finite-field DH key
 * generation, AES-CCM, AES-XTS, ChaCha20, AES Key Wrap, CMAC, PKCS#12
 * archives, RIPEMD-160), and with OpenSSL they compute exactly what the
 * Rust and C verifiers compute. The library under test is linked with
 * OpenSSL already, so nothing new is brought in.
 */

#ifndef KMIPKIT_VERIFY_GO_LOCAL_H
#define KMIPKIT_VERIFY_GO_LOCAL_H

#include <stddef.h>
#include <stdint.h>

#include <openssl/evp.h>
#include <openssl/x509.h>

typedef struct lc_bytes {
    unsigned char *data;
    size_t len;
} lc_bytes;

void lc_free(lc_bytes *bytes);
/* The text of the last OpenSSL error into `reason` (or "no error was
 * recorded"); the errors are cleared. */
void lc_error(char *reason, size_t size);
void lc_clear_error(void);

/* An OpenSSL digest by name ("SHA256"), or NULL. */
const EVP_MD *lc_digest(const char *name);
/* An OpenSSL cipher by name ("AES-256-GCM"), or NULL. */
const EVP_CIPHER *lc_cipher(const char *name);

int lc_hashed(const EVP_MD *md, const uint8_t *data, size_t len, lc_bytes *out);
int lc_hmac(const EVP_MD *md, const uint8_t *key, size_t key_len, const uint8_t *data,
            size_t len, lc_bytes *out);
int lc_cmac(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len, lc_bytes *out);
int lc_crypt(const EVP_CIPHER *cipher, int encrypt, const uint8_t *key, size_t key_len,
             const uint8_t *iv, const uint8_t *data, size_t len, int padding, lc_bytes *out);
int lc_open(const EVP_CIPHER *cipher, const uint8_t *key, const uint8_t *iv, size_t iv_len,
            const uint8_t *aad, size_t aad_len, const uint8_t *ciphertext, size_t len,
            const uint8_t *tag, size_t tag_len, lc_bytes *out);
int lc_seal(const EVP_CIPHER *cipher, const uint8_t *key, const uint8_t *iv, size_t iv_len,
            const uint8_t *aad, size_t aad_len, const uint8_t *plaintext, size_t len,
            lc_bytes *ciphertext, lc_bytes *tag);
int lc_key_wrap(int wrap, const uint8_t *kek, size_t kek_len, const uint8_t *input, size_t len,
                int padded, lc_bytes *out);
int lc_pbkdf2(const EVP_MD *md, const uint8_t *password, size_t password_len,
              const uint8_t *salt, size_t salt_len, int iterations, size_t length, lc_bytes *out);
int lc_hkdf(const EVP_MD *md, const uint8_t *key, size_t key_len, const uint8_t *salt,
            size_t salt_len, const uint8_t *info, size_t info_len, size_t length, lc_bytes *out);

EVP_PKEY *lc_rsa_gen(unsigned bits);
EVP_PKEY *lc_ec_gen(const char *curve);
EVP_PKEY *lc_dsa_gen(void);
EVP_PKEY *lc_gen(const char *algorithm); /* "ED25519", "X25519"... */

int lc_ec_point(EVP_PKEY *key, lc_bytes *out);
EVP_PKEY *lc_ec_public(const char *curve, const uint8_t *point, size_t len);
EVP_PKEY *lc_rsa_public(const uint8_t *modulus, size_t modulus_len, const uint8_t *exponent,
                        size_t exponent_len);
EVP_PKEY *lc_public_from_der(const uint8_t *der, size_t len);
int lc_public_to_der(EVP_PKEY *key, lc_bytes *out);
int lc_private_to_pkcs8(EVP_PKEY *key, lc_bytes *out);
/* The value of a number of a key (OSSL_PKEY_PARAM_RSA_N...), big endian,
 * without a sign byte. */
int lc_key_number(EVP_PKEY *key, const char *parameter, lc_bytes *out);
/* A text parameter of a key (OSSL_PKEY_PARAM_GROUP_NAME). */
int lc_key_text(EVP_PKEY *key, const char *parameter, char *text, size_t size);
/* A key from its parameters: `kinds` says of each whether it is a number
 * ('n', big endian), text ('t') or bytes ('o'). `selection` is
 * EVP_PKEY_PUBLIC_KEY or EVP_PKEY_KEYPAIR. NULL if it cannot be made. */
EVP_PKEY *lc_from_data(const char *algorithm, int selection, size_t count, const char **names,
                       const char *kinds, const uint8_t **values, const size_t *lengths);
/* A private key from DER in any format OpenSSL reads (PKCS#1, PKCS#8, SEC1). */
EVP_PKEY *lc_private_from_der(const uint8_t *der, size_t len);
/* PKCS#1 (RSA) or SEC1 (EC) DER of a key: i2d_PublicKey / i2d_PrivateKey. */
int lc_public_key_der(EVP_PKEY *key, lc_bytes *out);
int lc_private_key_der(EVP_PKEY *key, lc_bytes *out);
/* The raw public or private key of an X25519, X448, Ed25519 or Ed448 key. */
int lc_raw_public(EVP_PKEY *key, lc_bytes *out);
int lc_raw_private(EVP_PKEY *key, lc_bytes *out);
EVP_PKEY *lc_raw_key(const char *algorithm, int private_key, const uint8_t *data, size_t len);

/* The uncompressed point of `private_key` times the generator of `curve`. */
int lc_ec_multiply(const char *curve, const uint8_t *private_key, size_t len, lc_bytes *out);
/* An ECDSA signature in DER from r and s (big endian). */
int lc_ecdsa_der(const uint8_t *r, size_t r_len, const uint8_t *s, size_t s_len, lc_bytes *out);

/* Signature schemes of RSA: 0 the key is not RSA, 1 PKCS#1 v1.5, 2 PSS. */
int lc_verify(EVP_PKEY *key, const EVP_MD *md, int scheme, const uint8_t *data, size_t len,
              const uint8_t *signature, size_t signature_len, int *valid);
int lc_sign(EVP_PKEY *key, const EVP_MD *md, int scheme, const uint8_t *data, size_t len,
            lc_bytes *out);
int lc_rsa_crypt(int encrypt, EVP_PKEY *key, const EVP_MD *md, const EVP_MD *mask, const uint8_t *data, size_t len,
                 lc_bytes *out);
/* Derives a shared secret (X25519, ECDH, DH). */
int lc_derive(EVP_PKEY *key, EVP_PKEY *peer, lc_bytes *out);

int lc_certificate(EVP_PKEY *key, const char *common_name, lc_bytes *out);
int lc_certificate_request(EVP_PKEY *key, const char *common_name, lc_bytes *out);
int lc_pkcs12(EVP_PKEY *key, const char *password, lc_bytes *out);
/* The certificate of the key in a PKCS#12 archive. */
X509 *lc_pkcs12_certificate(const uint8_t *der, size_t len, const char *password);
X509 *lc_x509_from_der(const uint8_t *der, size_t len);
/* The subject as the Rust verifier prints it: [countryName = "ES", ...];
 * for the caller to free(). */
char *lc_subject(X509 *certificate);
/* The issuer, written the same way. */
char *lc_issuer(X509 *certificate);
/* Whether the subject has the field `field` ("CN") once, with this value. */
int lc_subject_has(X509 *certificate, const char *field, const char *value);
int lc_x509_to_der(X509 *certificate, lc_bytes *out);
/* Whether the public key of the certificate is that of key. */
int lc_same_public_key(X509 *certificate, EVP_PKEY *key);
/* Whether `certificate` is signed by `key`. */
int lc_x509_verify(X509 *certificate, EVP_PKEY *key);
/* The public key of a certificate, for the caller to free. */
EVP_PKEY *lc_x509_public_key(X509 *certificate);

#endif
