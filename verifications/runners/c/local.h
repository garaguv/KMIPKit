/*
 * Cryptography done on this side with OpenSSL, to compare with what the
 * server computes: a round trip through the server alone does not show that
 * both ends mean the same algorithm.
 *
 * The counterpart of verifications/runners/rust/src/local.rs, function by function.
 * Every function that computes something returns whether it could, and
 * leaves its result in bytes the session keeps. Where the Rust function
 * returns an OpenSSL error, the caller wraps the call in local_ok(), which
 * turns "it could not" into the failure of the check:
 *
 *     if (!local_ok(s, local_cmac(s, key, data, &mac))) {
 *         return false;
 *     }
 *
 * Only the OpenSSL 3 interface that is not deprecated is used (EVP_PKEY,
 * OSSL_PARAM), so that the program builds with -Werror.
 */

#ifndef KMIPKIT_VERIFY_LOCAL_H
#define KMIPKIT_VERIFY_LOCAL_H

#include <openssl/evp.h>
#include <openssl/x509.h>

#include "verify.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Turns an OpenSSL failure on this side into the failure of the check:
 * returns `worked`, recording why not if it is false. */
bool local_ok(session *s, bool worked);
/* Why OpenSSL could not do the last thing asked of it, kept by the session. */
const char *local_reason(session *s);

/* The OpenSSL digest for a KMIP hashing algorithm (KMIP_HASHING_ALGORITHM_*),
 * or NULL if this OpenSSL does not have it. */
const EVP_MD *local_digest(uint32_t hashing_algorithm);
/* The digest of `data`. */
bool local_hashed(session *s, uint32_t hashing_algorithm, kmip_bytes data, kmip_bytes *out);
/* HMAC of `data`. */
bool local_hmac(session *s, uint32_t hashing_algorithm, kmip_bytes key, kmip_bytes data,
                kmip_bytes *out);
/* AES-CMAC of `data`. */
bool local_cmac(session *s, kmip_bytes key, kmip_bytes data, kmip_bytes *out);

/* Encrypts or decrypts with a cipher that has no tag. `iv.data` is NULL if
 * the cipher has none; `padding` is PKCS#5. */
bool local_crypt(session *s, const EVP_CIPHER *cipher, bool encrypt, kmip_bytes key,
                 kmip_bytes iv, kmip_bytes data, bool padding, kmip_bytes *out);
/* Decrypts with an AEAD cipher; fails if the tag does not match. */
bool local_open(session *s, const EVP_CIPHER *cipher, kmip_bytes key, kmip_bytes iv,
                kmip_bytes aad, kmip_bytes ciphertext, kmip_bytes tag, kmip_bytes *out);
/* Encrypts with an AEAD cipher; gives the ciphertext and a 16-byte tag. */
bool local_seal(session *s, const EVP_CIPHER *cipher, kmip_bytes key, kmip_bytes iv,
                kmip_bytes aad, kmip_bytes plaintext, kmip_bytes *ciphertext, kmip_bytes *tag);
/* The AES-GCM cipher for a key of this length. */
const EVP_CIPHER *local_aes_gcm(kmip_bytes key);
/* Unwraps or wraps with AES Key Wrap (RFC 3394), or with padding (RFC 5649). */
bool local_aes_unwrap(session *s, kmip_bytes kek, kmip_bytes wrapped, bool padded,
                      kmip_bytes *out);
bool local_aes_wrap(session *s, kmip_bytes kek, kmip_bytes key, bool padded, kmip_bytes *out);

/* PBKDF2 with HMAC. */
bool local_pbkdf2(session *s, uint32_t hashing_algorithm, kmip_bytes password, kmip_bytes salt,
                  int iterations, size_t length, kmip_bytes *out);
/* HKDF (extract and expand). */
bool local_hkdf(session *s, uint32_t hashing_algorithm, kmip_bytes key, kmip_bytes salt,
                kmip_bytes info, size_t length, kmip_bytes *out);

/* Key pairs made once for the whole run: they belong to this file and are
 * not to be freed. `curve` is an OpenSSL NID (NID_X9_62_prime256v1,
 * NID_secp384r1, NID_secp521r1, NID_secp256k1). */
EVP_PKEY *local_rsa(void);
EVP_PKEY *local_ec(int curve);
EVP_PKEY *local_dsa(void);

/* The RSA pair of 3072 bits of a cloud, for the keys wrapped for one. */
EVP_PKEY *local_rsa_of_a_cloud(void);
/* Bytes at random, 64 at most. */
bool local_random(session *s, size_t length, kmip_bytes *out);
/* Hands a key to the session, which frees it when the attempt ends. */
EVP_PKEY *local_keep_key(session *s, EVP_PKEY *key);
/* The uncompressed point of an EC public key. */
bool local_ec_point(session *s, EVP_PKEY *key, kmip_bytes *out);
/* An EC public key from its curve and point, kept by the session; NULL if
 * it cannot be made. */
EVP_PKEY *local_ec_public(session *s, int curve, kmip_bytes point);
/* An RSA public key from its modulus and exponent, kept by the session. */
EVP_PKEY *local_rsa_public(session *s, kmip_bytes modulus, kmip_bytes exponent);
/* An RSA private key from its modulus, public exponent, private exponent, P,
 * Q, prime exponent P, prime exponent Q and CRT coefficient, kept by the
 * session; only the first three are needed, and an absent one has no data. */
#define LOCAL_RSA_NUMBERS 8
EVP_PKEY *local_rsa_private(session *s, const kmip_bytes numbers[LOCAL_RSA_NUMBERS]);
/* The EC private key with the secret number `d` on the curve `nid`, kept by
 * the session: the public point is computed from it. */
EVP_PKEY *local_ec_private(session *s, int nid, kmip_bytes d);
/* A new Diffie-Hellman key of the 2048-bit group with a 256-bit subgroup of
 * RFC 5114, kept by the session; NULL if OpenSSL cannot make it. */
EVP_PKEY *local_dh(session *s);
/* A public key from its SubjectPublicKeyInfo in DER, kept by the session. */
EVP_PKEY *local_public_key_from_der(session *s, kmip_bytes der);
/* A private key from its DER in a Key Format Type of KMIP, and in no other:
 * PKCS#1, PKCS#8 or ECPrivateKey; any other format, whatever OpenSSL makes of
 * it. Kept by the session. */
EVP_PKEY *local_private_key_from_der(session *s, uint32_t key_format_type, kmip_bytes der);
/* Whether the private part of an RSA or EC key is the one of its public part,
 * which is all that comparing public keys looks at. The result is whether
 * OpenSSL could tell. */
bool local_private_key_works(session *s, EVP_PKEY *key, bool *works);
/* The SubjectPublicKeyInfo of a key, in DER. */
bool local_public_key_to_der(session *s, EVP_PKEY *key, kmip_bytes *out);
/* The PKCS#8 PrivateKeyInfo of a key, in DER, not encrypted. */
bool local_private_key_to_pkcs8(session *s, EVP_PKEY *key, kmip_bytes *out);
/* The traditional encoding of a private key: PKCS#1 RSAPrivateKey for RSA,
 * SEC 1 ECPrivateKey for EC. */
bool local_private_key_to_der(session *s, EVP_PKEY *key, kmip_bytes *out);
/* The PKCS#1 RSAPublicKey of an RSA key. */
bool local_public_key_to_pkcs1(session *s, EVP_PKEY *key, kmip_bytes *out);
/* The value of a number of a key (OSSL_PKEY_PARAM_RSA_N...), big endian,
 * as OpenSSL writes it: no sign byte. */
bool local_key_number(session *s, EVP_PKEY *key, const char *parameter, kmip_bytes *out);
/* A positive number as KMIP writes a Big Integer: two's complement, so with
 * a zero byte in front when its top bit is set. */
kmip_bytes local_signed_number(session *s, kmip_bytes number);
/* The OpenSSL NID of the curve of a key; NID_undef if it is not on a named
 * one. */
int local_curve(EVP_PKEY *key);

/* How an RSA signature is padded. */
typedef enum local_rsa_scheme {
    LOCAL_NO_SCHEME, /* the key is not RSA */
    LOCAL_RSA_PKCS1,
    LOCAL_RSA_PSS,            /* the mask with the hash of the message */
    LOCAL_RSA_PSS_SHA1_MASK   /* the mask with SHA-1 */
} local_rsa_scheme;

/* Verifies a signature over `data` hashed with `hashing_algorithm` (0: none,
 * as EdDSA wants). For ECDSA the signature is DER. `valid` receives whether
 * the signature is good; the result is whether OpenSSL could tell. */
bool local_verify(session *s, EVP_PKEY *key, uint32_t hashing_algorithm, local_rsa_scheme scheme,
                  kmip_bytes data, kmip_bytes signature, bool *valid);
/* The same, for an ECDSA signature that may come as the two numbers one
 * after the other instead of as the usual DER structure. False only if this
 * side failed, with the failure recorded; `valid` receives the answer. */
bool local_verify_any(session *s, EVP_PKEY *key, uint32_t hash, local_rsa_scheme scheme,
                      kmip_bytes data, kmip_bytes signature, bool *valid);
/* Signs `data` hashed with `hashing_algorithm` (0: none). */
bool local_sign(session *s, EVP_PKEY *key, uint32_t hashing_algorithm, local_rsa_scheme scheme,
                kmip_bytes data, kmip_bytes *out);
/* RSA encryption and decryption with OAEP (`hashing_algorithm` given) or
 * PKCS#1 v1.5 (0). */
bool local_rsa_encrypt(session *s, EVP_PKEY *key, uint32_t hashing_algorithm, kmip_bytes data,
                       kmip_bytes *out);
bool local_rsa_decrypt(session *s, EVP_PKEY *key, uint32_t hashing_algorithm, kmip_bytes data,
                       kmip_bytes *out);
/* The same, with `mask` as the hash of the mask of OAEP. */
bool local_rsa_encrypt_masked(session *s, EVP_PKEY *key, uint32_t hashing_algorithm, uint32_t mask,
                              kmip_bytes data, kmip_bytes *out);
bool local_rsa_decrypt_masked(session *s, EVP_PKEY *key, uint32_t hashing_algorithm, uint32_t mask,
                              kmip_bytes data, kmip_bytes *out);

/* A self-signed X.509 certificate for `key`, DER encoded. */
bool local_certificate(session *s, EVP_PKEY *key, const char *common_name, kmip_bytes *out);
/* A PKCS#10 certificate request for `key`, DER encoded. */
bool local_certificate_request(session *s, EVP_PKEY *key, const char *common_name,
                               kmip_bytes *out);
/* A certificate request for `public_key`, whose private key is not here, and
 * the part of it that the private key signs (ECDSA with SHA-256). It has a
 * signature of another key until local_request_signed() gives it its own. */
bool local_request_to_sign(session *s, EVP_PKEY *public_key, const char *common_name,
                           kmip_bytes *request, kmip_bytes *to_sign);
/* Whether that request, with this signature, is good for `public_key`. */
bool local_request_signed(session *s, kmip_bytes request, kmip_bytes signature,
                          EVP_PKEY *public_key, bool *valid);
/* A PKCS#12 archive with `key` and a self-signed certificate for it. */
bool local_pkcs12(session *s, EVP_PKEY *key, const char *password, kmip_bytes *out);

/* The certificate of a PKCS#12 archive, DER encoded. */
bool local_pkcs12_certificate(session *s, kmip_bytes archive, const char *password,
                              kmip_bytes *out);

/* A certificate read from DER, kept by the session; NULL if it is not one. */
X509 *local_x509_from_der(session *s, kmip_bytes der);
/* The subject of a certificate as the Rust verifier prints it:
 * [countryName = "ES", commonName = "..."]. Kept by the session. */
const char *local_subject(session *s, X509 *certificate);
/* The issuer, written the same way. Kept by the session. */
const char *local_issuer(session *s, X509 *certificate);
/* Whether the subject has exactly one entry of this kind (an OpenSSL NID) and
 * it is `expected`. */
bool local_subject_has(X509 *certificate, int nid, const char *expected);
/* Whether the public key of the certificate is that of `key`. */
bool local_same_public_key(X509 *certificate, EVP_PKEY *key);
/* Whether the certificate is signed with the key of `authority`. */
bool local_issued_by(X509 *certificate, X509 *authority);
/* A certificate of this machine alone (127.0.0.1) and its key, in PEM: its own
 * authority, for a server and a client that this program starts. */
bool local_of_this_machine(session *s, kmip_bytes *certificate, kmip_bytes *key);
/* A certificate for `public_key`, whose private key is not here, and the name
 * `host`: its authority is a key of this run. DER encoded. */
bool local_certificate_for(session *s, EVP_PKEY *public_key, const char *host, kmip_bytes *out);
/* A new Ed25519 pair, in PEM. */
bool local_ed25519_pem(session *s, kmip_bytes *private_key, kmip_bytes *public_key);

#ifdef __cplusplus
}
#endif

#endif /* KMIPKIT_VERIFY_LOCAL_H */
