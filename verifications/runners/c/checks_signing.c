/*
 * A key of the KMS as what other libraries sign and decrypt with
 * (docs/platform-keys.md), and the keys of tokens over a change (docs/jwt.md).
 * The library verifies each signature with the public key before it gives it,
 * so one that arrives is right.
 *
 * The counterpart of verifications/runners/rust/src/checks/signing.rs: the same
 * checks, in the same order, with the same rows, variants and texts.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "checks.h"
#include "tls.h"

static const char MESSAGE[] = "signed by a key that never leaves the KMS";
static const char *const NEEDS[] = {"Create Key Pair", "Get", "Sign", NULL};

/* A pair of the server. */
static bool pair_for(session *s, uint32_t algorithm, int32_t bits, uint32_t private_usage,
                     uint32_t public_usage, const char **private_id, const char **public_id)
{
    const uint32_t curve =
        algorithm == KMIP_CRYPTOGRAPHIC_ALGORITHM_EC ? KMIP_RECOMMENDED_CURVE_P_256 : 0;
    return kit_key_pair(s, algorithm, bits, curve, private_usage, public_usage, private_id,
                        public_id);
}

static bool signing_pair(session *s, uint32_t algorithm, int32_t bits, const char **private_id,
                         const char **public_id)
{
    return pair_for(s, algorithm, bits, KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN,
                    KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY, private_id, public_id);
}

static void release_signing_key(void *key)
{
    kmip_signing_key_free(key);
}

bool read_signing_key(session *s, const char *private_id, const char *public_id,
                      kmip_signing_key **key)
{
    *key = NULL;
    if (session_client(s) == NULL ||
        !session_settle(s, "Read the public key",
                        kmip_signing_key_read(s->client, &(kmip_id){.text = private_id}, &(kmip_id){.text = public_id}, key, &s->error),
                        NULL)) {
        return false;
    }
    keep_other(s, *key, release_signing_key);
    return true;
}

static bool signer(session *s, uint32_t algorithm, int32_t bits, kmip_signing_key **key)
{
    const char *private_id = NULL, *public_id = NULL;
    return signing_pair(s, algorithm, bits, &private_id, &public_id) &&
           read_signing_key(s, private_id, public_id, key);
}

static bool sign(session *s, const kmip_signing_key *key, uint32_t hash, uint32_t padding,
                 bool digested, kmip_bytes data, kmip_bytes *signature)
{
    kmip_buffer buffer = KMIP_BUFFER_INIT;
    if (session_client(s) == NULL ||
        !session_settle(s, digested ? "Sign a digest" : "Sign",
                        kmip_signing_key_sign(key, s->client, hash, padding, digested, data.data,
                                              data.len, &buffer, &s->error),
                        NULL)) {
        return false;
    }
    *signature = keep_buffer(s, buffer);
    return true;
}

static void release_jws_key(void *key)
{
    kmip_jws_key_free(key);
}

static bool changed_keys(session *s, const void *argument)
{
    (void)argument;
    kmip_jws_key *keys[2] = {NULL, NULL};
    for (size_t i = 0; i < 2; i++) {
        const char *private_id = NULL, *public_id = NULL;
        kmip_buffer signature = KMIP_BUFFER_INIT;
        if (!signing_pair(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256, &private_id, &public_id) ||
            session_client(s) == NULL ||
            !session_settle(s, "Read the public key",
                            kmip_jws_key_read(s->client, &(kmip_id){.text = public_id}, "ES256", &keys[i], &s->error),
                            NULL)) {
            return false;
        }
        keep_other(s, keys[i], release_jws_key);
        if (!session_settle(s, "Sign",
                            kmip_jws_key_sign(keys[i], s->client, &(kmip_id){.text = private_id},
                                              (const uint8_t *)MESSAGE, strlen(MESSAGE), &signature,
                                              &s->error),
                            NULL)) {
            return false;
        }
        keep_buffer(s, signature);
    }
    if (!ensure(s, strcmp(kmip_jws_key_kid(keys[0]), kmip_jws_key_kid(keys[1])) != 0,
                "the two keys have the same kid")) {
        return false;
    }
    /* Who verifies finds each by its kid, and the same one twice is there once. */
    const kmip_jws_key *const all[] = {keys[0], keys[1], keys[0]};
    char *set = NULL;
    if (!session_settle(s, "Write the JWK Set", kmip_jws_jwk_set(all, 3, &set, &s->error), NULL)) {
        return false;
    }
    keep_string(s, set);
    return ensure(s,
                  strcmp(set, keep_format(s, "{\"keys\":[%s,%s]}", kmip_jws_key_jwk(keys[0]),
                                          kmip_jws_key_jwk(keys[1]))) == 0,
                  "the set has not the two keys, once each");
}

typedef struct signer_row {
    const char *row;
    uint32_t algorithm;
    int32_t bits;
    size_t count;
    uint32_t paddings[2];
} signer_row;

static bool signs_a_message(session *s, const void *argument)
{
    const signer_row *of = argument;
    kmip_signing_key *key = NULL;
    kmip_bytes signature;
    bool passed = signer(s, of->algorithm, of->bits, &key);
    for (size_t i = 0; passed && i < of->count; i++) {
        passed = sign(s, key, KMIP_HASHING_ALGORITHM_SHA_256, of->paddings[i], false,
                      text_bytes(MESSAGE), &signature);
    }
    return passed;
}

static bool signs_a_digest(session *s, const void *argument)
{
    const signer_row *of = argument;
    kmip_signing_key *key = NULL;
    kmip_bytes digest, signature;
    bool passed = signer(s, of->algorithm, of->bits, &key) &&
                  local_ok(s, local_hashed(s, KMIP_HASHING_ALGORITHM_SHA_256, text_bytes(MESSAGE),
                                           &digest));
    for (size_t i = 0; passed && i < of->count; i++) {
        passed = sign(s, key, KMIP_HASHING_ALGORITHM_SHA_256, of->paddings[i], true, digest,
                      &signature);
    }
    return passed;
}

static bool ed25519(session *s, const void *argument)
{
    (void)argument;
    kmip_signing_key *key = NULL;
    kmip_bytes signature;
    return signer(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_ED25519, 256, &key) &&
           sign(s, key, 0, 0, false, text_bytes(MESSAGE), &signature);
}

/* Its public part for OpenSSL. */
static EVP_PKEY *public_part(session *s, const kmip_signing_key *key)
{
    size_t length = 0;
    const uint8_t *der = kmip_signing_key_public_key(key, &length);
    EVP_PKEY *public_key = local_public_key_from_der(s, bytes_of(der, length));
    return local_ok(s, public_key != NULL) ? public_key : NULL;
}

static bool decrypts(session *s, const void *argument)
{
    (void)argument;
    const char *private_id = NULL, *public_id = NULL;
    kmip_signing_key *key = NULL;
    if (!pair_for(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT,
                  KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT, &private_id, &public_id) ||
        !read_signing_key(s, private_id, public_id, &key)) {
        return false;
    }
    EVP_PKEY *public_key = public_part(s, key);
    kmip_bytes encrypted;
    kmip_buffer opened = KMIP_BUFFER_INIT;
    if (public_key == NULL ||
        !local_ok(s, local_rsa_encrypt(s, public_key, KMIP_HASHING_ALGORITHM_SHA_256,
                                       text_bytes(MESSAGE), &encrypted)) ||
        session_client(s) == NULL ||
        !session_settle(s, "Decrypt",
                        kmip_signing_key_decrypt(key, s->client, KMIP_HASHING_ALGORITHM_SHA_256, 0,
                                                 encrypted.data, encrypted.len, &opened, &s->error),
                        NULL)) {
        return false;
    }
    return ensure(s, bytes_equal(keep_buffer(s, opened), text_bytes(MESSAGE)),
                  "Decrypt gave something else than what was encrypted");
}

static bool certificate_request(session *s, const void *argument)
{
    (void)argument;
    const char *common_name = new_name(s);
    kmip_signing_key *key = NULL;
    if (!signer(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256, &key)) {
        return false;
    }
    EVP_PKEY *public_key = public_part(s, key);
    kmip_bytes request, to_sign, signature;
    bool valid = false;
    return public_key != NULL &&
           local_ok(s, local_request_to_sign(s, public_key, common_name, &request, &to_sign)) &&
           sign(s, key, KMIP_HASHING_ALGORITHM_SHA_256, 0, false, to_sign, &signature) &&
           local_ok(s, local_request_signed(s, request, signature, public_key, &valid)) &&
           ensure(s, valid, "OpenSSL does not accept the request");
}

static bool tls(session *s, const void *argument)
{
    (void)argument;
    kmip_signing_key *key = NULL;
    if (!signer(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256, &key)) {
        return false;
    }
    const char *folder = new_folder(s);
    if (folder == NULL) {
        return false;
    }
    size_t length = 0;
    const uint8_t *der = kmip_signing_key_public_key(key, &length);
    return tls_with_a_key_of_the_kms(s, folder, kmip_signing_key_private_key(key)->text,
                                     bytes_of(der, length));
}

void checks_signing(session *s)
{
    /* [signing-tokens/the-old-key-and-the-new-one-after]
     * Of two pairs, before and after a change, both public keys are in one JWK Set, each with its
     * own `kid`, and verify the tokens of theirs.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Sign"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
     *       <DigitalSignatureAlgorithm type="Enumeration" value="ECDSAWithSHA256"/>
     *       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(41 bytes)"/>
     *   </RequestPayload> */
    check_if(s, AREA_TOKENS, "JWK Set: the old key and the new one after a change",
             "two pairs of P-256, ES256",
             "Create Key Pair; Activate; Get the public key; Sign (for each pair)", NEEDS,
             changed_keys, NULL);
    static const signer_row rows[] = {
        {"Platform key: RSA, PKCS#1 v1.5 and PSS", KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, 2,
         {KMIP_PADDING_METHOD_PKCS1_V1_5, KMIP_PADDING_METHOD_PSS}},
        {"Platform key: EC P-256", KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256, 1, {0}},
    };
    for (size_t i = 0; i < sizeof rows / sizeof *rows; i++) {
        /* [signing-platform-keys/a-message]
         * A key of the KMS signs as a private key of the platform does: OpenSSL verifies the
         * signature with the public key.
         * It makes 2 checks: Platform key: RSA, PKCS#1 v1.5 and PSS | Platform key: EC P-256.
         * It sends, in KMIP 2.1, for Platform key: RSA, PKCS#1 v1.5 and PSS (in the others change
         * CryptographicAlgorithm, DigitalSignatureAlgorithm, PaddingMethod):
         *   <Operation type="Enumeration" value="Sign"/>
         *   <RequestPayload>
         *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
         *     <CryptographicParameters>
         *       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
         *       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
         *       <DigitalSignatureAlgorithm type="Enumeration" value="SHA_256WithRSAEncryption"/>
         *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
         *     </CryptographicParameters>
         *     <Data type="ByteString" value="(41 bytes)"/>
         *   </RequestPayload> */
        check_if(s, AREA_PLATFORM_KEYS, rows[i].row, "a message, with SHA-256",
                 "Create Key Pair; Activate; Get the public key; Sign (Data)", NEEDS,
                 signs_a_message, &rows[i]);
        /* [signing-platform-keys/a-digest]
         * The same with a digest that the program computed: the server does not hash it again.
         * It makes 2 checks: Platform key: RSA, PKCS#1 v1.5 and PSS | Platform key: EC P-256.
         * It sends, in KMIP 2.1, for Platform key: RSA, PKCS#1 v1.5 and PSS (in the others change
         * CryptographicAlgorithm, DigitalSignatureAlgorithm, PaddingMethod):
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
        check_if(s, AREA_PLATFORM_KEYS, rows[i].row, "a digest made here, of SHA-256",
                 "Create Key Pair; Activate; Get the public key; Sign (Digested Data)", NEEDS,
                 signs_a_digest, &rows[i]);
    }
    /* [signing-platform-keys/ed25519]
     * An Ed25519 key of the KMS signs as a private key of the platform does: OpenSSL verifies the
     * signature with the public key.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Sign"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <Data type="ByteString" value="(41 bytes)"/>
     *   </RequestPayload> */
    check_if(s, AREA_PLATFORM_KEYS, "Platform key: Ed25519", "a message",
             "Create Key Pair; Activate; Get the public key; Sign (Data)", NEEDS, ed25519, NULL);
    static const char *const to_decrypt[] = {"Create Key Pair", "Get", "Decrypt", NULL};
    /* [signing-platform-keys/decrypts-rsa-oaep]
     * A key of the KMS decrypts, as a private key of the platform does, what OpenSSL encrypted with
     * the public one.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Decrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <PaddingMethod type="Enumeration" value="OAEP"/>
     *       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
     *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *       <MaskGenerator type="Enumeration" value="MGF1"/>
     *       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(bytes)"/>
     *   </RequestPayload> */
    check_if(s, AREA_PLATFORM_KEYS, "Platform key: decrypts RSA-OAEP",
             "SHA-256, of what OpenSSL encrypted here with the public key",
             "Create Key Pair (RSA-2048); Activate; Get the public key; Decrypt", to_decrypt,
             decrypts, NULL);
    /* [signing-platform-keys/a-certificate-request]
     * A key of the KMS signs a certificate request, and OpenSSL verifies it.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Sign"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
     *       <DigitalSignatureAlgorithm type="Enumeration" value="ECDSAWithSHA256"/>
     *       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(bytes)"/>
     *   </RequestPayload> */
    check_if(s, AREA_PLATFORM_KEYS, "Platform key: a certificate request",
             "PKCS#10 of a P-256 key, with SHA-256",
             "Create Key Pair; Activate; Get the public key; Sign (what the request signs)", NEEDS,
             certificate_request, NULL);
    static const char *const with_the_module[] = {"--pkcs11-module", "Create Key Pair", "Get",
                                                  "Sign", NULL};
    /* [signing-platform-keys/a-tls-server]
     * A TLS server on this machine, whose key does not leave the KMS, ends its handshake with a
     * client.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Sign"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
     *       <DigitalSignatureAlgorithm type="Enumeration" value="ECDSAWithSHA256"/>
     *       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(bytes)"/>
     *   </RequestPayload> */
    check_if(s, AREA_PLATFORM_KEYS, "Platform key: a TLS server",
             "TLS 1.3 on this machine, with a P-256 key",
             "Create Key Pair; Activate; Get the public key; Sign (in the handshake)",
             with_the_module, tls, NULL);
}
