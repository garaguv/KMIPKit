/*
 * A TLS server whose private key never leaves the KMS, on Windows, macOS and
 * Linux: with BoringSSL or AWS-LC, which ask the program for the signature of
 * each handshake. `sign_with_kms` is what a program needs, to copy.
 *
 * OpenSSL takes no such callback: docs/c/platform-keys.md says what to use
 * with it. This example is not in the Makefile, because it needs one of those
 * two libraries. From 1.4.0 on.
 *
 *   ./tls_key
 *
 * The client knows nothing of the KMS. Both ends are in this program, joined
 * in memory: a real one gives SSL_set_fd its socket.
 */

#include "common.h"

#include <openssl/bio.h>
#include <openssl/ec_key.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/nid.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

/* The key, and connections for the threads that sign at once. */
struct kms_key {
    kmip_pool *pool;
    kmip_signing_key *key;
};

/* What each algorithm of TLS is for the KMS. */
static const struct scheme {
    uint16_t algorithm;
    uint32_t hash;
    uint32_t padding;
} schemes[] = {
    {SSL_SIGN_ECDSA_SECP256R1_SHA256, KMIP_HASHING_ALGORITHM_SHA_256, 0},
    {SSL_SIGN_ECDSA_SECP384R1_SHA384, KMIP_HASHING_ALGORITHM_SHA_384, 0},
    {SSL_SIGN_ECDSA_SECP521R1_SHA512, KMIP_HASHING_ALGORITHM_SHA_512, 0},
    {SSL_SIGN_RSA_PSS_RSAE_SHA256, KMIP_HASHING_ALGORITHM_SHA_256, KMIP_PADDING_METHOD_PSS},
    {SSL_SIGN_RSA_PSS_RSAE_SHA384, KMIP_HASHING_ALGORITHM_SHA_384, KMIP_PADDING_METHOD_PSS},
    {SSL_SIGN_RSA_PSS_RSAE_SHA512, KMIP_HASHING_ALGORITHM_SHA_512, KMIP_PADDING_METHOD_PSS},
    /* The three of TLS 1.2 with an RSA key. */
    {SSL_SIGN_RSA_PKCS1_SHA256, KMIP_HASHING_ALGORITHM_SHA_256, KMIP_PADDING_METHOD_PKCS1_V1_5},
    {SSL_SIGN_RSA_PKCS1_SHA384, KMIP_HASHING_ALGORITHM_SHA_384, KMIP_PADDING_METHOD_PKCS1_V1_5},
    {SSL_SIGN_RSA_PKCS1_SHA512, KMIP_HASHING_ALGORITHM_SHA_512, KMIP_PADDING_METHOD_PKCS1_V1_5},
};

/*
 * The signature of a handshake. TLS gives the whole message, and the KMS
 * hashes it: one Sign. The thread waits for the KMS meanwhile; a server that
 * must not wait answers ssl_private_key_retry, and signs in another thread.
 */
static enum ssl_private_key_result_t sign_with_kms(SSL *ssl, uint8_t *out, size_t *out_len,
                                                   size_t max_out, uint16_t algorithm,
                                                   const uint8_t *message, size_t size)
{
    const struct kms_key *kms = SSL_get_app_data(ssl);
    const struct scheme *scheme = NULL;
    for (size_t at = 0; at < sizeof schemes / sizeof schemes[0]; at++) {
        if (schemes[at].algorithm == algorithm) {
            scheme = &schemes[at];
        }
    }
    if (scheme == NULL) {
        return ssl_private_key_failure;
    }
    enum ssl_private_key_result_t result = ssl_private_key_failure;
    kmip_client *client = NULL;
    kmip_buffer signature = KMIP_BUFFER_INIT;
    kmip_error *error = NULL;
    kmip_status status = kmip_pool_get(kms->pool, &client, &error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_signing_key_sign(kms->key, client, scheme->hash, scheme->padding, false,
                                       message, size, &signature, &error);
    }
    if (status != KMIP_STATUS_OK) {
        /* The peer sees a failed handshake, and this program why. */
        common_print_error(status, error);
        kmip_error_free(error);
    } else if (signature.len <= max_out) {
        memcpy(out, signature.data, signature.len);
        *out_len = signature.len;
        result = ssl_private_key_success;
    }
    kmip_buffer_free(&signature);
    kmip_client_free(client); /* back to the pool */
    return result;
}

/* Only TLS 1.2 with the exchange of keys of RSA decrypts, which nobody should
 * offer. And nothing is left to complete: the signature is made at once. */
static enum ssl_private_key_result_t no_decryption(SSL *ssl, uint8_t *out, size_t *out_len,
                                                   size_t max_out, const uint8_t *in, size_t size)
{
    (void)ssl, (void)out, (void)out_len, (void)max_out, (void)in, (void)size;
    return ssl_private_key_failure;
}

static enum ssl_private_key_result_t nothing_left(SSL *ssl, uint8_t *out, size_t *out_len,
                                                  size_t max_out)
{
    (void)ssl, (void)out, (void)out_len, (void)max_out;
    return ssl_private_key_failure;
}

static const SSL_PRIVATE_KEY_METHOD kms_method = {sign_with_kms, no_decryption, nothing_left};

/*
 * The certificate of the key for `localhost`, which a real program gets from
 * its authority. Here the authority is a key made for this run, and the client
 * trusts this certificate alone. Null if it cannot be made.
 */
static X509 *certificate_of(const kmip_signing_key *key)
{
    size_t size = 0;
    const uint8_t *der = kmip_signing_key_public_key(key, &size);
    EVP_PKEY *subject = d2i_PUBKEY(NULL, &der, (long)size);
    EC_KEY *curve = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EVP_PKEY *authority = EVP_PKEY_new();
    X509 *certificate = X509_new();
    X509_NAME *name = X509_NAME_new();
    X509V3_CTX context;
    X509V3_set_ctx(&context, certificate, certificate, NULL, NULL, 0);
    X509_EXTENSION *names =
        X509V3_EXT_nconf_nid(NULL, &context, NID_subject_alt_name, "DNS:localhost");
    const bool made =
        subject != NULL && curve != NULL && authority != NULL && certificate != NULL &&
        name != NULL && names != NULL && EC_KEY_generate_key(curve) &&
        EVP_PKEY_set1_EC_KEY(authority, curve) && X509_set_version(certificate, X509_VERSION_3) &&
        ASN1_INTEGER_set(X509_get_serialNumber(certificate), 1) &&
        X509_gmtime_adj(X509_getm_notBefore(certificate), -300) != NULL &&
        X509_gmtime_adj(X509_getm_notAfter(certificate), 86400) != NULL &&
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const uint8_t *)"Example CA", -1, -1,
                                   0) &&
        X509_set_issuer_name(certificate, name) && X509_set_pubkey(certificate, subject) &&
        X509_add_ext(certificate, names, -1) && X509_sign(certificate, authority, EVP_sha256()) > 0;
    X509_EXTENSION_free(names);
    X509_NAME_free(name);
    EVP_PKEY_free(authority);
    EC_KEY_free(curve);
    EVP_PKEY_free(subject);
    if (!made) {
        X509_free(certificate);
        return NULL;
    }
    return certificate;
}

/* Goes on with a handshake as far as it can: 1 if it ended, 0 if it waits for
 * the other end, -1 if it failed. */
static int handshake(SSL *ssl)
{
    const int result = SSL_do_handshake(ssl);
    return result == 1 ? 1 : SSL_get_error(ssl, result) == SSL_ERROR_WANT_READ ? 0 : -1;
}

/* A connection of a client that trusts the certificate: what the server says
 * to it is printed. */
static bool talk(SSL *server, SSL *client)
{
    static const char hello[] = "hello, signed by the KMS";
    char answer[sizeof hello] = {0};
    BIO *of_server = NULL;
    BIO *of_client = NULL;
    if (!BIO_new_bio_pair(&of_server, 0, &of_client, 0)) {
        return false;
    }
    SSL_set_bio(server, of_server, of_server); /* they belong to the SSL from now on */
    SSL_set_bio(client, of_client, of_client);
    SSL_set_accept_state(server);
    SSL_set_connect_state(client);
    if (!SSL_set_tlsext_host_name(client, "localhost") || !SSL_set1_host(client, "localhost")) {
        return false;
    }
    int asked = 0;
    int served = 0;
    while (asked == 0 || served == 0) {
        asked = handshake(client);
        served = handshake(server);
        if (asked < 0 || served < 0) {
            return false;
        }
    }
    const int length = (int)strlen(hello);
    if (SSL_write(server, hello, length) != length || SSL_read(client, answer, length) != length) {
        return false;
    }
    printf("%s, and the server says: %s\n", SSL_get_version(client), answer);
    return true;
}

/* The server and the client, for one connection. */
static bool serve(struct kms_key *kms)
{
    SSL_CTX *of_server = SSL_CTX_new(TLS_method());
    SSL_CTX *of_client = SSL_CTX_new(TLS_method());
    X509 *certificate = certificate_of(kms->key);
    SSL *server = NULL;
    SSL *client = NULL;
    bool served = false;
    if (of_server != NULL && of_client != NULL && certificate != NULL &&
        SSL_CTX_use_certificate(of_server, certificate) &&
        X509_STORE_add_cert(SSL_CTX_get_cert_store(of_client), certificate) &&
        X509_VERIFY_PARAM_set_flags(SSL_CTX_get0_param(of_client), X509_V_FLAG_PARTIAL_CHAIN)) {
        SSL_CTX_set_private_key_method(of_server, &kms_method); /* in place of a private key */
        SSL_CTX_set_verify(of_client, SSL_VERIFY_PEER, NULL);
        server = SSL_new(of_server);
        client = SSL_new(of_client);
        served = server != NULL && client != NULL && SSL_set_app_data(server, kms) &&
                 talk(server, client);
    }
    if (!served) {
        fprintf(stderr, "error: there was no TLS connection\n");
        ERR_print_errors_fp(stderr);
    }
    SSL_free(client);
    SSL_free(server);
    X509_free(certificate);
    SSL_CTX_free(of_client);
    SSL_CTX_free(of_server);
    return served;
}

static bool was_served;

static kmip_status example(kmip_client *client, kmip_error **error)
{
    struct kms_key kms = {0};
    char *ids[2] = {0};
    const kmip_options options = common_options();
    kmip_status status = common_new_signing_pair(client, ids, error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_signing_key_read(client, &(kmip_id){.text = ids[0]},
                                       &(kmip_id){.text = ids[1]}, &kms.key, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_pool_new(&options, 4, &kms.pool, error);
    }
    if (status == KMIP_STATUS_OK) {
        was_served = serve(&kms);
    }
    kmip_pool_free(kms.pool);
    kmip_signing_key_free(kms.key);
    for (size_t at = 0; at < 2; at++) {
        common_retire(client, ids[at]);
        free(ids[at]);
    }
    return status;
}

int main(void)
{
    const int code = common_run(example);
    return was_served ? code : EXIT_FAILURE;
}
