/*
 * A TLS server whose private key is in the KMS: see tls.h. Both ends are in
 * this thread, with a pair of buffers between them and no socket.
 */

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#include <sys/stat.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/conf.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>

#include "local.h"
#include "tls.h"

/* What the server says to who connects. */
static const char HELLO[] = "hello, signed by the KMS";

#define TLS_FILES 4
static const char *const TLS_FILE_NAMES[TLS_FILES] = {"config.yaml", "openssl.cnf", "password",
                                               "profile.yaml"};
enum { CONFIG, OPENSSL_CONFIG, PASSWORD, PROFILE };

/* The flexible way of how_to_connect(), as the profile file that the module takes. */
static const char FLEXIBLE[] =
    "format: 1\nproduct: flexible\nversions: [1.0.0]\nsource: tls.c\nsettings:\n"
#define SETTING(name, value)                                            \
    "  - setting: " name "\n    value: " value "\n    since: 1.0.0\n"   \
    "    note:\n      date: 2026-12-27\n      change: the flexible way\n" \
    "      reason: the standard way failed\n      standard: both are valid\n" \
    "      evidence: none\n"
    SETTING("enumeration_names", "hexadecimal")
    SETTING("mask_names", "number")
    SETTING("unreadable_attributes", "keep");

/* Writes a file that only its owner reads, as the module wants that of a password. */
static bool write_private(session *s, const char *path, const char *content)
{
    FILE *file = fopen(path, "wb");
#ifndef _WIN32
    bool written = file != NULL && chmod(path, 0600) == 0;
#else
    bool written = file != NULL;
#endif
    written = written && fputs(content, file) >= 0;
    if (file != NULL) {
        written = fclose(file) == 0 && written;
    }
    return ensure(s, written, "a file of this program: %s cannot be written", path);
}

/* The name that a server of the configuration has. */
static void name_of(char *name, size_t size, transport t, uint32_t version, bool flexible)
{
    snprintf(name, size, "%s-%s%s", transport_key(t), version_label(version),
             flexible ? "-flexible" : "");
}

static void add_setting(text *config, const char *name, const char *value)
{
    if (value != NULL) {
        text_addf(config, "    %s: \"%s\"\n", name, value);
    }
}

/* How the module connects: as the checks do. It reads its configuration once
 * for the whole program, so that has a server for each way to connect. */
static bool configure(session *s, char *const files[TLS_FILES])
{
    const kmip_profile *profile = options_profile();
    char product[160] = "flexible 1.0.0";
    if (profile != NULL) {
        snprintf(product, sizeof product, "%s %s", kmip_profile_product(profile),
                 kmip_profile_version(profile));
    }
    text config = {0};
    text_add(&config, "servers:\n");
    for (int t = 0; t < TRANSPORT_COUNT; t++) {
        for (size_t v = 0; v < VERSION_COUNT; v++) {
            for (int flexible = 0; flexible < 2; flexible++) {
                char name[64];
                name_of(name, sizeof name, (transport)t, ALL_VERSIONS[v], flexible != 0);
                text_addf(&config, "  %s:\n    port: %u\n", name,
                          (unsigned)transport_port((transport)t));
                add_setting(&config, "host", option("host"));
                add_setting(&config, "ca", option("ca"));
                add_setting(&config, "cert", option("cert"));
                add_setting(&config, "key", option("key"));
                add_setting(&config, "server-name", option("server-name"));
                add_setting(&config, "transport", transport_key((transport)t));
                add_setting(&config, "kmip-version", version_label(ALL_VERSIONS[v]));
                if (option("username") != NULL) {
                    add_setting(&config, "username", option("username"));
                    add_setting(&config, "password-file", files[PASSWORD]);
                }
                if (flexible != 0) {
                    add_setting(&config, "profile-file",
                            profile != NULL ? option("profile") : files[PROFILE]);
                    add_setting(&config, "profile", product);
                }
                if (option("insecure") != NULL) {
                    text_add(&config, "    insecure: true\n");
                }
                if (option("allow-common-name") != NULL) {
                    text_add(&config, "    allow-common-name: true\n");
                }
            }
        }
    }
    const char *password = option("password");
    bool written = write_private(s, files[PASSWORD], password != NULL ? password : "") &&
                   write_private(s, files[PROFILE], FLEXIBLE) &&
                   write_private(s, files[CONFIG], config.data);
    free(config.data);
    if (!written) {
        return false;
    }
#ifdef _WIN32
    const bool named = _putenv_s("KMIP_CONFIG", files[CONFIG]) == 0;
#else
    const bool named = setenv("KMIP_CONFIG", files[CONFIG], 1) == 0;
#endif
    return ensure(s, named, "KMIP_CONFIG cannot be set");
}

/* An OpenSSL with the module as a provider; NULL if it cannot be loaded. */
static OSSL_LIB_CTX *with_the_module(session *s, char *const files[TLS_FILES])
{
    char *module = keep_text(s, option("pkcs11-module"));
    for (char *at = module; *at != '\0'; at++) {
        if (*at == '\\') {
            *at = '/';
        }
    }
    /* OpenSSL looks for a name without a folder among its own modules. */
    const char *here = strchr(module, '/') == NULL ? "./" : "";
    const char *config = keep_format(s,
                                     "openssl_conf = openssl_init\n"
                                     "[openssl_init]\nproviders = provider_sect\n"
                                     "[provider_sect]\ndefault = default_sect\n"
                                     "kmipkit = kmipkit_sect\n"
                                     "[default_sect]\nactivate = 1\n"
                                     "[kmipkit_sect]\nmodule = %s%s\nactivate = 1\n"
                                     "keys = *\n",
                                     here, module);
    if (!write_private(s, files[OPENSSL_CONFIG], config)) {
        return NULL;
    }
    OSSL_LIB_CTX *library = OSSL_LIB_CTX_new();
    if (library != NULL && OSSL_LIB_CTX_load_config(library, files[OPENSSL_CONFIG]) == 1) {
        return library;
    }
    fail_wrong(s, "the TLS server: %s cannot be loaded: %s", module, local_reason(s));
    OSSL_LIB_CTX_free(library);
    return NULL;
}

/* The address of a key of the KMS, in the PEM that the module reads in place
 * of the key (docs/pkcs11.md). */
static EVP_PKEY *key_of_the_kms(session *s, OSSL_LIB_CTX *library, const char *private_id)
{
    char name[64];
    name_of(name, sizeof name, s->config.transport, s->config.version, session_flexible(s));
    text address = {0};
    text_addf(&address, "pkcs11:token=%s;id=", name);
    for (const char *at = private_id; *at != '\0'; at++) {
        const bool plain = strchr("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                                  "0123456789-._~", *at) != NULL;
        text_addf(&address, plain ? "%c" : "%%%02X", (unsigned char)*at);
    }
    text_add(&address, ";type=private");

    static const char KIND[] = "PKCS#11 Provider URI v1.0";
    ASN1_VISIBLESTRING *kind = ASN1_VISIBLESTRING_new();
    ASN1_UTF8STRING *uri = ASN1_UTF8STRING_new();
    BIO *memory = BIO_new(BIO_s_mem());
    EVP_PKEY *key = NULL;
    if (kind != NULL && uri != NULL && memory != NULL && ASN1_STRING_set(kind, KIND, -1) == 1 &&
        ASN1_STRING_set(uri, address.data, -1) == 1) {
        const int length = i2d_ASN1_VISIBLESTRING(kind, NULL) + i2d_ASN1_UTF8STRING(uri, NULL);
        const int size = ASN1_object_size(1, length, V_ASN1_SEQUENCE);
        unsigned char *der = keep_new(s, (size_t)size), *next = der;
        ASN1_put_object(&next, 1, length, V_ASN1_SEQUENCE, V_ASN1_UNIVERSAL);
        i2d_ASN1_VISIBLESTRING(kind, &next);
        i2d_ASN1_UTF8STRING(uri, &next);
        if (PEM_write_bio(memory, "PKCS#11 PROVIDER URI", "", der, size) > 0) {
            key = PEM_read_bio_PrivateKey_ex(memory, NULL, NULL, NULL, library, NULL);
        }
    }
    BIO_free(memory);
    ASN1_UTF8STRING_free(uri);
    ASN1_VISIBLESTRING_free(kind);
    free(address.data);
    return key;
}

/* Whether that end can go on: `status` is what its last call returned. */
static bool goes_on(session *s, const char *who, SSL *end, int status)
{
    if (status > 0) {
        return true;
    }
    const int why = SSL_get_error(end, status);
    return why == SSL_ERROR_WANT_READ || why == SSL_ERROR_WANT_WRITE ||
           fail_wrong(s, "%s: %s", who, local_reason(s));
}

static bool handshake(session *s, SSL *server, SSL *client)
{
    int asked = 0, answered = 0;
    while (asked != 1 || answered != 1) {
        ERR_clear_error();
        asked = SSL_do_handshake(client);
        if (!goes_on(s, "the handshake", client, asked)) {
            return false;
        }
        ERR_clear_error();
        /* Why the KMS did not sign is in the error of the server. */
        answered = SSL_do_handshake(server);
        if (!goes_on(s, "the TLS server", server, answered)) {
            return false;
        }
    }
    return true;
}

static bool connect_to(session *s, SSL_CTX *serves, SSL_CTX *asks)
{
    SSL *server = SSL_new(serves), *client = SSL_new(asks);
    BIO *one = NULL, *other = NULL;
    bool passed = false;
    if (local_ok(s, server != NULL && client != NULL && SSL_set1_host(client, "localhost") == 1 &&
                        SSL_set_tlsext_host_name(client, "localhost") == 1 &&
                        BIO_new_bio_pair(&one, 0, &other, 0) == 1)) {
        SSL_set_bio(server, one, one);
        SSL_set_bio(client, other, other);
        SSL_set_accept_state(server);
        SSL_set_connect_state(client);
        char answer[64] = "";
        if (handshake(s, server, client)) {
            ERR_clear_error();
            const int size = (int)sizeof HELLO - 1;
            const int written = SSL_write(server, HELLO, size);
            const int read = written == size ? SSL_read(client, answer, sizeof answer - 1) : 0;
            passed = local_ok(s, read > 0) &&
                     ensure(s, strcmp(answer, HELLO) == 0, "the TLS server says \"%s\"", answer);
        }
    }
    SSL_free(client);
    SSL_free(server);
    return passed;
}

bool tls_with_a_key_of_the_kms(session *s, const char *folder, const char *private_id,
                               kmip_bytes public_key)
{
    if (option("pkcs12") != NULL) {
        return fail_not_run(s, "the PKCS#11 module takes --cert and --key, and not --pkcs12");
    }
    note(s, "the TLS server is of OpenSSL (%s), with the PKCS#11 module",
         OpenSSL_version(OPENSSL_VERSION_STRING));
    char *files[TLS_FILES];
    for (size_t i = 0; i < TLS_FILES; i++) {
        files[i] = keep_format(s, "%s/%s", folder, TLS_FILE_NAMES[i]);
    }
    EVP_PKEY *public_part = local_public_key_from_der(s, public_key);
    kmip_bytes der = {0};
    if (!configure(s, files) || !local_ok(s, public_part != NULL) ||
        !local_ok(s, local_certificate_for(s, public_part, "localhost", &der))) {
        return false;
    }
    X509 *certificate = local_x509_from_der(s, der);
    OSSL_LIB_CTX *library = with_the_module(s, files);
    if (library == NULL) {
        return false;
    }
    ERR_clear_error();
    EVP_PKEY *key = key_of_the_kms(s, library, private_id);
    bool passed = key != NULL || fail_wrong(s, "the TLS server: %s", local_reason(s));
    SSL_CTX *serves = SSL_CTX_new_ex(library, NULL, TLS_server_method());
    SSL_CTX *asks = SSL_CTX_new(TLS_client_method());
    if (passed) {
        passed = local_ok(
            s, serves != NULL && asks != NULL &&
                   SSL_CTX_set_min_proto_version(serves, TLS1_3_VERSION) == 1 &&
                   SSL_CTX_use_certificate(serves, certificate) == 1 &&
                   SSL_CTX_use_PrivateKey(serves, key) == 1 &&
                   X509_STORE_add_cert(SSL_CTX_get_cert_store(asks), certificate) == 1 &&
                   /* This certificate is enough, without that of its authority. */
                   X509_VERIFY_PARAM_set_flags(SSL_CTX_get0_param(asks),
                                               X509_V_FLAG_PARTIAL_CHAIN) == 1);
    }
    if (passed) {
        SSL_CTX_set_verify(asks, SSL_VERIFY_PEER, NULL);
        passed = connect_to(s, serves, asks);
    }
    SSL_CTX_free(asks);
    SSL_CTX_free(serves);
    EVP_PKEY_free(key);
    OSSL_LIB_CTX_free(library);
    return passed;
}
