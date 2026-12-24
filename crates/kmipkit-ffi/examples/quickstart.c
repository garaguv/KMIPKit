/*
 * The first request: connect, have the server make a key, read it back and
 * destroy it.
 *
 * This file is a whole program and uses nothing of the other examples, so
 * that it can be copied as the first file of a new project.
 *
 *   KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \
 *       ./quickstart
 *
 * With a server this library has a profile for, name it in KMIP_PROFILE,
 * the product and then its version: KMIP_PROFILE="Cosmian KMS 5.30.0".
 * Without one the client speaks standard KMIP.
 */

#ifdef _WIN32
#define _CRT_SECURE_NO_WARNINGS /* getenv, for the C library of Windows */
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kmipkit.h"

static kmip_status run(kmip_client *client, kmip_error **error)
{
    /*
     * The server makes a 256-bit AES key and answers with its identifier.
     * A request starts from its _INIT macro, and so does a response. The
     * attributes of the key are a list of the program; the request only
     * points to it. kmip_create_request_set_aes_key fills the request as
     * Rust's client.create_aes_key(256) does: a Symmetric Key, AES, 256 bits.
     */
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
    kmip_status status = kmip_create_request_set_aes_key(&create, attributes, 256, error);
    kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                              KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_create(client, &create, &created, error);
    }
    /* What a request points to is only read during the call. */
    kmip_attributes_free(attributes);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    /* The identifier belongs to the response: it lives until that is freed. */
    kmip_id id = created.unique_identifier;
    printf("created %s\n", id.text);

    /*
     * Get returns the object. Its bytes are erased from memory when the
     * buffer and the response are freed.
     */
    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier = id;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    status = kmip_get(client, &get, &got, error);
    if (status == KMIP_STATUS_OK) {
        kmip_buffer key = KMIP_BUFFER_INIT;
        status = kmip_object_key_bytes(got.object, kmip_client_version(client), &key, error);
        if (status == KMIP_STATUS_OK) {
            printf("read it back: %zu bytes of key\n", key.len);
        }
        kmip_buffer_free(&key);
    }
    kmip_response_free(&got);

    /* Whether it could be read or not, so that the key does not stay there. The
     * first failure is the one to report: `error` holds one at a time. */
    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier = id;
    kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
    kmip_status removed =
        kmip_destroy(client, &destroy, &destroyed, status == KMIP_STATUS_OK ? error : NULL);
    if (removed == KMIP_STATUS_OK) {
        printf("destroyed %s\n", id.text);
    } else {
        fprintf(stderr, "%s is still on the server\n", id.text);
    }
    kmip_response_free(&destroyed);
    kmip_response_free(&created);
    return status == KMIP_STATUS_OK ? removed : status;
}

int main(void)
{
    /* Where the server is, from the environment. */
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = getenv("KMIP_HOST") != NULL ? getenv("KMIP_HOST") : "localhost";
    if (getenv("KMIP_PORT") != NULL) {
        options.port = (uint16_t)strtoul(getenv("KMIP_PORT"), NULL, 10);
    }

    /*
     * Whom to trust (the authority that signed the server's certificate)
     * and who we are (a client certificate and its private key).
     */
    options.ca_file = getenv("KMIP_CA");
    if (getenv("KMIP_CERT") != NULL && getenv("KMIP_KEY") != NULL) {
        options.certificate_file = getenv("KMIP_CERT");
        options.key_file = getenv("KMIP_KEY");
    }

    /*
     * A server that needs more than KMIP says (Cosmian KMS, for one) is
     * named by its profile, which sets what it needs: the product and its
     * version. A server that follows KMIP needs none.
     */
    char product[128];
    const char *profile = getenv("KMIP_PROFILE");
    if (profile != NULL && profile[0] != '\0') {
        const char *space = strrchr(profile, ' ');
        size_t length = space != NULL ? (size_t)(space - profile) : strlen(profile);
        snprintf(product, sizeof product, "%.*s", (int)length, profile);
        options.profile_product = product;
        options.profile_version = space != NULL ? space + 1 : "";
    }

    /* Connecting agrees on a KMIP version both ends speak. */
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_connect(&options, &client, &error);
    if (status == KMIP_STATUS_OK) {
        /* A version is one number (0x0201 is 2.1); kmip_version_name writes it. */
        printf("connected, speaking KMIP %s\n", kmip_version_name(kmip_client_version(client)));
        status = run(client, &error);
    }
    kmip_client_free(client);

    if (status != KMIP_STATUS_OK) {
        /* An error says what happened; its hint, what may fix it. */
        fprintf(stderr, "error: %s\n",
                error != NULL ? kmip_error_message(error) : kmip_status_name(status));
        if (kmip_error_hint(error) != NULL) {
            fprintf(stderr, "hint: %s\n", kmip_error_hint(error));
        }
        kmip_error_free(error);
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
