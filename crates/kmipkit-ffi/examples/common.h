/*
 * What every example shares: where the server is, and what to do when a
 * call fails. Not an example itself.
 *
 * The server is named with environment variables, so that the examples run
 * against any KMIP server without editing them:
 *
 *   KMIP_HOST              Host name of the server.            localhost
 *   KMIP_PORT              Port.                               5696
 *   KMIP_CA                PEM file with the authority that    the system's
 *                          signed the server's certificate.
 *   KMIP_CERT, KMIP_KEY    PEM files with the client           none
 *                          certificate and its key.
 *   KMIP_CONNECTION        "per-request" opens a connection    one that
 *                          for each request, for a server      stays open
 *                          that closes it after each answer.
 *   KMIP_TRACE             Set to anything to print every      off
 *                          message exchanged.
 *   KMIP_PROFILE           The server's profile, product and   none
 *                          version ("Cosmian KMS 5.30.0").
 *
 * Include this file before any other: portable.h, which it includes, asks
 * the system for what the examples use besides the C library (the number of
 * the process, a clock, threads).
 */

#ifndef KMIPKIT_EXAMPLES_COMMON_H
#define KMIPKIT_EXAMPLES_COMMON_H

#include "portable.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kmipkit.h"

/* A variable of the environment, or null if it is not set or is empty. */
static inline const char *common_variable(const char *name)
{
    const char *value = getenv(name);
    return (value != NULL && value[0] != '\0') ? value : NULL;
}

/* The trace function of KMIP_TRACE: every event, as text, to stderr. */
static inline void common_trace(void *user, const kmip_event *event)
{
    (void)user;
    fprintf(stderr, "%s\n", event->text);
}

/*
 * How to connect to the server the environment names. connect.c does the
 * same step by step. The texts belong to the environment: they live as long
 * as the program does.
 */
static inline kmip_options common_options(void)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    const char *host = common_variable("KMIP_HOST");
    options.host = host != NULL ? host : "localhost";
    options.ca_file = common_variable("KMIP_CA");
    if (common_variable("KMIP_CERT") != NULL && common_variable("KMIP_KEY") != NULL) {
        options.certificate_file = common_variable("KMIP_CERT");
        options.key_file = common_variable("KMIP_KEY");
    }
    const char *port = common_variable("KMIP_PORT");
    if (port != NULL) {
        char *end = NULL;
        unsigned long number = strtoul(port, &end, 10);
        if (*end != '\0' || number == 0 || number > 65535) {
            fprintf(stderr, "KMIP_PORT is not a port number: %s\n", port);
            exit(EXIT_FAILURE);
        }
        options.port = (uint16_t)number;
    }
    const char *connection = common_variable("KMIP_CONNECTION");
    if (connection != NULL && strcmp(connection, "per-request") == 0) {
        options.connection = KMIP_CONNECTION_PER_REQUEST;
    } else if (connection != NULL && strcmp(connection, "persistent") != 0) {
        fprintf(stderr, "KMIP_CONNECTION is persistent or per-request, not %s\n", connection);
        exit(EXIT_FAILURE);
    }
    if (common_variable("KMIP_TRACE") != NULL) {
        options.trace = common_trace;
    }
    /*
     * The server's profile, if KMIP_PROFILE names one: the product, then its
     * version ("Cosmian KMS 5.30.0"). The product is copied once, to live as
     * long as the program.
     */
    static char product[128];
    const char *profile = common_variable("KMIP_PROFILE");
    if (profile != NULL) {
        const char *space = strrchr(profile, ' ');
        size_t length = space != NULL ? (size_t)(space - profile) : strlen(profile);
        snprintf(product, sizeof product, "%.*s", (int)length, profile);
        options.profile_product = product;
        options.profile_version = space != NULL ? space + 1 : "";
    }
    return options;
}

/*
 * common_options() without a profile, whatever KMIP_PROFILE says: standard
 * KMIP.
 */
static inline kmip_options common_standard_options(void)
{
    kmip_options options = common_options();
    options.profile_product = NULL;
    options.profile_version = NULL;
    return options;
}

/*
 * The name the specification gives to a value of the enumeration that the
 * tag `tag` holds ("Create" for KMIP_TAG_OPERATION and
 * KMIP_OPERATION_CREATE), or "?" for a value the standard does not define
 * (a vendor's own).
 */
static inline const char *common_value_name(uint32_t tag, uint32_t value)
{
    const char *name = kmip_value_name(tag, value);
    return name != NULL ? name : "?";
}

/*
 * Says why a call failed: the kind of error, what happened, what the server
 * gave as its reason if it was the server that refused, and, when the
 * library knows, what may fix it. `error` may be null: the kind is in
 * `status` anyway.
 */
static inline void common_print_error(kmip_status status, const kmip_error *error)
{
    const char *kind = kmip_status_name(status);
    fprintf(stderr, "error (%s): %s\n", kind != NULL ? kind : "?",
            error != NULL ? kmip_error_message(error) : "no details");
    if (error == NULL) {
        return;
    }
    if (kmip_error_result_reason(error) != 0) {
        fprintf(stderr, "result reason: %s\n",
                common_value_name(KMIP_TAG_RESULT_REASON, kmip_error_result_reason(error)));
    }
    if (kmip_error_hint(error) != NULL) {
        fprintf(stderr, "hint: %s\n", kmip_error_hint(error));
    }
}

/* The same, for the end of a program: frees the error, gives the exit code. */
static inline int common_report(kmip_status status, kmip_error *error)
{
    common_print_error(status, error);
    kmip_error_free(error);
    return EXIT_FAILURE;
}

/*
 * What an example is: a function that uses a connection and says how it
 * went. If it fails, it leaves the details in `error` like the library does.
 */
typedef kmip_status (*common_example)(kmip_client *client, kmip_error **error);

/* Connects and runs an example, reporting its error if it fails. */
static inline int common_run(common_example example)
{
    kmip_options options = common_options();
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_connect(&options, &client, &error);
    if (status == KMIP_STATUS_OK) {
        status = example(client, &error);
    }
    kmip_client_free(client);
    return status == KMIP_STATUS_OK ? EXIT_SUCCESS : common_report(status, error);
}

/*
 * A copy of a text of a response, to keep after the response is freed. The
 * caller frees it with free().
 */
static inline char *common_copy(const char *text)
{
    char *copy = text != NULL ? strdup(text) : NULL;
    if (copy == NULL) {
        fprintf(stderr, "no text to copy, or no memory\n");
        exit(EXIT_FAILURE);
    }
    return copy;
}

/*
 * A copy of the identifier of an object, to keep after its response is freed.
 * All of it, and not only its text: a server of KMIP 3.0 may name its objects by
 * a *Reference*, and take nothing else back. The caller frees it with
 * common_free_id().
 */
static inline kmip_id common_copy_id(kmip_id id)
{
    id.text = common_copy(id.text);
    return id;
}

static inline void common_free_id(kmip_id id)
{
    free((char *)id.text);
}

/*
 * Why an object is revoked: the *Revocation Reason* structure, as an item
 * made from its code and message. The examples always give the same code;
 * `message` may be null. The caller frees it with kmip_item_free.
 */
static inline kmip_item *common_revocation_reason(const char *message)
{
    kmip_item *reason = kmip_item_revocation_reason(
        KMIP_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION, message);
    if (reason == NULL) {
        fprintf(stderr, "could not build the revocation reason\n");
        exit(EXIT_FAILURE);
    }
    return reason;
}

/*
 * Creates an AES key of 256 bits called `name` that may do what `usage`
 * says (KMIP_CRYPTOGRAPHIC_USAGE_MASK_*): Rust's
 * client.create_aes_key(256).name(name).usage(usage). `id` receives its
 * identifier, for the caller to free with common_free_id(). key_lifecycle.c does
 * the same field by field.
 */
static inline kmip_status common_create_aes_key(kmip_client *client, const char *name,
                                                uint32_t usage, kmip_id *id, kmip_error **error)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    kmip_status status = kmip_create_request_set_aes_key(&request, attributes, 256, error);
    if (status != KMIP_STATUS_OK) {
        kmip_attributes_free(attributes);
        return status;
    }
    if (!kmip_attributes_add_name(attributes, name, 0) || !kmip_attributes_add_usage(attributes, usage)) {
        fprintf(stderr, "could not build the attributes of the key\n");
        exit(EXIT_FAILURE);
    }
    kmip_create_response response = KMIP_CREATE_RESPONSE_INIT;
    status = kmip_create(client, &request, &response, error);
    if (status == KMIP_STATUS_OK) {
        *id = common_copy_id(response.unique_identifier);
    }
    kmip_response_free(&response);
    kmip_attributes_free(attributes);
    return status;
}

/* Activates an object: from then on it can be used. */
static inline kmip_status common_activate(kmip_client *client, kmip_id id, kmip_error **error)
{
    kmip_activate_request request = KMIP_ACTIVATE_REQUEST_INIT;
    request.unique_identifier = id;
    kmip_activate_response response = KMIP_ACTIVATE_RESPONSE_INIT;
    kmip_status status = kmip_activate(client, &request, &response, error);
    kmip_response_free(&response);
    return status;
}

/*
 * A new P-256 pair that signs, whose private key is Active: `ids` receives the
 * identifiers of the private key and of the public one, for the caller to free
 * with common_free_id(). A real program has those of its key in its settings.
 */
static inline kmip_status common_new_signing_pair(kmip_client *client, kmip_id ids[2],
                                                  kmip_error **error)
{
    kmip_attributes *common = kmip_attributes_new();
    kmip_attributes *of_private = kmip_attributes_new();
    kmip_attributes *of_public = kmip_attributes_new();
    kmip_create_key_pair_request request = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
    kmip_create_key_pair_response pair = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
    kmip_status status = kmip_create_key_pair_request_set_algorithm(
        &request, common, KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256, error);
    if (status == KMIP_STATUS_OK) {
        if (!kmip_attributes_add_item(common, kmip_item_cryptographic_domain_parameters(
                                              KMIP_RECOMMENDED_CURVE_P_256, 0)) ||
            !kmip_attributes_add_usage(of_private, KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN) ||
            !kmip_attributes_add_usage(of_public, KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY)) {
            fprintf(stderr, "could not build the attributes of the keys\n");
            exit(EXIT_FAILURE);
        }
        request.private_key_attributes = of_private;
        request.public_key_attributes = of_public;
        status = kmip_create_key_pair(client, &request, &pair, error);
    }
    if (status == KMIP_STATUS_OK) {
        ids[0] = common_copy_id(pair.private_key_unique_identifier);
        ids[1] = common_copy_id(pair.public_key_unique_identifier);
        status = common_activate(client, ids[0], error);
    }
    kmip_response_free(&pair);
    kmip_attributes_free(of_public);
    kmip_attributes_free(of_private);
    kmip_attributes_free(common);
    return status;
}

/*
 * Removes an object from the server whatever state it is in, so that an
 * example leaves nothing behind: kmip_retire revokes it if it is Active,
 * then destroys it. key_lifecycle.c shows the steps one by one. If the server
 * refuses that, it is asked again without a reason, which KMIP 3.0 lets a
 * *Deactivate* leave out. An identifier without text is accepted: an object
 * that was never created.
 */
static inline void common_retire(kmip_client *client, kmip_id id)
{
    if (id.text == NULL) {
        return;
    }
    kmip_item *reason = common_revocation_reason(NULL);
    kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
    kmip_error *error = NULL;
    if (kmip_retire(client, &id, reason, 0, &destroyed, &error) ==
        KMIP_STATUS_OK) {
        kmip_response_free(&destroyed);
    } else {
        kmip_deactivate_request deactivate = KMIP_DEACTIVATE_REQUEST_INIT;
        deactivate.unique_identifier = id;
        kmip_deactivate_response deactivated = KMIP_DEACTIVATE_RESPONSE_INIT;
        /* It may be out of use already: Destroy says it. */
        (void)kmip_deactivate(client, &deactivate, &deactivated, NULL);
        kmip_response_free(&deactivated);
        kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
        destroy.unique_identifier = id;
        if (kmip_destroy(client, &destroy, &destroyed, NULL) != KMIP_STATUS_OK) {
            fprintf(stderr, "could not destroy %s: %s\n", id.text,
                    error != NULL ? kmip_error_message(error) : "no details");
        }
        kmip_response_free(&destroyed);
        kmip_error_free(error);
    }
    kmip_item_free(reason);
}

/* A name no other run of the examples uses, written into `name`. */
static inline void common_unique_name(char *name, size_t size, const char *what)
{
    snprintf(name, size, "kmipkit-example-%s-%ld", what, portable_process());
}

/* Milliseconds of a clock that only goes forward, to measure how long. */
static inline double common_milliseconds(void)
{
    return portable_milliseconds();
}

#endif /* KMIPKIT_EXAMPLES_COMMON_H */
