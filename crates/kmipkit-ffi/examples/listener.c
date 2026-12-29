/*
 * Be the end a KMIP server sends requests to: accept the connections it
 * opens and answer its *Put*, *Notify*, *Query* and *Discover Versions*.
 *
 * A server pushes objects (*Put*) and tells that attributes changed
 * (*Notify*) to clients that listen for it. The program says what to do
 * with those two; the library answers the rest and writes the responses.
 *
 *   KMIP_LISTEN=0.0.0.0:5696 KMIP_CERT=client.pem KMIP_KEY=client.key KMIP_CA=kms-ca.pem \
 *       ./listener
 *
 *   KMIP_LISTEN            Address and port to listen on.          127.0.0.1:5696
 *   KMIP_CERT, KMIP_KEY    PEM files with the certificate this     required
 *                          end presents and its key.
 *   KMIP_CA                PEM file with the authority that        required
 *                          signed the certificates of the servers
 *                          to accept.
 *   KMIP_SERVER_NAME       The name their certificate must be for. any of that
 *                                                                  authority
 *
 * It runs until it is stopped. Like quickstart.c, it uses nothing of the
 * other examples.
 */

#ifdef _WIN32
#define _CRT_SECURE_NO_WARNINGS /* getenv, for the C library of Windows */
#endif

#include <stdio.h>
#include <stdlib.h>

#include "kmipkit.h"

static const char *name_or(const char *name, const char *otherwise)
{
    return name != NULL ? name : otherwise;
}

/*
 * What this program does with what a server sends: it prints it. A real
 * one would store the object, or drop its copy of what changed. Each
 * function returns 0 to accept the request, or the Result Reason
 * (KMIP_RESULT_REASON_*) to refuse it with.
 */
static uint32_t on_put(void *user, const kmip_put_request *put, kmip_refusal *refusal)
{
    (void)user;
    (void)refusal;
    /*
     * `put->object` holds the key material. Like everything the request
     * points to, it lives only during this call (the library erases it
     * afterwards): what is to be kept is copied here.
     */
    kmip_bytes key = kmip_item_get_bytes(kmip_item_find(put->object, KMIP_TAG_KEY_MATERIAL));
    printf("put: %s (%s, %s, %zu bytes of key)\n", name_or(put->unique_identifier.text, "?"),
           name_or(kmip_value_name(KMIP_TAG_PUT_FUNCTION, put->put_function), "?"),
           name_or(kmip_tag_name(kmip_item_tag(put->object)), "?"), key.len);
    fflush(stdout);
    /* Returning 0 tells the server we have it. */
    return 0;
}

static uint32_t on_notify(void *user, const kmip_notify_request *notification,
                          kmip_refusal *refusal)
{
    (void)user;
    (void)refusal;
    printf("notify: %s (%zu attributes changed, %zu deleted)\n",
           name_or(notification->unique_identifier.text, "?"),
           kmip_attributes_count(notification->attributes),
           notification->deleted_attributes.count);
    fflush(stdout);
    return 0;
}

static const char *required(const char *name)
{
    const char *value = getenv(name);
    if (value == NULL) {
        fprintf(stderr, "error: %s is not set\n", name);
        exit(EXIT_FAILURE);
    }
    return value;
}

int main(void)
{
    /*
     * Like any TLS server, the listener presents a certificate. It accepts
     * only servers whose own certificate is signed by the authority given
     * and, if that authority signs others too, is for the name of the server:
     * what arrives here is key material to trust.
     */
    kmip_listener_options options = KMIP_LISTENER_OPTIONS_INIT;
    options.address = name_or(getenv("KMIP_LISTEN"), "127.0.0.1:5696");
    options.certificate_file = required("KMIP_CERT");
    options.key_file = required("KMIP_KEY");
    options.ca_file = required("KMIP_CA");
    const char *server_name = getenv("KMIP_SERVER_NAME");
    if (server_name != NULL) {
        options.server_names.items = &server_name;
        options.server_names.count = 1;
    }

    kmip_listener *listener = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_listener_bind(&options, &listener, &error);
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "error: %s\n", name_or(kmip_error_message(error), "no details"));
        kmip_error_free(error);
        return EXIT_FAILURE;
    }
    /* The port is the one asked for, or the one the system chose for port 0. */
    printf("listening on %s (port %u)\n", options.address,
           (unsigned)kmip_listener_port(listener));
    fflush(stdout);

    /* on_query is left null: the library answers Query itself. */
    kmip_handler handler = KMIP_HANDLER_INIT;
    handler.on_put = on_put;
    handler.on_notify = on_notify;
    for (;;) {
        kmip_connection *connection = NULL;
        status = kmip_listener_accept(listener, &connection, &error);
        if (status == KMIP_STATUS_TIMEOUT || status == KMIP_STATUS_TLS) {
            /* Nobody connected in the accept timeout (5 minutes unless told
             * otherwise), or a peer that was not accepted: the listener is
             * still usable, accept again. */
            if (status == KMIP_STATUS_TLS) {
                fprintf(stderr, "not accepted: %s\n", name_or(kmip_error_message(error), "?"));
            }
            kmip_error_free(error);
            error = NULL;
            continue;
        }
        if (status != KMIP_STATUS_OK) {
            /* KMIP_STATUS_LISTENER_CLOSED: another thread closed it, the end
             * of accepting; anything else is a failure. */
            break;
        }
        char *peer = kmip_connection_peer(connection);
        printf("connection from %s\n", name_or(peer, "?"));
        fflush(stdout);
        kmip_string_free(peer);

        /* Answers every request until the server closes the connection. */
        uint32_t how = 0;
        status = kmip_connection_serve(connection, &handler, &how, &error);
        if (status == KMIP_STATUS_OK) {
            printf("the connection ended: %s\n",
                   how == KMIP_SERVE_END_ROLES_RESTORED ? "RolesRestored" : "Closed");
            fflush(stdout);
        } else {
            fprintf(stderr, "the connection failed: %s\n",
                    name_or(kmip_error_message(error), "?"));
            kmip_error_free(error);
            error = NULL;
        }
        kmip_connection_free(connection);
    }

    int closed = status == KMIP_STATUS_LISTENER_CLOSED;
    if (!closed) {
        fprintf(stderr, "error: %s\n", name_or(kmip_error_message(error), "no details"));
    }
    kmip_error_free(error);
    kmip_listener_free(listener);
    return closed ? EXIT_SUCCESS : EXIT_FAILURE;
}
