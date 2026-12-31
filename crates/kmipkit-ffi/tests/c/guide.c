/*
 * The C the guide shows running (docs/c-abi.md and the pages of docs/c).
 *
 * Each part between a comment with its [name] and the comment that closes
 * it is in the guide to the letter: tests/c.rs fails if the two differ.
 * And tests/c.rs runs this file like abi.c, against the same server and
 * under the same sanitizers, so that what the guide says of memory is what
 * happens: what it says can be freed is freed here, what it says lives is
 * used here, and a leak fails the test.
 *
 * What a part prints after a line with a [name] is what the guide shows as
 * the output of that part. Some parts are shown only by what they print:
 * the failures of docs/c/troubleshooting.md, the refusals of
 * docs/c/messages.md and docs/c/vendors.md, the text of a trace.
 *
 * The environment is the one of abi.c: KMIP_TEST_PORT, KMIP_TEST_HTTPS_PORT,
 * KMIP_TEST_CA, KMIP_TEST_CERT, KMIP_TEST_KEY.
 */

/* strdup */
#define _POSIX_C_SOURCE 200809L

#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kmipkit.h"

static int failures = 0;

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__,  \
                    #condition);                                              \
            failures++;                                                       \
        }                                                                     \
    } while (0)

static const char *env(const char *name)
{
    const char *value = getenv(name);
    if (value == NULL) {
        fprintf(stderr, "%s is not set: run this through `cargo test -p kmipkit-ffi`\n", name);
        exit(2);
    }
    return value;
}

static uint16_t port(const char *name)
{
    return (uint16_t)atoi(env(name));
}

/* Says which part of the guide prints what follows. */
static void part(const char *name)
{
    printf("[%s]\n", name);
}

static void destroy(kmip_client *client, const char *id)
{
    kmip_destroy_request request = KMIP_DESTROY_REQUEST_INIT;
    request.unique_identifier.text = id;
    kmip_destroy_response response = KMIP_DESTROY_RESPONSE_INIT;
    CHECK(kmip_destroy(client, &request, &response, NULL) == KMIP_STATUS_OK);
    kmip_response_free(&response);
}

/* --- Connecting (docs/c/connecting.md) -------------------------------------- */

static kmip_client *connect_with_mutual_tls(void)
{
    const char *ca = env("KMIP_TEST_CA");
    const char *certificate = env("KMIP_TEST_CERT");
    const char *key = env("KMIP_TEST_KEY");
    uint16_t where = port("KMIP_TEST_PORT");
    /* [connect] */
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = where;                    /* 0 is 5696, the port of KMIP */
    options.ca_file = ca;                    /* who signed the server's certificate */
    options.certificate_file = certificate;  /* who this client is... */
    options.key_file = key;                  /* ...and the key that proves it */

    kmip_client *client = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_connect(&options, &client, &error);
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "%s: %s\n", kmip_status_name(status), kmip_error_message(error));
        if (kmip_error_hint(error) != NULL) {
            fprintf(stderr, "hint: %s\n", kmip_error_hint(error));
        }
        kmip_error_free(error);
    }
    /* [/connect] */
    CHECK(status == KMIP_STATUS_OK && client != NULL);
    return client;
}

static void the_version(kmip_client *client)
{
    part("version");
    /* [version] */
    /* One number: the major in the high byte, the minor in the low. */
    uint32_t version = kmip_client_version(client);
    printf("speaking KMIP %s\n", kmip_version_name(version)); /* "2.1": not freed */
    if (version >= KMIP_VERSION_2_1) {
        /* What only exists since 2.1 (Ping, for one) can be used. */
    }
    /* [/version] */
    CHECK(version == KMIP_VERSION_2_1);
}

static void what_the_server_speaks(kmip_client *client)
{
    kmip_error *error = NULL;
    part("discover");
    /* [discover] */
    kmip_discover_versions_request request = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
    kmip_discover_versions_response response = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
    if (kmip_discover_versions(client, &request, &response, &error) == KMIP_STATUS_OK) {
        for (size_t i = 0; i < response.protocol_versions.count; i++) {
            /* A Protocol Version is an item, read as one number: 2.1 is 0x0201. */
            uint32_t version = 0;
            if (kmip_item_get_protocol_version(response.protocol_versions.items[i], &version)) {
                printf("the server speaks KMIP %s\n", kmip_version_name(version));
            }
        }
    }
    kmip_response_free(&response);
    /* [/discover] */
    CHECK(error == NULL);
}

static void over_https_in_json(void)
{
    const char *ca = env("KMIP_TEST_CA");
    const char *certificate = env("KMIP_TEST_CERT");
    const char *key = env("KMIP_TEST_KEY");
    uint16_t https_port = port("KMIP_TEST_HTTPS_PORT");
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    part("https");
    /* [https] */
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = https_port;              /* the server's port for HTTPS */
    options.ca_file = ca;
    options.certificate_file = certificate;
    options.key_file = key;
    options.https = true;                   /* each message in an HTTPS POST request */
    options.https_path = "/kmip";           /* the default; say it if the server has another */
    options.encoding = KMIP_ENCODING_JSON;  /* or KMIP_ENCODING_XML; TTLV if not said */
    /* [/https] */
    CHECK(kmip_connect(&options, &client, &error) == KMIP_STATUS_OK);
    uint32_t version = kmip_client_version(client);
    printf("speaking KMIP %u.%u\n", (unsigned)(version >> 8), (unsigned)(version & 0xFF));
    CHECK(version == KMIP_VERSION_3_0);
    kmip_client_free(client);
    client = NULL;

    /* [versions] */
    /* Only these, the one of them the server prefers: KMIP 3.0 is still a draft. */
    static const uint32_t versions[] = {KMIP_VERSION_2_1, KMIP_VERSION_2_0};
    options.versions.items = versions;
    options.versions.count = 2;
    /* [/versions] */
    CHECK(kmip_connect(&options, &client, &error) == KMIP_STATUS_OK);
    version = kmip_client_version(client);
    printf("speaking KMIP %u.%u\n", (unsigned)(version >> 8), (unsigned)(version & 0xFF));
    CHECK(version == KMIP_VERSION_2_1);
    kmip_client_free(client);
    CHECK(error == NULL);
}

/* --- Memory (docs/c/memory.md) ---------------------------------------------- */

/* What the caller gives is only read during the call. Returns the key made. */
static char *what_the_caller_gives(kmip_client *client)
{
    kmip_error *error = NULL;
    /* [memory-request] */
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);

    char *name = strdup("a name the program built");
    kmip_attributes_add_name(attributes, name, 0);
    free(name); /* the list has its own copy */

    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes; /* the request points to the list: it owns nothing */

    kmip_create_response response = KMIP_CREATE_RESPONSE_INIT;
    kmip_status status = kmip_create(client, &request, &response, &error);
    kmip_attributes_free(attributes); /* the call returned: the library kept nothing of it */
    /* [/memory-request] */
    CHECK(status == KMIP_STATUS_OK && error == NULL);
    char *id = response.owner != NULL ? strdup(response.unique_identifier.text) : NULL;
    kmip_response_free(&response);
    return id;
}

/* What the library gives belongs to the response. */
static void what_a_response_owns(kmip_client *client, const char *id)
{
    kmip_error *error = NULL;
    part("memory-response");
    /* [memory-response] */
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = id;

    kmip_get_response response = KMIP_GET_RESPONSE_INIT; /* freeing it is right whatever happens */
    char *kept = NULL;
    if (kmip_get(client, &request, &response, &error) == KMIP_STATUS_OK) {
        /* These two point into the response. */
        const char *text = response.unique_identifier.text;
        const kmip_item *object = response.object;
        printf("%s is a %s\n", text, kmip_tag_name(kmip_item_tag(object)));
        /* What must outlive the response is copied. */
        kept = strdup(text);
    }
    kmip_response_free(&response); /* one call frees everything the fields point to */
    /* `text` and `object` are gone; `kept` is the program's, freed with free(). */
    /* [/memory-response] */
    CHECK(error == NULL && kept != NULL && strcmp(kept, id) == 0);
    free(kept);
    /* Freed once more, it has nothing left to free. */
    CHECK(response.owner == NULL);
    kmip_response_free(&response);
}

/* An error is an object of the caller. */
static void what_an_error_owns(kmip_client *client)
{
    part("memory-error");
    /* [memory-error] */
    kmip_error *error = NULL; /* always starts null */
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = "no-such-object";
    kmip_get_response response = KMIP_GET_RESPONSE_INIT;

    kmip_status status = kmip_get(client, &request, &response, &error);
    if (status != KMIP_STATUS_OK) {
        /* The texts belong to the error. */
        printf("%s: %s\n", kmip_status_name(status), kmip_error_message(error));
        kmip_error_free(error);
        error = NULL; /* before the variable is given to another call */
    }
    kmip_response_free(&response); /* nothing was written to it: nothing to free */
    /* [/memory-error] */
    CHECK(status == KMIP_STATUS_SERVER && response.owner == NULL);
}

/* What a getter returns belongs to the object it was got from. */
static void what_a_getter_returns(kmip_client *client, const char *id)
{
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = id;
    kmip_get_response response = KMIP_GET_RESPONSE_INIT;
    CHECK(kmip_get(client, &request, &response, NULL) == KMIP_STATUS_OK);
    part("memory-getters");
    /* [memory-getters] */
    /* An item inside another belongs to it, and that one to the response. */
    const kmip_item *block = kmip_item_child(response.object, KMIP_TAG_KEY_BLOCK);
    kmip_item *mine = kmip_item_clone(block); /* a copy the program owns */
    kmip_response_free(&response);            /* `block` is gone */

    uint32_t format = 0;
    kmip_item_get_enumeration(kmip_item_child(mine, KMIP_TAG_KEY_FORMAT_TYPE), &format);
    const char *name = kmip_value_name(KMIP_TAG_KEY_FORMAT_TYPE, format); /* null: a vendor's own */
    printf("key format: %s\n", name != NULL ? name : "?");
    kmip_item_free(mine);

    /* The text of an item, two ways. */
    kmip_item *group = kmip_item_text(KMIP_TAG_OBJECT_GROUP, "backups");
    kmip_bytes inside = kmip_item_get_text(group); /* in the item; no zero byte at its end */
    char *copy = kmip_item_copy_text(group);       /* C text, the program's */
    printf("%.*s, %s\n", (int)inside.len, (const char *)inside.data, copy);
    kmip_item_free(group);                         /* `inside` is gone; `copy` is not */
    kmip_string_free(copy);                        /* not free(): the library allocated it */
    /* [/memory-getters] */
    CHECK(format == KMIP_KEY_FORMAT_TYPE_RAW);
}

/* The two functions that take what they are given. */
static void what_the_library_takes(void)
{
    /* [memory-take] */
    kmip_item *parameters = kmip_item_structure(KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS);
    kmip_item *mode =
        kmip_item_enumeration(KMIP_TAG_BLOCK_CIPHER_MODE, KMIP_BLOCK_CIPHER_MODE_GCM);
    bool added = kmip_item_add(parameters, mode); /* `mode` is the structure's now */

    /* Also when it fails: what was given is freed, not handed back. */
    bool refused = !kmip_item_add(NULL, kmip_item_integer(KMIP_TAG_TAG_LENGTH, 16));

    kmip_attributes *attributes = kmip_attributes_new();
    added &= kmip_attributes_add_item(attributes, parameters); /* and `parameters` the list's */
    kmip_attributes_free(attributes); /* frees the list, the structure and the mode in it */
    /* [/memory-take] */
    CHECK(added && refused);
}

/* A buffer is the caller's, and is erased when freed. */
static void what_a_buffer_holds(kmip_client *client, const char *id)
{
    kmip_error *error = NULL;
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = id;
    kmip_get_response response = KMIP_GET_RESPONSE_INIT;
    CHECK(kmip_get(client, &request, &response, NULL) == KMIP_STATUS_OK);
    part("memory-buffer");
    /* [memory-buffer] */
    kmip_buffer key = KMIP_BUFFER_INIT;
    if (kmip_object_key_bytes(response.object, kmip_client_version(client), &key, &error) ==
        KMIP_STATUS_OK) {
        printf("%zu bytes of key\n", key.len);
    }
    kmip_response_free(&response); /* the buffer is a copy: it does not need the response */
    kmip_buffer_free(&key);        /* overwritten with zeros, then freed */
    /* `key` is empty again (its size kept): freeing it twice does nothing. */
    /* [/memory-buffer] */
    CHECK(error == NULL && key.data == NULL && key.len == 0);
    kmip_buffer_free(&key);
}

/* A response got from the results of a batch is an object of its own. */
static void what_a_batch_owns(kmip_client *client, const char *id)
{
    kmip_error *error = NULL;
    part("memory-batch");
    /* [memory-batch] */
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = id;

    kmip_batch *batch = kmip_batch_new(client); /* the client is the batch's for now */
    kmip_batch_results *results = NULL;
    kmip_get_response response = KMIP_GET_RESPONSE_INIT;
    size_t receipt = 0;
    if (kmip_batch_add_get(batch, &request, &receipt, &error) == KMIP_STATUS_OK &&
        kmip_batch_send(batch, &results, &error) == KMIP_STATUS_OK &&
        kmip_batch_get_get(results, receipt, &response, &error) == KMIP_STATUS_OK) {
        kmip_batch_results_free(results); /* the response does not need the results */
        results = NULL;
        printf("the batch read %s\n", response.unique_identifier.text);
    }
    kmip_response_free(&response);
    kmip_batch_results_free(results); /* null if it was freed above: accepted */
    kmip_batch_free(batch);           /* a batch is freed also after it was sent */
    /* [/memory-batch] */
    CHECK(error == NULL && response.owner == NULL);
}

#ifndef KMIP_NO_ASYNC

/* [memory-lent] */
struct outcome {
    char id[64];
    kmip_error *error;
};

static void on_created(void *user, kmip_status status, const void *response,
                       const kmip_error *error)
{
    struct outcome *outcome = user;
    if (status == KMIP_STATUS_OK) {
        /* Lent for this call only: copy what is kept, and do not free it. */
        const kmip_create_response *created = response;
        const char *id = created->unique_identifier.text;
        if ((size_t)snprintf(outcome->id, sizeof outcome->id, "%s", id) >= sizeof outcome->id) {
            outcome->id[0] = '\0'; /* no room for all of it: a part names nothing */
        }
    } else {
        outcome->error = kmip_error_clone(error); /* a copy the program frees */
    }
}
/* [/memory-lent] */

/* What a completion function receives is lent. */
static void what_is_lent(kmip_client *client, kmip_options options)
{
    kmip_async_pool *async_pool = NULL;
    CHECK(kmip_async_pool_new(&options, 1, NULL, &async_pool, NULL) == KMIP_STATUS_OK);
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    request.attributes = attributes;
    /* [memory-lent-use] */
    struct outcome outcome = {0};
    kmip_status status = kmip_async_create(async_pool, &request, on_created, &outcome, NULL);
    /* The request was read: it can go before the answer arrives. `outcome` cannot. */
    kmip_attributes_free(attributes);
    kmip_async_pool_free(async_pool); /* waits for the answer and for `on_created` */
    /* [/memory-lent-use] */
    CHECK(status == KMIP_STATUS_OK && outcome.error == NULL && outcome.id[0] != '\0');
    kmip_error_free(outcome.error);
    destroy(client, outcome.id);
}

#endif

/* --- Errors (docs/c/errors.md) ---------------------------------------------- */

/* [errors-report] */
static void report(kmip_status status, const kmip_error *error)
{
    /* The kind of failure: what a program decides by. */
    printf("status: %s\n", kmip_status_name(status));
    if (error == NULL) {
        return; /* the call was given no place for the details */
    }
    /* What happened, for a person: it starts with `KMIP server: ` or
     * `KMIPKit: `, where it comes from. */
    printf("message: %s\n", kmip_error_message(error));
    if (kmip_error_origin(error) == KMIP_ORIGIN_SERVER) {
        /* The server answered, and refused: its reason says why. */
        const char *reason =
            kmip_value_name(KMIP_TAG_RESULT_REASON, kmip_error_result_reason(error));
        printf("result reason: %s\n", reason != NULL ? reason : "none, or a vendor's own");
    } else {
        /* No KMIP answer to act on: the library's own failure, the
         * network's, TLS's, or the program's. */
        printf("from the library\n");
    }
    /* What may fix it, when the library can tell. */
    if (kmip_error_hint(error) != NULL) {
        printf("hint: %s\n", kmip_error_hint(error));
    }
    /* The technical detail, for whoever diagnoses it. */
    if (kmip_error_detail(error) != NULL) {
        printf("detail: %s\n", kmip_error_detail(error));
    }
    printf("nothing was sent: %s\n", kmip_error_nothing_was_sent(error) ? "true" : "false");
}
/* [/errors-report] */

static void the_errors(kmip_client *client, kmip_options options)
{
    kmip_error *error = NULL;
    kmip_get_response response = KMIP_GET_RESPONSE_INIT;

    /* The server refuses. */
    part("errors-server");
    kmip_get_request missing = KMIP_GET_REQUEST_INIT;
    missing.unique_identifier.text = "no-such-object";
    kmip_status status = kmip_get(client, &missing, &response, &error);
    report(status, error);
    CHECK(status == KMIP_STATUS_SERVER);
    /* [errors-origin] */
    if (kmip_error_origin(error) == KMIP_ORIGIN_SERVER) {
        /* The server answered: act on its Result Reason. */
    } else if (kmip_error_origin(error) == KMIP_ORIGIN_LIBRARY) {
        /* No answer to act on: the status says what failed. */
    }
    /* [/errors-origin] */
    CHECK(kmip_error_origin(error) == KMIP_ORIGIN_SERVER);
    /* [errors-reason] */
    if (status == KMIP_STATUS_SERVER &&
        kmip_error_result_reason(error) == KMIP_RESULT_REASON_ITEM_NOT_FOUND) {
        /* Not a failure for this program: there is no such object. */
    }
    /* [/errors-reason] */
    kmip_error_free(error);
    error = NULL;

    /* The library refuses: KMIP 2.1 has no way to name an object by its Name. */
    part("errors-version");
    kmip_get_request by_name = KMIP_GET_REQUEST_INIT;
    by_name.unique_identifier.kind = KMIP_ID_NAME;
    by_name.unique_identifier.text = "backups";
    status = kmip_get(client, &by_name, &response, &error);
    report(status, error);
    CHECK(status == KMIP_STATUS_INVALID_REQUEST && kmip_error_is_not_in_version(error));
    kmip_error_free(error);
    error = NULL;

    /* The program is wrong: a structure that did not start from its macro. */
    part("errors-argument");
    kmip_get_request zeroed;
    memset(&zeroed, 0, sizeof zeroed);
    status = kmip_get(client, &zeroed, &response, &error);
    report(status, error);
    CHECK(status == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;

    /* The server's certificate is not trusted: the hint says what to check. */
    part("errors-tls");
    kmip_client *never = NULL;
    options.ca_file = NULL;
    status = kmip_connect(&options, &never, &error);
    printf("status: %s\n", kmip_status_name(status));
    printf("origin: %s\n", kmip_error_origin(error) == KMIP_ORIGIN_LIBRARY ? "library" : "server");
    printf("hint: %s\n", kmip_error_hint(error));
    CHECK(status == KMIP_STATUS_TLS && never == NULL);
    CHECK(kmip_error_nothing_was_sent(error));
    kmip_error_free(error);
    CHECK(response.owner == NULL);
}

/* What the library says of a request it refuses before sending it. */
static void requests_refused_before_sending(kmip_client *client)
{
    kmip_error *error = NULL;
    kmip_create_response response = KMIP_CREATE_RESPONSE_INIT;

    /* An attribute whose value has the wrong type (docs/c/messages.md). */
    part("attribute-type");
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_status status = kmip_create(client, &request, &response, &error);
    printf("%s: %s\n", kmip_status_name(status), kmip_error_message(error));
    CHECK(status == KMIP_STATUS_INVALID_REQUEST && kmip_error_nothing_was_sent(error));
    kmip_error_free(error);
    error = NULL;
    kmip_attributes_free(attributes);

    /* A value of KMIP 3.0 on a connection of KMIP 2.1 (docs/c/vendors.md). */
    part("values-refused");
    attributes = kmip_attributes_new();
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_KEM_768);
    request.object_type = KMIP_OBJECT_TYPE_PRIVATE_KEY;
    request.attributes = attributes;
    status = kmip_create(client, &request, &response, &error);
    printf("%s: %s\n", kmip_status_name(status), kmip_error_message(error));
    CHECK(status == KMIP_STATUS_INVALID_REQUEST && kmip_error_is_not_in_version(error));
    kmip_error_free(error);
    kmip_attributes_free(attributes);
    CHECK(response.owner == NULL);
}

/* --- Vendors (docs/c/vendors.md) -------------------------------------------- */

static void a_vendors_names(void)
{
    kmip_error *error = NULL;
    part("naming");
    /* [naming] */
    static const char *const products[] = {"Cosmian KMS"};
    kmip_naming names = KMIP_NAMING_INIT;
    names.vendors.items = products;   /* whose names are understood when reading */
    names.vendors.count = 1;
    names.vendor_names = true;        /* and written, instead of hexadecimal */

    kmip_item *item = kmip_item_structure(KMIP_COSMIAN_TAG_CERTIFICATE_ATTRIBUTES);
    kmip_buffer json = KMIP_BUFFER_INIT;
    if (kmip_item_encode(item, KMIP_ENCODING_JSON, &names, &json, &error) ==
        KMIP_STATUS_OK) {
        printf("%.*s\n", (int)json.len, (const char *)json.data);
    }
    kmip_buffer_free(&json);

    /* Without the names. */
    if (kmip_item_encode(item, KMIP_ENCODING_JSON, NULL, &json, &error) == KMIP_STATUS_OK) {
        printf("%.*s\n", (int)json.len, (const char *)json.data);
    }
    kmip_buffer_free(&json);
    kmip_item_free(item);
    /* [/naming] */
    CHECK(error == NULL);
}

static void a_vendor_from_its_file(void)
{
    kmip_error *error = NULL;
    kmip_options options = KMIP_OPTIONS_INIT;
    const char *const vendor_file = env("KMIP_TEST_VENDOR");
    part("own-vendor");
    /* [own-vendor] */
    const char *acme = NULL; /* "Acme KMS", for as long as the program runs */
    if (kmip_vendor_load_file(vendor_file, &acme, &error) != KMIP_STATUS_OK) {
        fprintf(stderr, "%s\n", kmip_error_message(error));
        kmip_error_free(error);
        return;
    }
    const kmip_vendor products[] = {
        {.size = sizeof(kmip_vendor), .product = acme, .versioned = true, .major = 2, .minor = 1},
    };
    options.vendors.items = products;
    options.vendors.count = 1;

    const uint32_t rack = kmip_vendor_tag(acme, "RackPosition");
    const uint32_t tokenize = kmip_vendor_value(acme, KMIP_TAG_OPERATION, "Tokenize");
    printf("%06X %08X\n", rack, tokenize);
    /* [/own-vendor] */
    CHECK(error == NULL && options.vendors.count == 1);
}

/* --- Troubleshooting (docs/c/troubleshooting.md) ---------------------------- */

/* The status and the hint, without the message: where the message is the
 * system's or OpenSSL's, it differs from one machine to the next. */
static void status_and_hint(kmip_status status, const kmip_error *error)
{
    printf("status: %s\n", kmip_status_name(status));
    printf("hint: %s\n", kmip_error_hint(error) != NULL ? kmip_error_hint(error) : "none");
    printf("nothing was sent: %s\n", kmip_error_nothing_was_sent(error) ? "true" : "false");
}

/* Connects with `options` and prints how it failed; with `message`, the
 * message too. */
static void fails_to_connect(kmip_options options, bool message)
{
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_connect(&options, &client, &error);
    if (message) {
        report(status, error);
    } else {
        status_and_hint(status, error);
    }
    CHECK(status != KMIP_STATUS_OK && client == NULL);
    kmip_error_free(error);
}

static void what_goes_wrong(kmip_options options)
{
    uint16_t https_port = port("KMIP_TEST_HTTPS_PORT");

    /* The server's certificate does not have the name connected to. */
    part("trouble-name");
    kmip_options wrong_name = options;
    wrong_name.server_name = "kms.example.com";
    fails_to_connect(wrong_name, false);

    /* A key file that is not there. */
    part("trouble-files");
    kmip_options no_file = options;
    no_file.key_file = "missing.key";
    fails_to_connect(no_file, true);

    /* Nothing listens at the port. */
    part("trouble-refused");
    kmip_options nobody = options;
    nobody.port = 1;
    fails_to_connect(nobody, false);

    /* TTLV straight over TLS, to the port where the server takes HTTPS. */
    part("trouble-https-port");
    kmip_options not_https = options;
    not_https.port = https_port;
    not_https.timeout_ms = 1000;
    fails_to_connect(not_https, false);

    /* HTTPS, with a path the server does not have. */
    part("trouble-https-path");
    kmip_options wrong_path = options;
    wrong_path.port = https_port;
    wrong_path.https = true;
    wrong_path.https_path = "/kmip/2_1";
    fails_to_connect(wrong_path, true);

    /* Versions the server does not speak: this one cannot read the request. */
    part("trouble-versions");
    static const uint32_t others[] = {KMIP_VERSION_3_0, KMIP_VERSION_2_0};
    kmip_options other_versions = options;
    other_versions.versions.items = others;
    other_versions.versions.count = 2;
    fails_to_connect(other_versions, true);

    /* Every connection of the pool in use, for longer than it waits. */
    part("trouble-pool");
    kmip_options patient = options;
    patient.pool_wait_ms = 50;
    kmip_pool *pool = NULL;
    CHECK(kmip_pool_new(&patient, 1, &pool, NULL) == KMIP_STATUS_OK);
    kmip_client *held = NULL;
    CHECK(kmip_pool_acquire(pool, &held, NULL) == KMIP_STATUS_OK);
    kmip_client *second = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_pool_acquire(pool, &second, &error);
    report(status, error);
    CHECK(status == KMIP_STATUS_POOL_TIMEOUT && second == NULL);
    kmip_error_free(error);
    kmip_client_free(held);
    kmip_pool_free(pool);
}

/* --- Diagnostics (docs/c/diagnostics.md) ------------------------------------ */

/* Prints the text of a request and the message of its response. */
static void print_exchange(void *user, const kmip_event *event)
{
    (void)user;
    if (event->kind == KMIP_EVENT_REQUEST) {
        printf("%s\n", event->text);
    } else if (event->kind == KMIP_EVENT_RESPONSE) {
        printf("%s\n", event->message);
    }
}

static void the_text_of_a_trace(kmip_client *client, const char *id)
{
    part("trace-text");
    CHECK(kmip_client_set_trace(client, print_exchange, NULL, NULL) == KMIP_STATUS_OK);
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = id;
    kmip_get_response response = KMIP_GET_RESPONSE_INIT;
    CHECK(kmip_get(client, &request, &response, NULL) == KMIP_STATUS_OK);
    kmip_response_free(&response);
    CHECK(kmip_client_set_trace(client, NULL, NULL, NULL) == KMIP_STATUS_OK);
}

/* [trace] */
static void on_event(void *user, const kmip_event *event)
{
    FILE *log = user;
    /* The whole event as text, with no secret in it: what a log wants. */
    fprintf(log, "%s\n", event->text);
    /* Or its parts, for a program that counts or measures. */
    if (event->kind == KMIP_EVENT_RESPONSE && event->elapsed_us > 1000000) {
        fprintf(log, "slow: the server took %llu us\n", (unsigned long long)event->elapsed_us);
    }
}
/* [/trace] */

static void seeing_what_happens(kmip_options options)
{
    kmip_error *error = NULL;
    kmip_client *client = NULL;
    FILE *log = tmpfile();
    CHECK(log != NULL);
    /* [trace-set] */
    options.trace = on_event;
    options.trace_user = log; /* given back to `on_event` as `user` */
    /* [/trace-set] */
    CHECK(kmip_connect(&options, &client, &error) == KMIP_STATUS_OK);

    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_attributes_add_name(attributes, "backups", 0);
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;

    part("preview");
    /* [preview] */
    /* Can it be sent on this connection? Nothing is sent to find out. */
    kmip_status status =
        kmip_request_validate(client, KMIP_OPERATION_CREATE, &request, NULL, &error);
    /* The message, as it would travel. */
    char *text = NULL;
    if (status == KMIP_STATUS_OK) {
        status = kmip_request_preview(client, KMIP_OPERATION_CREATE, &request, NULL, &text,
                                      &error);
    }
    if (status == KMIP_STATUS_OK) {
        fputs(text, stdout); /* it ends with a new line */
        kmip_string_free(text);
    }
    /* [/preview] */
    CHECK(status == KMIP_STATUS_OK && error == NULL);

    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    CHECK(kmip_create(client, &request, &created, &error) == KMIP_STATUS_OK);
    kmip_attributes_free(attributes);
    char *id = strdup(created.unique_identifier.text);
    kmip_response_free(&created);

    part("raw");
    /* [raw] */
    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier.text = id;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    if (kmip_get(client, &get, &got, &error) == KMIP_STATUS_OK) {
        /* The message as it arrived, byte for byte: this one has the key in it. */
        printf("%zu bytes of TTLV\n", got.raw_ttlv.len);
    }
    kmip_response_free(&got);

    /* The payload as the server wrote it, without the library reading it. */
    kmip_item *payload = NULL;
    if (kmip_send_raw(client, KMIP_OPERATION_GET, &get, NULL, &payload, &error) ==
        KMIP_STATUS_OK) {
        char *described = kmip_item_describe(payload, NULL);
        fputs(described, stdout);
        kmip_string_free(described);
        kmip_item_free(payload);
    }
    /* [/raw] */
    CHECK(error == NULL);

    destroy(client, id);
    free(id);
    kmip_client_free(client);
    /* The trace was told the requests and the responses, and no key. */
    rewind(log);
    char line[512];
    int requests = 0, responses = 0, secrets = 0;
    while (fgets(line, sizeof line, log) != NULL) {
        requests += strncmp(line, "kmip: request", 13) == 0;
        responses += strncmp(line, "kmip: response", 14) == 0;
        secrets += strstr(line, "KeyMaterial") != NULL && strstr(line, "hidden") == NULL;
    }
    fclose(log);
    CHECK(requests >= 4 && responses == requests && secrets == 0);
}

/* --- Pools (docs/c/pools.md) ------------------------------------------------- */

/* [pool-worker] */
static void *worker(void *argument)
{
    kmip_pool *pool = argument; /* the pool is shared; a client is not */
    for (int i = 0; i < 3; i++) {
        kmip_client *client = NULL;
        kmip_error *error = NULL;
        /* Waits if every connection is in use. */
        if (kmip_pool_acquire(pool, &client, &error) != KMIP_STATUS_OK) {
            fprintf(stderr, "%s\n", kmip_error_message(error));
            kmip_error_free(error);
            return NULL;
        }
        /* One unit of work with it, as with any other client. */
        kmip_discover_versions_request request = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
        kmip_discover_versions_response response = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
        kmip_discover_versions(client, &request, &response, NULL);
        kmip_response_free(&response);
        /* Back to the pool, still connected. */
        kmip_client_free(client);
    }
    return NULL;
}
/* [/pool-worker] */

/* --- Checking requests before they leave (docs/c/request-hook.md) ---------- */

/* [hook-refuse] */
/* Refuses every Destroy: this program never destroys keys. */
static void no_destroy(void *user, const uint8_t *message, size_t len, kmip_verdict *verdict)
{
    (void)user;
    kmip_item *request = NULL;
    if (kmip_item_decode(KMIP_ENCODING_TTLV, message, len, NULL, &request, NULL) != KMIP_STATUS_OK) {
        kmip_verdict_refuse(verdict, "the request could not be read", NULL);
        return;
    }
    for (size_t i = 0; i < kmip_item_count(request); i++) {
        const kmip_item *item = kmip_item_at(request, i);
        uint32_t operation = 0;
        if (kmip_item_tag(item) == KMIP_TAG_BATCH_ITEM &&
            kmip_item_get_enumeration(kmip_item_child(item, KMIP_TAG_OPERATION), &operation) &&
            operation == KMIP_OPERATION_DESTROY) {
            kmip_verdict_refuse(verdict, "this program never destroys keys", NULL);
        }
    }
    kmip_item_free(request);
}
/* [/hook-refuse] */

/* [hook-fill] */
/* Puts the key of every Create in the group `user` points to, if the program did not say one. */
static void grouped(void *user, const uint8_t *message, size_t len, kmip_verdict *verdict)
{
    const char *group = user;
    kmip_item *request = NULL;
    if (kmip_item_decode(KMIP_ENCODING_TTLV, message, len, NULL, &request, NULL) != KMIP_STATUS_OK) {
        kmip_verdict_refuse(verdict, "the request could not be read", NULL);
        return;
    }
    bool added = false;
    for (size_t i = 0; i < kmip_item_count(request); i++) {
        kmip_item *item = kmip_item_at_mut(request, i);
        uint32_t operation = 0;
        if (kmip_item_tag(item) != KMIP_TAG_BATCH_ITEM ||
            !kmip_item_get_enumeration(kmip_item_child(item, KMIP_TAG_OPERATION), &operation) ||
            operation != KMIP_OPERATION_CREATE) {
            continue;
        }
        kmip_item *attributes = kmip_item_find_mut(item, KMIP_TAG_ATTRIBUTES);
        if (attributes != NULL && kmip_item_child(attributes, KMIP_TAG_OBJECT_GROUP) == NULL) {
            added |= kmip_item_add(attributes, kmip_item_text(KMIP_TAG_OBJECT_GROUP, group));
        }
    }
    if (added) {
        kmip_buffer filled = KMIP_BUFFER_INIT;
        kmip_error *error = NULL;
        if (kmip_item_encode(request, KMIP_ENCODING_TTLV, NULL, &filled, &error) == KMIP_STATUS_OK) {
            /* Read before this returns: the buffer is freed right after. */
            kmip_verdict_fill(verdict, filled.data, filled.len, NULL);
        } else {
            kmip_verdict_refuse(verdict, kmip_error_message(error), NULL);
            kmip_error_free(error);
        }
        kmip_buffer_free(&filled);
    }
    kmip_item_free(request);
}
/* [/hook-fill] */

static void checking_requests(kmip_options options)
{
    kmip_error *error = NULL;
    kmip_client *client = NULL;
    /* [hook-set] */
    options.request_hook = grouped;
    options.request_hook_user = "by-policy"; /* given back to `grouped` as `user` */
    /* [/hook-set] */
    CHECK(kmip_connect(&options, &client, &error) == KMIP_STATUS_OK);

    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;

    /* What would be sent is what the hook says: the group is in it. */
    char *text = NULL;
    CHECK(kmip_request_preview(client, KMIP_OPERATION_CREATE, &request, NULL, &text, &error) ==
          KMIP_STATUS_OK);
    CHECK(text != NULL && strstr(text, "by-policy") != NULL);
    kmip_string_free(text);

    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    CHECK(kmip_create(client, &request, &created, &error) == KMIP_STATUS_OK);
    kmip_attributes_free(attributes);
    char *id = strdup(created.unique_identifier.text);
    kmip_response_free(&created);

    part("hook-refused");
    /* [hook-change] */
    /* From now on, every Destroy of this client is refused before it leaves. */
    kmip_status status = kmip_client_set_request_hook(client, no_destroy, NULL, &error);
    kmip_destroy_request destroying = KMIP_DESTROY_REQUEST_INIT;
    destroying.unique_identifier.text = id;
    kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) { /* without the hook, this would destroy the key */
        status = kmip_destroy(client, &destroying, &destroyed, &error);
    }
    if (status != KMIP_STATUS_OK) {
        /* REFUSED: nothing was sent, and the hook's reason is in the message. */
        printf("%s: %s\n", kmip_status_name(status), kmip_error_message(error));
        kmip_error_free(error);
        error = NULL;
    }
    kmip_response_free(&destroyed);
    /* [/hook-change] */
    CHECK(status == KMIP_STATUS_REFUSED);

    /* A null hook stops asking: the key can go. */
    CHECK(kmip_client_set_request_hook(client, NULL, NULL, &error) == KMIP_STATUS_OK);
    destroy(client, id);
    free(id);
    kmip_client_free(client);
}

static void several_threads(kmip_options options)
{
    kmip_error *error = NULL;
    part("pool");
    /* [pool] */
    kmip_pool *pool = NULL;
    /* At most four connections, opened when first needed. */
    if (kmip_pool_new(&options, 4, &pool, &error) == KMIP_STATUS_OK) {
        pthread_t threads[8];
        for (int i = 0; i < 8; i++) {
            pthread_create(&threads[i], NULL, worker, pool);
        }
        for (int i = 0; i < 8; i++) {
            pthread_join(threads[i], NULL);
        }
        printf("a pool of %zu connections\n", kmip_pool_size(pool));
        /* Once every client it lent has been freed. */
        kmip_pool_free(pool);
    }
    /* [/pool] */
    CHECK(error == NULL);
}

#ifndef KMIP_NO_ASYNC

/* [async-functions] */
struct tally {
    pthread_mutex_t lock;
    const kmip_async_pool *pool;
    int created;
    int destroyed;
    int failed;
};

static void count(struct tally *tally, int *what)
{
    /* The functions run on the pool's thread; the program reads on its own. */
    pthread_mutex_lock(&tally->lock);
    (*what)++;
    pthread_mutex_unlock(&tally->lock);
}

static void on_key_destroyed(void *user, kmip_status status, const void *response,
                             const kmip_error *error)
{
    struct tally *tally = user;
    (void)response;
    (void)error;
    count(tally, status == KMIP_STATUS_OK ? &tally->destroyed : &tally->failed);
}

static void on_key_created(void *user, kmip_status status, const void *response,
                           const kmip_error *error)
{
    struct tally *tally = user;
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "%s\n", kmip_error_message(error));
        count(tally, &tally->failed);
        return;
    }
    count(tally, &tally->created);
    /* A completion function may give the pool more to do. */
    const kmip_create_response *created = response;
    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier = created->unique_identifier;
    if (kmip_async_destroy(tally->pool, &destroy, on_key_destroyed, tally, NULL) !=
        KMIP_STATUS_OK) {
        count(tally, &tally->failed);
    }
}
/* [/async-functions] */

static void without_waiting(kmip_options options)
{
    kmip_error *error = NULL;
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    part("async");
    /* [async] */
    kmip_async_pool *async_pool = NULL;
    /* Opens the first of at most four connections, and starts the thread. */
    if (kmip_async_pool_new(&options, 4, NULL, &async_pool, &error) == KMIP_STATUS_OK) {
        struct tally tally = {.pool = async_pool};
        pthread_mutex_init(&tally.lock, NULL);
        for (int i = 0; i < 20; i++) {
            /* Returns as soon as the request is read. */
            if (kmip_async_create(async_pool, &request, on_key_created, &tally, &error) !=
                KMIP_STATUS_OK) {
                /* Not sent, and `on_key_created` will not be called for it. */
                kmip_error_free(error);
                error = NULL;
            }
        }
        /* Waits for every answer, and for the functions they call. */
        kmip_async_pool_free(async_pool);
        printf("%d created, %d destroyed, %d failed\n", tally.created, tally.destroyed,
               tally.failed);
        pthread_mutex_destroy(&tally.lock);
    }
    /* [/async] */
    kmip_attributes_free(attributes);
    CHECK(error == NULL);
}

#endif

/* The groups offered and the one agreed on (docs/c/connecting.md). */
static void the_groups(kmip_options options)
{
    options.groups = "secp384r1";
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    CHECK(kmip_connect(&options, &client, &error) == KMIP_STATUS_OK);
    char *version = kmip_client_copy_tls_detail(client, KMIP_TLS_DETAIL_VERSION);
    char *suite = kmip_client_copy_tls_detail(client, KMIP_TLS_DETAIL_CIPHER_SUITE);
    char *group = kmip_client_copy_tls_detail(client, KMIP_TLS_DETAIL_GROUP);
    CHECK(version != NULL && strcmp(version, "TLSv1.3") == 0);
    CHECK(suite != NULL);
    CHECK(group != NULL && strcmp(group, "secp384r1") == 0);
    CHECK(kmip_client_copy_tls_detail(client, 99) == NULL);
    CHECK(kmip_client_copy_tls_detail(NULL, KMIP_TLS_DETAIL_GROUP) == NULL);
    kmip_string_free(version);
    kmip_string_free(suite);
    kmip_string_free(group);
    kmip_client_free(client);

    options.groups = "NO-SUCH-GROUP";
    client = NULL;
    CHECK(kmip_connect(&options, &client, &error) == KMIP_STATUS_CONFIGURATION);
    CHECK(client == NULL);
    kmip_error_free(error);
}

/* Connects with the options and gives the status and, in `message`, what the
 * error says ("" without one). */
static kmip_status connects(const kmip_options *options, char *message, size_t size)
{
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_connect(options, &client, &error);
    snprintf(message, size, "%s", error == NULL ? "" : kmip_error_message(error));
    CHECK((client != NULL) == (status == KMIP_STATUS_OK));
    kmip_client_free(client);
    kmip_error_free(error);
    return status;
}

/* The signatures accepted: the server of the tests has a key on P-256. */
static void the_signature_algorithms(kmip_options options)
{
    char said[1024];
    options.signature_algorithms = "ecdsa_secp256r1_sha256";
    CHECK(connects(&options, said, sizeof(said)) == KMIP_STATUS_OK);
    options.signature_algorithms = "rsa_pss_rsae_sha256";
    CHECK(connects(&options, said, sizeof(said)) == KMIP_STATUS_TLS);
    options.signature_algorithms = "ecdsa_secp256r1_sha256:NO-SUCH-NAME";
    CHECK(connects(&options, said, sizeof(said)) == KMIP_STATUS_CONFIGURATION);
    CHECK(strstr(said, "\"NO-SUCH-NAME\"") != NULL);
}

/* The lists that say whether the server's certificate was revoked. */
static void the_revocation_lists(kmip_options options)
{
    char said[1024];
    options.crl_file = getenv("KMIP_TEST_CRL");
    CHECK(connects(&options, said, sizeof(said)) == KMIP_STATUS_OK);
    options.crl_file = getenv("KMIP_TEST_REVOKED_CRL");
    CHECK(connects(&options, said, sizeof(said)) == KMIP_STATUS_TLS);
    CHECK(strstr(said, "certificate revoked") != NULL);
    options.crl_file = "no-such.crl";
    CHECK(connects(&options, said, sizeof(said)) == KMIP_STATUS_CONFIGURATION);
    CHECK(strstr(said, "no-such.crl") != NULL);
}

/* The text of a file, as a program that has it in memory gives it. */
static kmip_bytes contents(const char *path, uint8_t *place, size_t size)
{
    FILE *file = fopen(path, "rb");
    kmip_bytes read = {place, file == NULL ? 0 : fread(place, 1, size, file)};
    if (file != NULL) {
        fclose(file);
    }
    CHECK(read.len > 0 && read.len < size);
    return read;
}

/* The same lists, as bytes: alone and beside a file. */
static void common_revocation_lists_from_text(kmip_options options)
{
    char said[1024];
    uint8_t list[4096];
    options.crl_pem = contents(getenv("KMIP_TEST_CRL"), list, sizeof(list));
    CHECK(connects(&options, said, sizeof(said)) == KMIP_STATUS_OK);
    options.crl_file = getenv("KMIP_TEST_CRL");
    CHECK(connects(&options, said, sizeof(said)) == KMIP_STATUS_OK);
    options.crl_file = NULL;
    options.crl_pem = contents(getenv("KMIP_TEST_REVOKED_CRL"), list, sizeof(list));
    CHECK(connects(&options, said, sizeof(said)) == KMIP_STATUS_TLS);
    CHECK(strstr(said, "certificate revoked") != NULL);
    options.crl_pem = (kmip_bytes){NULL, 0};
    const char *files[] = {getenv("KMIP_TEST_CRL")};
    options.crl_files.items = files;
    options.crl_files.count = 1;
    CHECK(connects(&options, said, sizeof(said)) == KMIP_STATUS_OK);
    files[0] = getenv("KMIP_TEST_REVOKED_CRL");
    CHECK(connects(&options, said, sizeof(said)) == KMIP_STATUS_TLS);
    CHECK(strstr(said, "certificate revoked") != NULL);
}

/* A certificate with its name in the Common Name alone. */
static void common_server_named_by_its_common_name(kmip_options options)
{
    char said[1024];
    options.host = "127.0.0.1";
    options.port = (uint16_t)atoi(getenv("KMIP_TEST_COMMON_NAME_PORT"));
    options.server_name = "kms.example.com";
    CHECK(connects(&options, said, sizeof(said)) == KMIP_STATUS_OK);
    options.require_subject_alt_name = true;
    CHECK(connects(&options, said, sizeof(said)) == KMIP_STATUS_TLS);
    CHECK(strstr(said, "Subject Alternative Name") != NULL);
}

/* Which setting kmip_options_check_tls says is wrong, "" for none. */
static void checked(const kmip_options *options, const char *setting)
{
    kmip_error *error = NULL;
    kmip_status status = kmip_options_check_tls(options, &error);
    CHECK((status == KMIP_STATUS_OK) == (*setting == 0));
    CHECK((status == KMIP_STATUS_CONFIGURATION) == (*setting != 0));
    const kmip_error_values *values = error == NULL ? NULL : kmip_error_get_values(error);
    const char *said = values == NULL ? "" : values->setting;
    if (strcmp(said, setting) != 0) {
        fprintf(stderr, "\"%s\", not \"%s\": %s\n", said, setting, kmip_error_message(error));
        failures++;
    }
    if (error != NULL) {
        CHECK(strstr(kmip_error_message(error), "hunter2") == NULL);
        CHECK(kmip_error_nothing_was_sent(error));
    }
    kmip_error_free(error);
}

static void common_tls_checked_without_connecting(kmip_options options)
{
    /* The host is not looked at. */
    options.host = NULL;
    checked(&options, "");
    kmip_options wrong = options;
    wrong.ca_file = "no-such-file.pem";
    checked(&wrong, "ca_file");
    wrong = options;
    wrong.certificate_file = "no-such-file.pem";
    checked(&wrong, "certificate_file");
    wrong = options;
    wrong.key_file = getenv("KMIP_TEST_SERVER_KEY"); /* of another certificate */
    checked(&wrong, "key_file");
    wrong.key_file = getenv("KMIP_TEST_ENCRYPTED_KEY");
    checked(&wrong, "key_passphrase");
    wrong.key_passphrase = "hunter2";
    checked(&wrong, "key_passphrase");
    wrong.key_passphrase = getenv("KMIP_TEST_KEY_PASSPHRASE");
    checked(&wrong, "");
    wrong = options;
    wrong.cipher_list = "NO-SUCH-CIPHER";
    checked(&wrong, "cipher_list");
    wrong = options;
    wrong.groups = "NO-SUCH-GROUP";
    checked(&wrong, "groups");
    wrong = options;
    wrong.minimum_tls_version = KMIP_TLS_1_3;
    wrong.maximum_tls_version = KMIP_TLS_1_2;
    checked(&wrong, "maximum_tls_version");
    wrong = options;
    wrong.crl_file = getenv("KMIP_TEST_CRL");
    wrong.crl_pem.data = (const uint8_t *)"not a list";
    wrong.crl_pem.len = 10;
    checked(&wrong, "crl_pem");

    /* What is not of the values of the fields is another failure. */
    kmip_error *error = NULL;
    wrong = options;
    wrong.key_file = NULL;
    CHECK(kmip_options_check_tls(&wrong, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    CHECK(kmip_options_check_tls(NULL, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
}

int main(void)
{
    kmip_client *client = connect_with_mutual_tls();
    if (client == NULL) {
        return 1;
    }
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = port("KMIP_TEST_PORT");
    options.ca_file = env("KMIP_TEST_CA");
    options.certificate_file = env("KMIP_TEST_CERT");
    options.key_file = env("KMIP_TEST_KEY");
    options.timeout_ms = 10000;

    the_version(client);
    what_the_server_speaks(client);
    over_https_in_json();

    char *id = what_the_caller_gives(client);
    if (id != NULL) {
        what_a_response_owns(client, id);
        what_an_error_owns(client);
        what_a_getter_returns(client, id);
        what_the_library_takes();
        what_a_buffer_holds(client, id);
        what_a_batch_owns(client, id);
        the_text_of_a_trace(client, id);
        destroy(client, id);
        free(id);
    }
#ifndef KMIP_NO_ASYNC
    what_is_lent(client, options);
#endif
    the_errors(client, options);
    requests_refused_before_sending(client);
    a_vendors_names();
    a_vendor_from_its_file();
    what_goes_wrong(options);
    seeing_what_happens(options);
    checking_requests(options);
    the_groups(options);
    the_signature_algorithms(options);
    the_revocation_lists(options);
    common_revocation_lists_from_text(options);
    common_server_named_by_its_common_name(options);
    common_tls_checked_without_connecting(options);
    several_threads(options);
#ifndef KMIP_NO_ASYNC
    without_waiting(options);
#endif
    kmip_client_free(client);

    if (failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    return 0;
}
