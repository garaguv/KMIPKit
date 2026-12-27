/*
 * The library's logs, used from C: run by tests/c.rs with the environment
 * of abi.c (KMIP_TEST_PORT, KMIP_TEST_CA, KMIP_TEST_CERT, KMIP_TEST_KEY) and
 * with KMIPKIT_LOG and KMIPKIT_LOG_FILE as each run of the test sets them.
 *
 * It prints the level the environment left the logs at, makes a key's
 * whole life on the server (what the environment logs, where it says),
 * then takes the logs over with kmip_log_set, which wins over the
 * environment, and checks what reaches its function: from several threads
 * at once, at every level, never a secret, and nothing once turned off.
 */

/* strdup */
#define _POSIX_C_SOURCE 200809L

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kmipkit.h"

/* The threads of a test count in it too. */
static _Atomic int failures = 0;

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__,  \
                    #condition);                                              \
            failures++;                                                       \
        }                                                                     \
    } while (0)

#define OK(call)                                                              \
    do {                                                                      \
        kmip_error *error = NULL;                                             \
        kmip_status status = (call);                                          \
        if (status != KMIP_STATUS_OK) {                                       \
            fprintf(stderr, "%s:%d: %s -> %s: %s\n", __FILE__, __LINE__,      \
                    #call, kmip_status_name(status),                          \
                    error ? kmip_error_message(error) : "(no details)");      \
            failures++;                                                       \
        }                                                                     \
        kmip_error_free(error);                                               \
    } while (0)

/* What must never be in a line. */
static const char PASSWORD[] = "a-password-that-must-not-leak";
static const char PLAINTEXT[] = "PLAINTEXT-THAT-MUST-NOT-LEAK";

static const char *env(const char *name)
{
    const char *value = getenv(name);
    if (value == NULL) {
        fprintf(stderr, "%s is not set: run this through `cargo test -p kmipkit-ffi`\n", name);
        exit(2);
    }
    return value;
}

static kmip_options options(void)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = (uint16_t)atoi(env("KMIP_TEST_PORT"));
    options.ca_file = env("KMIP_TEST_CA");
    options.certificate_file = env("KMIP_TEST_CERT");
    options.key_file = env("KMIP_TEST_KEY");
    options.username = "logs";
    options.password = PASSWORD;
    options.timeout_ms = 10000;
    options.pool_wait_ms = 10000;
    return options;
}

/* What the function of the logs received. */
struct lines {
    pthread_mutex_t lock;
    int count;
    int at[6];
    int without_ids;
    int not_the_library;
    int secrets;
    int refusals;
    int retries_off;
    int not_added;
};

static void on_line(void *context, uint32_t level, const char *target, const char *text)
{
    struct lines *lines = context;
    pthread_mutex_lock(&lines->lock);
    lines->count++;
    if (level < 6) {
        lines->at[level]++;
    }
    if (strncmp(text, "conn=", 5) != 0) {
        lines->without_ids++;
    }
    if (strncmp(target, "kmipkit::", 9) != 0) {
        lines->not_the_library++;
    }
    if (strstr(text, PASSWORD) != NULL || strstr(text, PLAINTEXT) != NULL) {
        lines->secrets++;
    }
    if (level == KMIP_LOG_ERROR && strstr(text, "KMIP server: Get refused") != NULL) {
        lines->refusals++;
    }
    if (level == KMIP_LOG_WARN && strstr(text, "retry: attempts is 0") != NULL) {
        lines->retries_off++;
    }
    if (level == KMIP_LOG_WARN &&
        (strstr(text, "Object Group was not added to a list of attributes: the text is not UTF-8") ||
         strstr(text, "an item was not added to Key Block: it is null"))) {
        lines->not_added++;
    }
    pthread_mutex_unlock(&lines->lock);
}

/* A key's whole life, and a Get the server refuses. */
static void lifecycle(kmip_client *client, const char *name)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_attributes_add_integer(
        attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
        KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT | KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);
    kmip_attributes_add_name(attributes, name, 0);
    kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
    create.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    create.attributes = attributes;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    OK(kmip_create(client, &create, &created, &error));
    kmip_attributes_free(attributes);
    if (created.owner == NULL) {
        return;
    }
    char *id = strdup(created.unique_identifier.text);
    kmip_response_free(&created);

    kmip_activate_request activate = KMIP_ACTIVATE_REQUEST_INIT;
    activate.unique_identifier.text = id;
    kmip_activate_response activated = KMIP_ACTIVATE_RESPONSE_INIT;
    OK(kmip_activate(client, &activate, &activated, &error));
    kmip_response_free(&activated);

    kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
    encrypt.unique_identifier.text = id;
    encrypt.data.data = (const uint8_t *)PLAINTEXT;
    encrypt.data.len = strlen(PLAINTEXT);
    kmip_encrypt_response encrypted = KMIP_ENCRYPT_RESPONSE_INIT;
    OK(kmip_encrypt(client, &encrypt, &encrypted, &error));
    kmip_response_free(&encrypted);

    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier.text = "no-such-object";
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    kmip_error *refused = NULL;
    CHECK(kmip_get(client, &get, &got, &refused) == KMIP_STATUS_SERVER);
    CHECK(kmip_error_origin(refused) == KMIP_ORIGIN_SERVER);
    kmip_error_free(refused);

    kmip_item *reason =
        kmip_item_revocation_reason(KMIP_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION, NULL);
    kmip_revoke_request revoke = KMIP_REVOKE_REQUEST_INIT;
    revoke.unique_identifier.text = id;
    revoke.revocation_reason = reason;
    kmip_revoke_response revoked = KMIP_REVOKE_RESPONSE_INIT;
    OK(kmip_revoke(client, &revoke, &revoked, &error));
    kmip_response_free(&revoked);
    kmip_item_free(reason);

    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier.text = id;
    kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
    OK(kmip_destroy(client, &destroy, &destroyed, &error));
    kmip_response_free(&destroyed);
    free(id);
}

static void *worker(void *pool)
{
    char name[32]; /* of this thread: in KMIP a name is of one object only */
    snprintf(name, sizeof name, "logs-%p", (void *)name);
    kmip_client *client = NULL;
    OK(kmip_pool_get(pool, &client, &error));
    if (client != NULL) {
        lifecycle(client, name);
        kmip_client_free(client);
    }
    return NULL;
}

int main(void)
{
    /* What the environment said, before anything else is asked. */
    printf("level at start: %u\n", kmip_log_level());

    kmip_options opts = options();
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    if (client != NULL) {
        lifecycle(client, "logs-environment");
        kmip_client_free(client);
    }

    /* The program takes the logs over: the environment's file gets no
     * more, the function gets everything, from several threads. */
    struct lines lines = {.lock = PTHREAD_MUTEX_INITIALIZER};
    CHECK(kmip_log_set(KMIP_LOG_TRACE, on_line, &lines) == KMIP_STATUS_OK);
    CHECK(kmip_log_level() == KMIP_LOG_TRACE);
    kmip_pool *pool = NULL;
    OK(kmip_pool_new(&opts, 2, &pool, &error));
    pthread_t workers[4];
    for (int i = 0; i < 4; i++) {
        pthread_create(&workers[i], NULL, worker, pool);
    }
    for (int i = 0; i < 4; i++) {
        pthread_join(workers[i], NULL);
    }
    kmip_pool_free(pool);

    pthread_mutex_lock(&lines.lock);
    CHECK(lines.count > 0);
    CHECK(lines.at[KMIP_LOG_ERROR] >= 4 && lines.refusals == 4);
    CHECK(lines.at[KMIP_LOG_INFO] > 0);
    CHECK(lines.at[KMIP_LOG_DEBUG] > 0);
    CHECK(lines.at[KMIP_LOG_TRACE] > 0);
    CHECK(lines.without_ids == 0);
    CHECK(lines.not_the_library == 0);
    CHECK(lines.secrets == 0);
    pthread_mutex_unlock(&lines.lock);

    /* Levels filter: at info, nothing more detailed reaches the function. */
    struct lines fewer = {.lock = PTHREAD_MUTEX_INITIALIZER};
    CHECK(kmip_log_set(KMIP_LOG_INFO, on_line, &fewer) == KMIP_STATUS_OK);
    client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    if (client != NULL) {
        lifecycle(client, "logs-info");
        kmip_client_free(client);
    }
    CHECK(fewer.count > 0);
    CHECK(fewer.at[KMIP_LOG_DEBUG] == 0 && fewer.at[KMIP_LOG_TRACE] == 0);

    /* A retry that says how to wait and not how many times never retries: the
     * log says it, once for each client, and it connects as always. One that
     * says nothing is a plain "never". */
    CHECK(fewer.retries_off == 0);
    kmip_retry retry = KMIP_RETRY_INIT;
    opts.retry = &retry;
    client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    kmip_client_free(client);
    CHECK(fewer.retries_off == 0);
    retry.delay_ms = 100;
    client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    kmip_client_free(client);
    CHECK(fewer.retries_off == 1);
    opts.retry = NULL;

    /* What a list or a structure refuses is said, and never its value. */
    kmip_attributes *list = kmip_attributes_new();
    char not_text[sizeof PASSWORD + 1];
    snprintf(not_text, sizeof not_text, "%s\xe9", PASSWORD);
    CHECK(!kmip_attributes_add_text(list, KMIP_TAG_OBJECT_GROUP, not_text));
    kmip_attributes_free(list);
    kmip_item *block = kmip_item_structure(KMIP_TAG_KEY_BLOCK);
    CHECK(!kmip_item_add(block, NULL));
    kmip_item_free(block);
    CHECK(fewer.not_added == 2);

    /* Off: nothing at all, and a level that is not one changes nothing. */
    struct lines none = {.lock = PTHREAD_MUTEX_INITIALIZER};
    CHECK(kmip_log_set(KMIP_LOG_OFF, on_line, &none) == KMIP_STATUS_OK);
    CHECK(kmip_log_set(6, NULL, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_log_level() == KMIP_LOG_OFF);
    client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    if (client != NULL) {
        lifecycle(client, "logs-off");
        kmip_client_free(client);
    }
    CHECK(none.count == 0);

    if (failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    printf("logs.c: ok\n");
    return 0;
}
