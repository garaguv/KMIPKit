/*
 * Use the server from several threads with a pool of connections.
 *
 * A client is one connection and serves one request at a time. A pool
 * opens connections as they are needed, up to a limit, and lends them to
 * whichever thread asks. This is what a web service does: one pool for the
 * process, a client per request being handled.
 *
 *   ./pool
 */

#include "common.h"

#define THREADS 8
#define CONNECTIONS 3
#define MESSAGES 10

/* What a thread is given, and where it leaves how it went. */
struct worker {
    pthread_t thread;
    int number;
    /* The pool is the one thing of the library threads may share. */
    const kmip_pool *pool;
    kmip_id key;
    kmip_status status;
    kmip_error *error;
};

static void *work(void *argument)
{
    struct worker *worker = argument;

    kmip_cryptographic_parameters gcm = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    gcm.block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_GCM;
    const int32_t iv_length = 96; /* in bits */
    const int32_t tag_length = 16; /* in bytes: GCM needs both */
    gcm.iv_length = &iv_length;
    gcm.tag_length = &tag_length;
    const bool random_iv = true; /* the server makes the IV */
    gcm.random_iv = &random_iv;
    gcm.cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_AES;
    kmip_item *parameters = kmip_item_cryptographic_parameters(&gcm);

    for (int message = 0; message < MESSAGES && worker->status == KMIP_STATUS_OK; message++) {
        char text[64];
        int length = snprintf(text, sizeof text, "message %d of worker %d", message,
                              worker->number);
        kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
        encrypt.unique_identifier = worker->key;
        encrypt.cryptographic_parameters = parameters;
        encrypt.data.data = (const uint8_t *)text;
        encrypt.data.len = (size_t)length;
        kmip_encrypt_response encrypted = KMIP_ENCRYPT_RESPONSE_INIT;
        /* The pool takes a connection for one request and has it back at the
         * end: kmip_pool_acquire is for several in a row. Waits here if the three
         * connections are in use. */
        worker->status = kmip_pool_send_with(worker->pool, KMIP_OPERATION_ENCRYPT, &encrypt, NULL,
                                             &encrypted, &worker->error);
        kmip_response_free(&encrypted);
    }
    kmip_item_free(parameters);
    return NULL;
}

static kmip_status example(kmip_error **error)
{
    /*
     * Nothing is opened yet: connections are made when first needed.
     *
     * How the program reaches the server is said here, once, in the
     * options: retries, the pool, and
     * `options.connection = KMIP_CONNECTION_PER_REQUEST` to open and close
     * a connection for each request instead of keeping them open.
     *
     * Every client of the pool opens a new connection by itself if its own
     * is lost, and sends again a request that only reads. `retry` says how
     * many times and how long to wait: here three, after 100, 200 and 400
     * milliseconds.
     */
    kmip_retry retry = KMIP_RETRY_INIT;
    retry.attempts = 3;
    retry.delay_ms = 100;
    kmip_options options = common_options();
    options.retry = &retry;
    kmip_pool *pool = NULL;
    kmip_status status = kmip_pool_new(&options, CONNECTIONS, &pool, error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }

    char name[64];
    common_unique_name(name, sizeof name, "pool");
    kmip_id key = {0};
    kmip_client *client = NULL;
    status = kmip_pool_acquire(pool, &client, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    status = common_create_aes_key(
        client, name, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT | KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT,
        &key, error);
    if (status == KMIP_STATUS_OK) {
        status = common_activate(client, key, error);
    }
    /* The client goes back to the pool here, when it is freed. */
    kmip_client_free(client);
    client = NULL;

    if (status == KMIP_STATUS_OK) {
        double started = common_milliseconds();
        struct worker workers[THREADS];
        for (int i = 0; i < THREADS; i++) {
            workers[i] = (struct worker){.number = i, .pool = pool, .key = key};
            if (pthread_create(&workers[i].thread, NULL, work, &workers[i]) != 0) {
                fprintf(stderr, "could not start a thread\n");
                exit(EXIT_FAILURE);
            }
        }
        for (int i = 0; i < THREADS; i++) {
            pthread_join(workers[i].thread, NULL);
            /* The first failure is the one reported. */
            if (workers[i].status != KMIP_STATUS_OK && status == KMIP_STATUS_OK) {
                status = workers[i].status;
                *error = workers[i].error;
            } else {
                kmip_error_free(workers[i].error);
            }
        }
        printf("%d messages encrypted by %d threads over %zu connections in %.3f ms\n",
               THREADS * MESSAGES, THREADS, kmip_pool_idle(pool),
               common_milliseconds() - started);
    }

    /* Remove the key, whatever happened. */
    if (key.text != NULL && kmip_pool_acquire(pool, &client, NULL) == KMIP_STATUS_OK) {
        common_retire(client, key);
        kmip_client_free(client);
    }

done:
    common_free_id(key);
    /* The clients a pool lent are freed before it. */
    kmip_pool_free(pool);
    return status;
}

int main(void)
{
    kmip_error *error = NULL;
    kmip_status status = example(&error);
    return status == KMIP_STATUS_OK ? EXIT_SUCCESS : common_report(status, error);
}
