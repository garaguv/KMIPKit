/*
 * Use the server without blocking a thread while a request is in flight.
 *
 * The asynchronous pool takes the same options and the same request
 * structures as the client of the other examples. A request is given to it
 * with a function, and the call returns at once; the pool has a thread of
 * its own that sends the requests over its connections and calls the
 * function when the answer arrives. There is no event loop to bring.
 *
 *   ./async_pool
 */

#include "common.h"

#define TASKS 8
#define CONNECTIONS 3
#define MESSAGES 10

/*
 * What the main thread waits on: how many answers are still to come, and
 * the first failure among them. The completion functions run on the thread
 * of the pool, so what they share with the main thread is behind a lock.
 */
struct progress {
    pthread_mutex_t lock;
    pthread_cond_t changed;
    int pending;
    kmip_status status;
    /* An error lives only during the completion function: this is a copy. */
    kmip_error *error;
};

static void expect(struct progress *progress, int answers)
{
    pthread_mutex_lock(&progress->lock);
    progress->pending += answers;
    pthread_mutex_unlock(&progress->lock);
}

static void arrived(struct progress *progress, kmip_status status, const kmip_error *error)
{
    pthread_mutex_lock(&progress->lock);
    if (status != KMIP_STATUS_OK && progress->status == KMIP_STATUS_OK) {
        progress->status = status;
        progress->error = kmip_error_clone(error);
    }
    progress->pending--;
    pthread_cond_signal(&progress->changed);
    pthread_mutex_unlock(&progress->lock);
}

/* Waits until every answer expected has arrived; says how the worst went. */
static kmip_status wait_for(struct progress *progress)
{
    pthread_mutex_lock(&progress->lock);
    while (progress->pending > 0) {
        pthread_cond_wait(&progress->changed, &progress->lock);
    }
    kmip_status status = progress->status;
    pthread_mutex_unlock(&progress->lock);
    return status;
}

/* The completion function of a request whose response is not looked at. */
static void on_done(void *user, kmip_status status, const void *response, const kmip_error *error)
{
    (void)response;
    arrived(user, status, error);
}

/* The key of the example, as soon as the server has made it. */
struct created {
    struct progress *progress;
    kmip_id key;
};

static void on_created(void *user, kmip_status status, const void *response,
                       const kmip_error *error)
{
    struct created *created = user;
    /* `response` is the response structure of the operation that was sent. */
    const kmip_create_response *answer = response;
    if (status == KMIP_STATUS_OK) {
        /* It lives only during this call: what is kept is copied. */
        created->key = common_copy_id(answer->unique_identifier);
    }
    arrived(created->progress, status, error);
}

/* A task: MESSAGES messages to encrypt, one after the other. */
struct task {
    const kmip_async_pool *pool;
    struct progress *progress;
    const kmip_item *parameters;
    kmip_id key;
    int number;
    int message;
};

static void on_encrypted(void *user, kmip_status status, const void *response,
                         const kmip_error *error);

/* Sends the next message of a task; its answer comes to on_encrypted. */
static void encrypt_next(struct task *task)
{
    char text[64];
    int length = snprintf(text, sizeof text, "message %d of task %d", task->message, task->number);
    kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
    encrypt.unique_identifier = task->key;
    encrypt.cryptographic_parameters = task->parameters;
    encrypt.data.data = (const uint8_t *)text;
    encrypt.data.len = (size_t)length;
    /*
     * The request is read before the call returns: `text` and `encrypt` can
     * go. If the call itself fails, the function is never called.
     */
    kmip_error *error = NULL;
    kmip_status status = kmip_async_encrypt(task->pool, &encrypt, on_encrypted, task, &error);
    if (status != KMIP_STATUS_OK) {
        arrived(task->progress, status, error);
        kmip_error_free(error);
    }
}

static void on_encrypted(void *user, kmip_status status, const void *response,
                         const kmip_error *error)
{
    struct task *task = user;
    (void)response;
    task->message++;
    if (status == KMIP_STATUS_OK && task->message < MESSAGES) {
        /* A completion function may give the pool more to do. */
        encrypt_next(task);
    } else {
        /* The task is over: it sent all its messages, or one failed. */
        arrived(task->progress, status, error);
    }
}

static kmip_status example(struct progress *progress, kmip_error **error)
{
    /*
     * The options are the ones of the synchronous client: what they say
     * about retries, connections per request, the trace or the encoding
     * means the same. The first connection is opened now, to agree with the
     * server on the version of KMIP.
     */
    kmip_retry retry = KMIP_RETRY_INIT;
    retry.attempts = 3;
    retry.delay_ms = 100;
    kmip_options options = common_options();
    options.retry = &retry;
    kmip_async_pool *pool = NULL;
    kmip_status status = kmip_async_pool_new(&options, CONNECTIONS, NULL, &pool, error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }

    kmip_attributes *attributes = kmip_attributes_new();
    kmip_item *reason = common_revocation_reason(NULL);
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

    /* Create the key. The main thread has nothing else to do: it waits. */
    char name[64];
    common_unique_name(name, sizeof name, "async");
    struct created created = {.progress = progress};
    kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
    status = kmip_create_request_set_aes_key(&create, attributes, 256, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    kmip_attributes_add_name(attributes, name, 0);
    kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                              KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);
    status = kmip_async_create(pool, &create, on_created, &created, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    expect(progress, 1);
    if (wait_for(progress) != KMIP_STATUS_OK) {
        goto done;
    }

    kmip_activate_request activate = KMIP_ACTIVATE_REQUEST_INIT;
    activate.unique_identifier = created.key;
    status = kmip_async_activate(pool, &activate, on_done, progress, error);
    if (status != KMIP_STATUS_OK) {
        goto retire;
    }
    expect(progress, 1);
    if (wait_for(progress) != KMIP_STATUS_OK) {
        goto retire;
    }

    /*
     * The tasks: each sends a message and, when it is answered, the next.
     * All of them are in flight at once, over the connections of the pool,
     * and no thread of the program is blocked meanwhile.
     */
    double started = common_milliseconds();
    struct task tasks[TASKS];
    expect(progress, TASKS);
    for (int i = 0; i < TASKS; i++) {
        tasks[i] = (struct task){.pool = pool,
                                 .progress = progress,
                                 .parameters = parameters,
                                 .key = created.key,
                                 .number = i};
        encrypt_next(&tasks[i]);
    }
    if (wait_for(progress) == KMIP_STATUS_OK) {
        printf("%d messages encrypted by %d tasks over %zu connections in %.3f ms\n",
               TASKS * MESSAGES, TASKS, kmip_async_pool_idle(pool),
               common_milliseconds() - started);
    }

retire:
    /*
     * Remove the key, whatever happened. Nothing is in flight here, so the
     * first failure, if there was one, is already noted and stays.
     */
    if (created.key.text != NULL) {
        if (kmip_async_retire(pool, &created.key, reason, 0, on_done, progress,
                              NULL) == KMIP_STATUS_OK) {
            expect(progress, 1);
            wait_for(progress);
        }
    }

done:
    /* Freeing the pool waits for everything in flight, then stops its thread. */
    kmip_async_pool_free(pool);
    kmip_item_free(parameters);
    kmip_item_free(reason);
    kmip_attributes_free(attributes);
    common_free_id(created.key);
    return status;
}

int main(void)
{
    struct progress progress = {.status = KMIP_STATUS_OK};
    pthread_mutex_init(&progress.lock, NULL);
    pthread_cond_init(&progress.changed, NULL);

    /*
     * Two ways to fail: a call the library refused, whose error comes back
     * like any other, and an answer that arrived as a failure, noted by the
     * completion function.
     */
    kmip_error *error = NULL;
    kmip_status status = example(&progress, &error);
    int code = EXIT_SUCCESS;
    if (status != KMIP_STATUS_OK) {
        code = common_report(status, error);
    } else if (progress.status != KMIP_STATUS_OK) {
        code = common_report(progress.status, progress.error);
        progress.error = NULL;
    }
    kmip_error_free(progress.error);
    pthread_cond_destroy(&progress.changed);
    pthread_mutex_destroy(&progress.lock);
    return code;
}
