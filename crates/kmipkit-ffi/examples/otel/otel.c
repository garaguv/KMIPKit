/*
 * Metrics and spans of every call, through OpenTelemetry: the adapter of
 * kmipkit_otel.h, with a client and with an asynchronous pool. A program in C
 * needs one file of C++ for it: here sdk.cpp, which has the adapter and also
 * installs the SDK and makes the spans of the program.
 *
 *   ./otel
 */

#include "../common.h"
#include "sdk.h"

#include <kmipkit_otel.h>

/* What the main thread waits on. */
struct answer {
    pthread_mutex_t lock;
    pthread_cond_t changed;
    int arrived;
    kmip_status status;
};

static void on_answer(void *user, kmip_status status, const void *response,
                      const kmip_error *error)
{
    (void)response;
    (void)error;
    struct answer *answer = user;
    pthread_mutex_lock(&answer->lock);
    answer->status = status;
    answer->arrived = 1;
    pthread_cond_signal(&answer->changed);
    pthread_mutex_unlock(&answer->lock);
}

struct work {
    kmip_client *client;
    const kmip_async_pool *pool;
    struct answer *answer;
    kmip_status status;
    kmip_error *error;
};

/* Runs with a span of the program active. */
static void ask_twice(void *user)
{
    struct work *work = user;
    kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
    const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_OPERATIONS};
    query.query_functions.items = functions;
    query.query_functions.count = 1;

    /* A call of a client: its span is under the active one with no more to do. */
    kmip_query_response response = KMIP_QUERY_RESPONSE_INIT;
    work->status = kmip_query(work->client, &query, &response, &work->error);
    kmip_response_free(&response);
    if (work->status != KMIP_STATUS_OK) {
        return;
    }

    /* [async] */
    /* A request of an asynchronous pool: kmip_otel_call takes the active span along. */
    void *call = kmip_otel_call(on_answer, work->answer);
    work->status = kmip_async_query(work->pool, &query, kmip_otel_completion, call, &work->error);
    if (work->status != KMIP_STATUS_OK) {
        kmip_otel_call_drop(call); /* on_answer is not called */
    }
    /* [/async] */
}

int main(void)
{
    sdk_start();
    /* [trace] */
    kmip_otel *telemetry = kmip_otel_new(); /* after the SDK is installed */
    if (telemetry == NULL) {
        return EXIT_FAILURE;
    }
    kmip_options options = common_options();
    options.trace = kmip_otel_trace;
    options.trace_user = telemetry;
    /* [/trace] */

    struct answer answer = {.arrived = 0};
    pthread_mutex_init(&answer.lock, NULL);
    pthread_cond_init(&answer.changed, NULL);
    kmip_client *client = NULL;
    kmip_async_pool *pool = NULL;
    kmip_otel_observation *observed = NULL;
    struct work work = {.answer = &answer};
    kmip_status status = kmip_connect(&options, &client, &work.error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_async_pool_new(&options, 2, NULL, &pool, &work.error);
    }
    if (status == KMIP_STATUS_OK) {
        observed = kmip_otel_observe_async_pool(telemetry, "kms", pool);
        work.client = client;
        work.pool = pool;
        sdk_in_span("ask twice", ask_twice, &work);
        status = work.status;
    }
    if (status == KMIP_STATUS_OK) {
        pthread_mutex_lock(&answer.lock);
        while (!answer.arrived) {
            pthread_cond_wait(&answer.changed, &answer.lock);
        }
        status = answer.status;
        pthread_mutex_unlock(&answer.lock);
    }
    sdk_flush(); /* prints the metrics, while the pool is observed */

    /* In this order: the observation, the pool and the client, the adapter. */
    kmip_otel_observation_free(observed);
    kmip_async_pool_free(pool);
    kmip_client_free(client);
    kmip_otel_free(telemetry);
    pthread_cond_destroy(&answer.changed);
    pthread_mutex_destroy(&answer.lock);
    return status == KMIP_STATUS_OK ? EXIT_SUCCESS : common_report(status, work.error);
}
