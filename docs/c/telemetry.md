# Metrics and traces in C

What is measured, and the names a metrics backend should use, are on the
[page for every language](../telemetry.md). From 1.2.0 on.

C has no OpenTelemetry adapter: the library gives the events, and the
program hands them to the metrics library it uses (the OpenTelemetry C++
SDK, Prometheus' client, its own counters).

## The events

The trace function ([diagnostics](diagnostics.md#tracing-every-exchange))
is told, besides the exchanges:

- `KMIP_EVENT_CALL`, once per call when it ends: `operation` (`Create`,
  `Get`, `Batch`), `duration_us` (the whole call, retries and waits
  included), `error_kind` (a `KMIP_STATUS_*`, 0 if it succeeded) and
  `result_reason` (the server's *Result Reason* as text, or null);
- `KMIP_EVENT_POOL_WAITED`, when a call waited for a connection of a pool
  that had all of them in use: `duration_us` is how long.

The texts live only during the call of the trace function: a program that
keeps one as a label copies it. The function is called by every thread
that uses a client of the pool, perhaps at once: what it counts is guarded
by a lock.

## The connections of a pool

`kmip_pool_in_use(pool)` says how many connections the pool has lent and
not had back, `kmip_pool_idle(pool)` how many are open and unused, and
`kmip_pool_size(pool)` the most it opens. `kmip_async_pool_in_use`,
`kmip_async_pool_idle` and `kmip_async_pool_size` are the same for an
asynchronous pool. A program reads them when its metrics are collected.

## Example

[`telemetry.c`](../../crates/kmipkit-ffi/examples/telemetry.c) counts the
calls, the failures and the time from the events of a pool, and prints the
connections in use:

<!-- c-example: crates/kmipkit-ffi/examples/telemetry.c -->
```c
/*
 * Metrics of every call, from the events of the trace: the operation, how
 * long it took and why it failed (KMIP_EVENT_CALL), and how long a call
 * waited for a connection of a pool (KMIP_EVENT_POOL_WAITED). A program
 * hands them to its metrics library; this one counts them and prints them.
 *
 *   ./telemetry
 */

#include "common.h"

/* What the trace function counts. Several threads may call it: a pool's. */
struct metrics {
    pthread_mutex_t lock;
    int calls;
    int failed;
    uint64_t microseconds;
};

static void on_event(void *user, const kmip_event *event)
{
    struct metrics *metrics = user;
    if (event->kind == KMIP_EVENT_CALL) {
        printf("%s took %llu us", event->operation, (unsigned long long)event->duration_us);
        if (event->error_kind != 0) {
            printf(", failed (status %u%s%s)", event->error_kind,
                   event->result_reason != NULL ? ", " : "",
                   event->result_reason != NULL ? event->result_reason : "");
        }
        printf("\n");
        pthread_mutex_lock(&metrics->lock);
        metrics->calls++;
        metrics->failed += event->error_kind != 0;
        metrics->microseconds += event->duration_us;
        pthread_mutex_unlock(&metrics->lock);
    } else if (event->kind == KMIP_EVENT_POOL_WAITED) {
        printf("waited %llu us for a connection\n", (unsigned long long)event->duration_us);
    }
}

int main(void)
{
    struct metrics metrics = {0};
    pthread_mutex_init(&metrics.lock, NULL);
    kmip_options options = common_options();
    options.trace = on_event;
    options.trace_user = &metrics;
    kmip_pool *pool = NULL;
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_pool_new(&options, 2, &pool, &error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_pool_get(pool, &client, &error);
    }
    char name[64];
    common_unique_name(name, sizeof name, "telemetry");
    char *key = NULL;
    if (status == KMIP_STATUS_OK) {
        /* A pool says how many of its connections are lent: a gauge. */
        printf("connections in use: %zu of %zu\n", kmip_pool_in_use(pool), kmip_pool_size(pool));
        status = common_create_aes_key(client, name, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT, &key,
                                       &error);
    }
    if (status == KMIP_STATUS_OK) {
        /* A failure is a call too, with its kind and the server's reason. */
        kmip_get_request get = KMIP_GET_REQUEST_INIT;
        get.unique_identifier.text = "no such object";
        kmip_get_response got = KMIP_GET_RESPONSE_INIT;
        kmip_error *missing = NULL;
        kmip_get(client, &get, &got, &missing);
        kmip_response_free(&got);
        kmip_error_free(missing);
        common_retire(client, key);
    }
    free(key);
    kmip_client_free(client);
    kmip_pool_free(pool);
    pthread_mutex_destroy(&metrics.lock);
    if (status != KMIP_STATUS_OK) {
        return common_report(status, error);
    }
    printf("%d calls, %d failed, %.1f ms in all\n", metrics.calls, metrics.failed,
           metrics.microseconds / 1000.0);
    return EXIT_SUCCESS;
}
```

Each call is a line such as `Get took 812 us, failed (status 7, Item Not
Found)`; the numbers depend on the server.
