# Metrics and traces in C

What is measured, and the names a metrics backend should use, are on the
[page for every language](../telemetry.md). From 1.2.0 on.

The library gives the events of the trace. From 1.4.0 on, an optional
[adapter](#opentelemetry) turns them into OpenTelemetry metrics and spans. A
program that uses another metrics library (Prometheus' client, its own
counters) hands them to it.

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

## OpenTelemetry

OpenTelemetry has no library for C, so the adapter uses the one for C++,
[opentelemetry-cpp](https://github.com/open-telemetry/opentelemetry-cpp), 1.12
or later. It is a header that has its own source, `kmipkit_otel.h`, beside
`kmipkit.h`. The library does not depend on it: a program that does not include
it needs nothing.

A program in C includes the header as any other, and has one file of C++
(C++17 or later) that compiles the source and is linked with opentelemetry-cpp:

```cpp
#define KMIPKIT_OTEL_IMPLEMENTATION
#include <kmipkit_otel.h>
```

Then, in C:

<!-- c-example: crates/kmipkit-ffi/examples/otel/otel.c#trace -->
```c
kmip_otel *telemetry = kmip_otel_new(); /* after the SDK is installed */
if (telemetry == NULL) {
    return EXIT_FAILURE;
}
kmip_options options = common_options();
options.trace = kmip_otel_trace;
options.trace_user = telemetry;
```

- `kmip_otel_new` uses the global meter and tracer providers. Free what it
  returns with `kmip_otel_free`, after the clients and pools that have it. Its
  meter and its tracer are named `kmipkit`, with the version of the library.
- `kmip_otel_new_with(meters, tracers)` uses the providers given, for a program
  that does not install them for everybody. They are objects of C++: the file of
  C++ that makes them gives the address of its
  `nostd::shared_ptr<metrics::MeterProvider>` and of its
  `nostd::shared_ptr<trace::TracerProvider>`, which are read during the call
  only. `NULL` is the global one. From 1.5.0 on.
- To log the trace as well, call `kmip_otel_trace(telemetry, event)` from a
  trace function of your own.
- `kmip_otel_observe_pool` and `kmip_otel_observe_async_pool` report the
  connections of a pool until what they return is freed with
  `kmip_otel_observation_free`. Free it before the pool. A pool is reported
  once: observed again, under its last name. The SDK of
  opentelemetry-cpp goes on exporting the last numbers of a pool that is not
  observed any more.
- opentelemetry-cpp has no way for a library to ask for the buckets of a
  histogram, and its own are for milliseconds. Give the two histograms buckets
  in seconds with a view, as [`sdk.cpp`](../../crates/kmipkit-ffi/examples/otel/sdk.cpp)
  does.

### The parent of a span

The span of a call has as its parent the span that is active where the call is
made. A call of a client, also one of a pool, has it with nothing more to do.

A request of an asynchronous pool is told in the thread of the pool. For its
span to have a parent, send it with `kmip_otel_call`, which takes the active
context along (needs `kmipkit_c` 1.4.0 or later):

<!-- c-example: crates/kmipkit-ffi/examples/otel/otel.c#async -->
```c
/* A request of an asynchronous pool: kmip_otel_call takes the active span along. */
void *call = kmip_otel_call(on_answer, work->answer);
work->status = kmip_async_query(work->pool, &query, kmip_otel_completion, call, &work->error);
if (work->status != KMIP_STATUS_OK) {
    kmip_otel_call_drop(call); /* on_answer is not called */
}
```

`on_answer` is called with `work->answer` as the library would call it, with that
context active, so a request made there has the same parent. For a batch, use
`kmip_otel_batch_call` and `kmip_otel_batch_completion`. What `kmip_otel_call`
returns is also the `user` for `kmip_async_pool_cancel`. A request cancelled
under way is measured too, with `error.type` `CANCELLED`.

A program with a tracing library of its own does the same with `call_user`, the
last field of `kmip_event`: it is the `user` given with the completion function
of the request the event is of.

[`examples/otel`](../../crates/kmipkit-ffi/examples/otel/otel.c) has it all, with
exporters that print.

## Example

Without OpenTelemetry, [`telemetry.c`](../../crates/kmipkit-ffi/examples/telemetry.c) counts the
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
