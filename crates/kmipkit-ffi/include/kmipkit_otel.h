/*
 * Metrics and spans of every call through OpenTelemetry, for a program in C
 * (docs/c/telemetry.md). From 1.4.0 on.
 *
 * It is not part of the library, which depends on nothing of it: this header
 * is also its source. A program in C includes it as any other, and has ONE
 * file of C++ (C++17) with these two lines, compiled with a C++ compiler and
 * linked with opentelemetry-cpp (its API, 1.12 or later) beside `kmipkit_c`
 * (1.2.0 or later):
 *
 *     #define KMIPKIT_OTEL_IMPLEMENTATION
 *     #include "kmipkit_otel.h"
 *
 * Then, in C:
 *
 *     kmip_otel *telemetry = kmip_otel_new();
 *     kmip_client_set_trace(client, kmip_otel_trace, telemetry);
 *
 * The names of the metrics, of the span and of their attributes are those of
 * docs/telemetry.md, the same in every language.
 */
#ifndef KMIPKIT_OTEL_H
#define KMIPKIT_OTEL_H

#include "kmipkit.h"

#ifdef __cplusplus
extern "C" {
#endif

/** The instruments. Safe to use from several threads. */
typedef struct kmip_otel kmip_otel;

/** The reports of one pool (`kmip_otel_observe_pool`). */
typedef struct kmip_otel_observation kmip_otel_observation;

/**
 * The instruments, made with the providers the program installed: call it
 * after the SDK is set. Null if they could not be made. Freed with
 * `kmip_otel_free`.
 */
kmip_otel *kmip_otel_new(void);

/**
 * The same with the providers of the program, for one that does not install
 * them for everybody. They are objects of C++, so the file of C++ that makes
 * them gives their addresses: `meters` is that of an
 * `opentelemetry::nostd::shared_ptr<opentelemetry::metrics::MeterProvider>`,
 * and `tracers` that of an
 * `opentelemetry::nostd::shared_ptr<opentelemetry::trace::TracerProvider>`.
 * Both are read during this call only. Null for either: the one that is
 * installed. From 1.5.0 on.
 */
kmip_otel *kmip_otel_new_with(const void *meters, const void *tracers);

/**
 * Frees the instruments: when no client and no pool has `kmip_otel_trace`
 * with them any more (`kmip_async_pool_set_trace` says when the trace of an
 * asynchronous pool can go), and their observations are freed. Null does
 * nothing.
 */
void kmip_otel_free(kmip_otel *telemetry);

/**
 * The trace function, a `kmip_trace_function`, given with the instruments as
 * its `user`: `kmip_client_set_trace(client, kmip_otel_trace, telemetry)`,
 * and the same with the trace of the options, of a pool and of an
 * asynchronous pool. A program with a trace function of its own calls it
 * from there. A call (`KMIP_EVENT_CALL`) is a measure of
 * `rpc.client.call.duration` and a span `KMIP <operation>`, whose parent is
 * the span that is active on the thread; a wait for a pool
 * (`KMIP_EVENT_POOL_WAITED`), a measure of
 * `kmip.client.connection.wait_time`. Other events are not used.
 *
 * A call of a client is told on the thread that makes it, so the span of the
 * program is active. A request of an asynchronous pool is told on the thread
 * of the pool: its span has that parent only if the request was sent with
 * `kmip_otel_call` (below).
 */
void kmip_otel_trace(void *telemetry, const kmip_event *event);

/**
 * Reports the connections of `pool` as `kmip.client.connection.count`
 * (`used` and `idle`) and `kmip.client.connection.max`, with `kmip.pool.name`
 * `name` (copied), until what it returns is freed with
 * `kmip_otel_observation_free`: before the pool, which is read when the
 * metrics are collected. A pool is reported once: observed again, under its
 * last name, and freeing what the first call returned stops nothing. Null if
 * it could not be done.
 */
kmip_otel_observation *kmip_otel_observe_pool(
    kmip_otel *telemetry, const char *name, const kmip_pool *pool);

#ifndef KMIP_NO_ASYNC
/** `kmip_otel_observe_pool` for an asynchronous pool. */
kmip_otel_observation *kmip_otel_observe_async_pool(
    kmip_otel *telemetry, const char *name, const kmip_async_pool *pool);
#endif

/**
 * Stops the reports of a pool: when it returns, the pool is not read any
 * more. Before `kmip_otel_free`. Null does nothing.
 */
void kmip_otel_observation_free(kmip_otel_observation *observation);

#ifndef KMIP_NO_ASYNC
/**
 * For the span of a request of an asynchronous pool to have as its parent
 * the span that is active where the request is made: call this there, and
 * send the request with `kmip_otel_completion` as its completion function
 * and what this returns as its `user`.
 *
 *     void *call = kmip_otel_call(on_answer, mine);
 *     if (kmip_async_send(pool, operation, &request, kmip_otel_completion,
 *                         call, &error) != KMIP_STATUS_OK) {
 *         kmip_otel_call_drop(call);
 *     }
 *
 * `completion` is then called with `user` as the library would have called
 * it, once, and with that same span active: a request made there has it as
 * its parent too. What this returns is the `user` of the request for
 * `kmip_async_pool_cancel` as well, and it is freed when `completion` has
 * been called. Null if there is no memory or no `completion`: nothing is sent
 * with it.
 */
void *kmip_otel_call(kmip_completion completion, void *user);

/** `kmip_otel_call` for a batch, sent with `kmip_otel_batch_completion`. */
void *kmip_otel_batch_call(kmip_batch_completion completion, void *user);

/**
 * Frees what `kmip_otel_call` or `kmip_otel_batch_call` returned, when the
 * function that sends returned an error: the completion function is never
 * called then. Null does nothing.
 */
void kmip_otel_call_drop(void *call);

/** The completion function of a request sent with a `kmip_otel_call`. */
void kmip_otel_completion(
    void *call, kmip_status status, const void *response, const kmip_error *error);

/** The completion function of a batch sent with a `kmip_otel_batch_call`. */
void kmip_otel_batch_completion(
    void *call, kmip_status status, const kmip_batch_results *results, const kmip_error *error);
#endif

#ifdef __cplusplus
}
#endif

#endif

/* ------------------------------------------------------------------------
 * The source: in one file of C++ of the program.
 * --------------------------------------------------------------------- */
#if defined(KMIPKIT_OTEL_IMPLEMENTATION) && !defined(KMIPKIT_OTEL_IMPLEMENTED)
#define KMIPKIT_OTEL_IMPLEMENTED

#ifndef __cplusplus
#error "KMIPKIT_OTEL_IMPLEMENTATION is defined in a file of C++: see the top of kmipkit_otel.h"
#endif

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include <opentelemetry/context/runtime_context.h>
#include <opentelemetry/metrics/async_instruments.h>
#include <opentelemetry/metrics/meter.h>
#include <opentelemetry/metrics/meter_provider.h>
#include <opentelemetry/metrics/observer_result.h>
#include <opentelemetry/metrics/provider.h>
#include <opentelemetry/metrics/sync_instruments.h>
#include <opentelemetry/nostd/shared_ptr.h>
#include <opentelemetry/nostd/unique_ptr.h>
#include <opentelemetry/nostd/variant.h>
#include <opentelemetry/trace/provider.h>
#include <opentelemetry/trace/span.h>
#include <opentelemetry/trace/span_metadata.h>
#include <opentelemetry/trace/span_startoptions.h>
#include <opentelemetry/trace/tracer.h>
#include <opentelemetry/trace/tracer_provider.h>

/* One pool that is observed: how it is read. */
struct kmip_otel_observation {
    kmip_otel *telemetry;
    std::string name;
    const void *pool;
    size_t (*used)(const void *);
    size_t (*idle)(const void *);
    size_t (*most)(const void *);
};

struct kmip_otel {
    opentelemetry::nostd::shared_ptr<opentelemetry::metrics::Meter> meter;
    opentelemetry::nostd::shared_ptr<opentelemetry::trace::Tracer> tracer;
    opentelemetry::nostd::unique_ptr<opentelemetry::metrics::Histogram<double>> calls;
    opentelemetry::nostd::unique_ptr<opentelemetry::metrics::Histogram<double>> waits;
    /* While the two instruments are made. Not `mutex`: a collection takes that one with the lock of
     * the meter, which adding a callback takes too. */
    std::mutex making;
    std::mutex mutex;
    std::vector<kmip_otel_observation *> pools;
    opentelemetry::nostd::shared_ptr<opentelemetry::metrics::ObservableInstrument> count;
    opentelemetry::nostd::shared_ptr<opentelemetry::metrics::ObservableInstrument> most;
};

namespace kmipkit_otel_detail {

using Int64Result =
    opentelemetry::nostd::shared_ptr<opentelemetry::metrics::ObserverResultT<std::int64_t>>;
using Labels = std::map<std::string, std::string>;

/* Gives `report` every pool observed, under the lock that frees one. */
template <typename Report>
void each(const opentelemetry::metrics::ObserverResult &result, void *given, const Report &report) {
    if (!opentelemetry::nostd::holds_alternative<Int64Result>(result)) {
        return;
    }
    const auto &observer = opentelemetry::nostd::get<Int64Result>(result);
    auto *telemetry = static_cast<kmip_otel *>(given);
    const std::lock_guard<std::mutex> lock(telemetry->mutex);
    for (const kmip_otel_observation *pool : telemetry->pools) {
        report(*observer, *pool);
    }
}

inline void observe_count(opentelemetry::metrics::ObserverResult result, void *given) {
    each(result, given, [](auto &observer, const kmip_otel_observation &pool) {
        observer.Observe(
            static_cast<std::int64_t>(pool.used(pool.pool)),
            Labels{{"kmip.pool.name", pool.name}, {"kmip.client.connection.state", "used"}});
        observer.Observe(
            static_cast<std::int64_t>(pool.idle(pool.pool)),
            Labels{{"kmip.pool.name", pool.name}, {"kmip.client.connection.state", "idle"}});
    });
}

inline void observe_most(opentelemetry::metrics::ObserverResult result, void *given) {
    each(result, given, [](auto &observer, const kmip_otel_observation &pool) {
        observer.Observe(
            static_cast<std::int64_t>(pool.most(pool.pool)), Labels{{"kmip.pool.name", pool.name}});
    });
}

inline kmip_otel_observation *observe(
    kmip_otel *telemetry,
    const char *name,
    const void *pool,
    size_t (*used)(const void *),
    size_t (*idle)(const void *),
    size_t (*most)(const void *)) {
    if (telemetry == nullptr || name == nullptr || pool == nullptr) {
        return nullptr;
    }
    try {
        auto observation = std::make_unique<kmip_otel_observation>(
            kmip_otel_observation{telemetry, name, pool, used, idle, most});
        {
            const std::lock_guard<std::mutex> lock(telemetry->making);
            /* Made once: each instrument reads every pool observed. */
            if (!telemetry->count) {
                telemetry->count = telemetry->meter->CreateInt64ObservableUpDownCounter(
                    "kmip.client.connection.count",
                    "Connections of a pool, used or idle.",
                    "{connection}");
                telemetry->most = telemetry->meter->CreateInt64ObservableUpDownCounter(
                    "kmip.client.connection.max",
                    "The most connections a pool opens.",
                    "{connection}");
                telemetry->count->AddCallback(&observe_count, telemetry);
                telemetry->most->AddCallback(&observe_most, telemetry);
            }
        }
        const std::lock_guard<std::mutex> lock(telemetry->mutex);
        auto &pools = telemetry->pools;
        /* Room first: if there is none, the one there was stays. */
        pools.reserve(pools.size() + 1);
        pools.erase(
            std::remove_if(
                pools.begin(),
                pools.end(),
                [pool](const kmip_otel_observation *other) { return other->pool == pool; }),
            pools.end());
        pools.push_back(observation.get());
        return observation.release();
    } catch (...) {
        return nullptr;
    }
}

/* What a request sent with `kmip_otel_call` is answered with, and where it was made. */
struct Call {
    kmip_completion completion;
    kmip_batch_completion batch;
    void *user;
    opentelemetry::context::Context made_in;
};

/* The calls that are not answered yet. Only one of them is read as a `Call`: the `user` of a
 * request that was sent without `kmip_otel_call` is never taken for one. */
struct Calls {
    std::mutex mutex;
    std::unordered_map<const void *, std::unique_ptr<Call>> waiting;
};

inline Calls &calls() {
    static Calls all;
    return all;
}

inline void *call(kmip_completion completion, kmip_batch_completion batch, void *user) {
    try {
        auto made = std::make_unique<Call>(Call{
            completion, batch, user, opentelemetry::context::RuntimeContext::GetCurrent()});
        void *key = made.get();
        const std::lock_guard<std::mutex> lock(calls().mutex);
        calls().waiting.emplace(key, std::move(made));
        return key;
    } catch (...) {
        return nullptr;
    }
}

/* Takes the call out: it is answered, or was never sent. */
inline std::unique_ptr<Call> taken(const void *key) {
    const std::lock_guard<std::mutex> lock(calls().mutex);
    const auto found = calls().waiting.find(key);
    if (found == calls().waiting.end()) {
        return nullptr;
    }
    auto made = std::move(found->second);
    calls().waiting.erase(found);
    return made;
}

/* Where the request of `key` was made, current until what it returns is destroyed. */
inline opentelemetry::nostd::unique_ptr<opentelemetry::context::Token> entered(const void *key) {
    const std::lock_guard<std::mutex> lock(calls().mutex);
    const auto found = calls().waiting.find(key);
    if (found == calls().waiting.end()) {
        return opentelemetry::nostd::unique_ptr<opentelemetry::context::Token>();
    }
    return opentelemetry::context::RuntimeContext::Attach(found->second->made_in);
}

inline void record(kmip_otel &telemetry, const kmip_event &event) {
    const auto took = std::chrono::microseconds(event.duration_us);
    const double seconds = std::chrono::duration<double>(took).count();
    if (event.kind == KMIP_EVENT_POOL_WAITED) {
        telemetry.waits->Record(seconds, opentelemetry::context::RuntimeContext::GetCurrent());
        return;
    }
    if (event.kind != KMIP_EVENT_CALL || event.operation == nullptr) {
        return;
    }
    const bool failed = event.error_kind != KMIP_STATUS_OK;
    const char *named = kmip_status_name(static_cast<kmip_status>(event.error_kind));
    const std::string error = named != nullptr ? named : "UNKNOWN";
    Labels attributes{{"rpc.system.name", "kmip"}, {"rpc.method", event.operation}};
    if (failed) {
        attributes.emplace("error.type", error);
    }
    Labels measured = attributes;
    if (event.result_reason != nullptr) {
        const std::string reason = event.result_reason;
        attributes.emplace("kmip.result_reason", reason);
        /* A number KMIP does not name (0x80000001) is the server's to choose, and each value of
         * an attribute is one more series that a backend keeps. */
        measured.emplace("kmip.result_reason", reason.rfind("0x", 0) == 0 ? "_OTHER" : reason);
    }
    /* The span that is active here is the one of the program: where the call was made. */
    const auto current = opentelemetry::context::RuntimeContext::GetCurrent();
    telemetry.calls->Record(seconds, measured, current);
    const auto system_end = std::chrono::system_clock::now();
    const auto steady_end = std::chrono::steady_clock::now();
    opentelemetry::trace::StartSpanOptions options;
    options.kind = opentelemetry::trace::SpanKind::kClient;
    options.start_system_time = opentelemetry::common::SystemTimestamp(
        system_end - std::chrono::duration_cast<std::chrono::system_clock::duration>(took));
    options.start_steady_time = opentelemetry::common::SteadyTimestamp(
        steady_end - std::chrono::duration_cast<std::chrono::steady_clock::duration>(took));
    options.parent = current;
    const auto span =
        telemetry.tracer->StartSpan(std::string("KMIP ") + event.operation, attributes, options);
    if (failed) {
        span->SetStatus(opentelemetry::trace::StatusCode::kError, error);
    }
    opentelemetry::trace::EndSpanOptions end;
    end.end_steady_time = opentelemetry::common::SteadyTimestamp(steady_end);
    span->End(end);
}

} // namespace kmipkit_otel_detail

extern "C" {

kmip_otel *kmip_otel_new(void) {
    return kmip_otel_new_with(nullptr, nullptr);
}

kmip_otel *kmip_otel_new_with(const void *meters, const void *tracers) {
    using Meters = opentelemetry::nostd::shared_ptr<opentelemetry::metrics::MeterProvider>;
    using Tracers = opentelemetry::nostd::shared_ptr<opentelemetry::trace::TracerProvider>;
    try {
        const Meters metering = meters != nullptr
            ? *static_cast<const Meters *>(meters)
            : opentelemetry::metrics::Provider::GetMeterProvider();
        const Tracers tracing = tracers != nullptr
            ? *static_cast<const Tracers *>(tracers)
            : opentelemetry::trace::Provider::GetTracerProvider();
        auto telemetry = std::make_unique<kmip_otel>();
        telemetry->meter = metering->GetMeter("kmipkit", kmip_library_version());
        telemetry->tracer = tracing->GetTracer("kmipkit", kmip_library_version());
        telemetry->calls = telemetry->meter->CreateDoubleHistogram(
            "rpc.client.call.duration", "How long each KMIP call took, retries included.", "s");
        telemetry->waits = telemetry->meter->CreateDoubleHistogram(
            "kmip.client.connection.wait_time",
            "How long a call waited for a connection of a full pool.",
            "s");
        return telemetry.release();
    } catch (...) {
        return nullptr;
    }
}

void kmip_otel_free(kmip_otel *telemetry) {
    if (telemetry == nullptr) {
        return;
    }
    if (telemetry->count) {
        telemetry->count->RemoveCallback(&kmipkit_otel_detail::observe_count, telemetry);
        telemetry->most->RemoveCallback(&kmipkit_otel_detail::observe_most, telemetry);
    }
    delete telemetry;
}

void kmip_otel_trace(void *telemetry, const kmip_event *event) {
    if (telemetry == nullptr || event == nullptr ||
        event->size < offsetof(kmip_event, result_reason) + sizeof(event->result_reason)) {
        return;
    }
    try {
        /* The request the event is of, if it has one. */
        opentelemetry::nostd::unique_ptr<opentelemetry::context::Token> as_made;
        if (event->size >= offsetof(kmip_event, call_user) + sizeof(event->call_user) &&
            event->call_user != nullptr) {
            as_made = kmipkit_otel_detail::entered(event->call_user);
        }
        kmipkit_otel_detail::record(*static_cast<kmip_otel *>(telemetry), *event);
    } catch (...) {
        /* A trace never stops a call. */
    }
}

kmip_otel_observation *kmip_otel_observe_pool(
    kmip_otel *telemetry, const char *name, const kmip_pool *pool) {
    return kmipkit_otel_detail::observe(
        telemetry,
        name,
        pool,
        [](const void *one) { return kmip_pool_in_use(static_cast<const kmip_pool *>(one)); },
        [](const void *one) { return kmip_pool_idle(static_cast<const kmip_pool *>(one)); },
        [](const void *one) { return kmip_pool_size(static_cast<const kmip_pool *>(one)); });
}

void kmip_otel_observation_free(kmip_otel_observation *observation) {
    if (observation == nullptr) {
        return;
    }
    {
        /* Under the lock a collection reads with: after this the pool is not read. */
        const std::lock_guard<std::mutex> lock(observation->telemetry->mutex);
        auto &pools = observation->telemetry->pools;
        pools.erase(std::remove(pools.begin(), pools.end(), observation), pools.end());
    }
    delete observation;
}

#ifndef KMIP_NO_ASYNC
kmip_otel_observation *kmip_otel_observe_async_pool(
    kmip_otel *telemetry, const char *name, const kmip_async_pool *pool) {
    return kmipkit_otel_detail::observe(
        telemetry,
        name,
        pool,
        [](const void *one) {
            return kmip_async_pool_in_use(static_cast<const kmip_async_pool *>(one));
        },
        [](const void *one) {
            return kmip_async_pool_idle(static_cast<const kmip_async_pool *>(one));
        },
        [](const void *one) {
            return kmip_async_pool_size(static_cast<const kmip_async_pool *>(one));
        });
}

void *kmip_otel_call(kmip_completion completion, void *user) {
    return completion == nullptr ? nullptr : kmipkit_otel_detail::call(completion, nullptr, user);
}

void *kmip_otel_batch_call(kmip_batch_completion completion, void *user) {
    return completion == nullptr ? nullptr : kmipkit_otel_detail::call(nullptr, completion, user);
}

void kmip_otel_call_drop(void *call) {
    (void)kmipkit_otel_detail::taken(call);
}

void kmip_otel_completion(
    void *call, kmip_status status, const void *response, const kmip_error *error) {
    const auto made = kmipkit_otel_detail::taken(call);
    if (made == nullptr || made->completion == nullptr) {
        return;
    }
    const auto as_made = opentelemetry::context::RuntimeContext::Attach(made->made_in);
    made->completion(made->user, status, response, error);
}

void kmip_otel_batch_completion(
    void *call, kmip_status status, const kmip_batch_results *results, const kmip_error *error) {
    const auto made = kmipkit_otel_detail::taken(call);
    if (made == nullptr || made->batch == nullptr) {
        return;
    }
    const auto as_made = opentelemetry::context::RuntimeContext::Attach(made->made_in);
    made->batch(made->user, status, results, error);
}
#endif

} /* extern "C" */

#endif /* KMIPKIT_OTEL_IMPLEMENTATION */
