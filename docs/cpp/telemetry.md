# Metrics and traces in C++

What is measured, and the names a metrics backend should use, are on the
[page for every language](../telemetry.md). From 1.2.0 on.

The library gives the events of the trace. From 1.4.0 on, an optional
[adapter](#opentelemetry) turns them into OpenTelemetry metrics and spans. A
program that uses another metrics library (a Prometheus client, its own
counters) hands them to it, with the names of that page.

## The events

The trace (`ClientOptions::trace`, [diagnostics](diagnostics.md)) is
given, besides the exchanges:

- `EventKind::Call`, once per call when it ends: `operation` (`Create`,
  `Get`; `Batch`; `Message` for one already encoded), `duration` (the whole call, retries and waits
  included), `error_kind` (`ErrorKind::Ok` if it succeeded) and
  `result_reason` (the server's *Result Reason*, or empty);
- `EventKind::PoolWaited`, when a call waited for a connection of a pool
  that had all of them in use: `duration` is how long.

The clients of a pool call the trace from several threads, perhaps at once:
what it counts is guarded by a lock.

## The connections of a pool

`Pool::in_use()` says how many connections the pool has lent and not had
back, `idle()` how many are open and unused, and `size()` the most it
opens; `AsyncPool` has the same three, and `in_flight()`, how many requests
and batches sent with it have not finished. A program reads them when its
metrics are collected. `in_use()` throws `LibraryError` with a `kmipkit_c`
older than 1.2.0, or linked statically.

## OpenTelemetry

`kmipkit::Telemetry`, of `<kmipkit/telemetry.hpp>`, uses
[opentelemetry-cpp](https://github.com/open-telemetry/opentelemetry-cpp), 1.12
or later. `<kmipkit/kmipkit.hpp>` does not include it, and the library does not
depend on it: a program that includes it links opentelemetry-cpp itself.

<!-- cpp-example: bindings/cpp/examples/otel.cpp -->
```cpp
// Metrics and spans of every call, through OpenTelemetry (kmipkit/telemetry.hpp). The exporters
// here print; a program uses that of its backend.

#include "common.hpp"

#include <memory>

#include <kmipkit/telemetry.hpp>

#include <opentelemetry/exporters/ostream/metric_exporter_factory.h>
#include <opentelemetry/exporters/ostream/span_exporter_factory.h>
#include <opentelemetry/sdk/metrics/aggregation/aggregation_config.h>
#include <opentelemetry/sdk/metrics/export/periodic_exporting_metric_reader_factory.h>
#include <opentelemetry/sdk/metrics/export/periodic_exporting_metric_reader_options.h>
#include <opentelemetry/sdk/metrics/meter_provider.h>
#include <opentelemetry/sdk/metrics/meter_provider_factory.h>
#include <opentelemetry/sdk/metrics/view/instrument_selector_factory.h>
#include <opentelemetry/sdk/metrics/view/meter_selector_factory.h>
#include <opentelemetry/sdk/metrics/view/view_factory.h>
#include <opentelemetry/sdk/trace/simple_processor_factory.h>
#include <opentelemetry/sdk/trace/tracer_provider_factory.h>
#include <opentelemetry/trace/scope.h>

namespace {

namespace metrics = opentelemetry::sdk::metrics;
namespace otel = opentelemetry::trace;
using opentelemetry::nostd::shared_ptr;

/// Buckets in seconds for a histogram: opentelemetry-cpp has no way for a library to ask for them,
/// and its own are for milliseconds.
void in_seconds(metrics::MeterProvider& meters, const char* name) {
    auto config = std::make_shared<metrics::HistogramAggregationConfig>();
    config->boundaries_ = {0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05,
                           0.1,    0.25,    0.5,    1,     2.5,    5,     10,   30,    60};
    meters.AddView(
        metrics::InstrumentSelectorFactory::Create(metrics::InstrumentType::kHistogram, name, "s"),
        metrics::MeterSelectorFactory::Create("kmipkit", "", ""),
        metrics::ViewFactory::Create(name, "", metrics::AggregationType::kHistogram, config));
}

} // namespace

int main() {
    const std::shared_ptr<otel::TracerProvider> tracers =
        opentelemetry::sdk::trace::TracerProviderFactory::Create(
            opentelemetry::sdk::trace::SimpleSpanProcessorFactory::Create(
                opentelemetry::exporter::trace::OStreamSpanExporterFactory::Create()));
    const std::shared_ptr<metrics::MeterProvider> meters = metrics::MeterProviderFactory::Create();
    in_seconds(*meters, "rpc.client.call.duration");
    in_seconds(*meters, "kmip.client.connection.wait_time");
    meters->AddMetricReader(metrics::PeriodicExportingMetricReaderFactory::Create(
        opentelemetry::exporter::metrics::OStreamMetricExporterFactory::Create(),
        metrics::PeriodicExportingMetricReaderOptions()));

    // A program that installs its providers (`Provider::SetTracerProvider`) needs no arguments.
    kmipkit::Telemetry telemetry{
        shared_ptr<opentelemetry::metrics::MeterProvider>(meters),
        shared_ptr<otel::TracerProvider>(tracers)};
    return examples::guarded([&] {
        auto options = examples::options_from_env();
        options.trace = telemetry.trace();
        auto pool = kmipkit::AsyncPool::open(options, 2);
        const auto observed = telemetry.observe_async_pool("kms", pool);

        const auto span = tracers->GetTracer("example")->StartSpan("make a key");
        {
            // The spans of both calls are under this one, whichever thread the library uses.
            const otel::Scope active(span);
            const auto made = pool.create_aes_key(256).send().get();
            (void)pool.destroy(made.unique_identifier).send().get();
        }
        span->End();
        // Prints the metrics, while the pool is observed.
        meters->ForceFlush();
    });
}
```

- `Telemetry()` uses the global meter and tracer providers;
  `Telemetry(meters, tracers)` the ones given. Make one for the program. Its
  meter and its tracer are named `kmipkit`, with the version of the library.
- To log the trace as well, call `telemetry.record(event)` from a function of
  your own.
- `observe_pool` and `observe_async_pool` report the connections of a pool until
  what they return is destroyed. Destroy it before the pool, and do not move the
  pool meanwhile. A pool is reported once: observed again, under its last name,
  and one that is closed reports nothing. The SDK of opentelemetry-cpp goes on exporting the last numbers
  of a pool that is not observed any more.
- opentelemetry-cpp has no way for a library to ask for the buckets of a
  histogram, and its own are for milliseconds. Give the two histograms buckets
  in seconds with a view, as the example does.

### The parent of a span

The span of a call has as its parent the span that is active where the call is
made. A client, also one of a `Pool`, calls its trace in the thread of the call.

An `AsyncPool` calls it in a thread of the library. With `kmipkit_c` 1.4.0 or
later, the context that is active where the request is made is taken, kept until
the request is answered, and active while its trace runs. It is taken only if
the pool has a trace. A request cancelled under way is measured too, with
`error.type` `CANCELLED`.

Making a `Telemetry` sets this up for the whole program, with
`kmipkit::set_trace_context(kmipkit::Telemetry::context())`. A program with
another tracing library calls `set_trace_context` with its own `TraceContext`:
`capture` takes what is active, and `enter` makes it active until what it
returns is destroyed. Neither can close an `AsyncPool`
([callbacks](safety.md#raii-and-ownership)).

## Example

Without OpenTelemetry, [`telemetry.cpp`](../../bindings/cpp/examples/telemetry.cpp) counts the
calls, the failures and the time from the events of a pool, and prints the
connections in use.
