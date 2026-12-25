// Metrics and spans of every call, through OpenTelemetry (kmipkit/telemetry.hpp). The exporters
// here print; a program uses that of its backend.

#include "common.hpp"

#include <iostream>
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
    kmipkit::Telemetry telemetry(
        shared_ptr<opentelemetry::metrics::MeterProvider>(meters),
        shared_ptr<otel::TracerProvider>(tracers));
    try {
        auto options = kmipkit::examples::options_from_env();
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
    } catch (const kmipkit::KmipError& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return 0;
}
