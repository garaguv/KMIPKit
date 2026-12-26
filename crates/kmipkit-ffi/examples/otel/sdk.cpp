// The one file of C++ of the example: the source of the adapter, and the SDK of opentelemetry-cpp
// with exporters that print. A program uses the exporter of its backend.

#define KMIPKIT_OTEL_IMPLEMENTATION
#include <kmipkit_otel.h>

#include "sdk.h"

#include <memory>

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
namespace trace = opentelemetry::sdk::trace;

std::shared_ptr<metrics::MeterProvider> meters;

// Buckets in seconds for a histogram: opentelemetry-cpp has no way for a library to ask for them,
// and its own are for milliseconds.
void in_seconds(const char *name) {
    auto config = std::make_shared<metrics::HistogramAggregationConfig>();
    config->boundaries_ = {0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05,
                           0.1,    0.25,    0.5,    1,     2.5,    5,     10,   30,    60};
    meters->AddView(
        metrics::InstrumentSelectorFactory::Create(metrics::InstrumentType::kHistogram, name, "s"),
        metrics::MeterSelectorFactory::Create("kmipkit", "", ""),
        metrics::ViewFactory::Create(name, "", metrics::AggregationType::kHistogram, config));
}
} // namespace

void sdk_start(void) {
    const std::shared_ptr<opentelemetry::trace::TracerProvider> tracers =
        trace::TracerProviderFactory::Create(trace::SimpleSpanProcessorFactory::Create(
            opentelemetry::exporter::trace::OStreamSpanExporterFactory::Create()));
    opentelemetry::trace::Provider::SetTracerProvider(
        opentelemetry::nostd::shared_ptr<opentelemetry::trace::TracerProvider>(tracers));

    meters = metrics::MeterProviderFactory::Create();
    in_seconds("rpc.client.call.duration");
    in_seconds("kmip.client.connection.wait_time");
    meters->AddMetricReader(metrics::PeriodicExportingMetricReaderFactory::Create(
        opentelemetry::exporter::metrics::OStreamMetricExporterFactory::Create(),
        metrics::PeriodicExportingMetricReaderOptions()));
    opentelemetry::metrics::Provider::SetMeterProvider(
        opentelemetry::nostd::shared_ptr<opentelemetry::metrics::MeterProvider>(meters));
}

void sdk_in_span(const char *name, void (*work)(void *user), void *user) {
    const auto span =
        opentelemetry::trace::Provider::GetTracerProvider()->GetTracer("example")->StartSpan(name);
    {
        const opentelemetry::trace::Scope active(span);
        work(user);
    }
    span->End();
}

void sdk_flush(void) {
    meters->ForceFlush();
}
