// The adapters for OpenTelemetry, of C++ (kmipkit/telemetry.hpp) and of C (kmipkit_otel.h),
// against the SDK of opentelemetry-cpp with its exporters in memory. Built only with
// KMIPKIT_CPP_OPENTELEMETRY.
#include "test_harness.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <future>
#include <memory>
#include <span>
#include <stop_token>
#include <string>
#include <utility>
#include <vector>

#include <kmipkit/telemetry.hpp>

#define KMIPKIT_OTEL_IMPLEMENTATION
#include <kmipkit_otel.h>

#include <opentelemetry/exporters/memory/in_memory_metric_data.h>
#include <opentelemetry/exporters/memory/in_memory_metric_exporter_factory.h>
#include <opentelemetry/exporters/memory/in_memory_span_data.h>
#include <opentelemetry/exporters/memory/in_memory_span_exporter_factory.h>
#include <opentelemetry/sdk/metrics/export/periodic_exporting_metric_reader_factory.h>
#include <opentelemetry/sdk/metrics/export/periodic_exporting_metric_reader_options.h>
#include <opentelemetry/sdk/metrics/meter_provider.h>
#include <opentelemetry/sdk/metrics/meter_provider_factory.h>
#include <opentelemetry/sdk/trace/simple_processor_factory.h>
#include <opentelemetry/sdk/trace/span_data.h>
#include <opentelemetry/sdk/trace/tracer_provider.h>
#include <opentelemetry/sdk/trace/tracer_provider_factory.h>
#include <opentelemetry/trace/scope.h>

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

namespace memory = opentelemetry::exporter::memory;
namespace nostd = opentelemetry::nostd;
namespace sdk = opentelemetry::sdk;
namespace otel = opentelemetry::trace;

/// One span of the library, as it was exported.
struct Call {
    std::string name;
    otel::SpanId parent;
    bool is_client;
    bool failed;
    std::string status;
    std::string method;
    std::string error;
    std::string reason;
};

std::string text(const sdk::trace::SpanData& span, const std::string& name) {
    const auto& all = span.GetAttributes();
    const auto found = all.find(name);
    return found == all.end() ? std::string() : nostd::get<std::string>(found->second);
}

/// The spans of the library that ended since the last time, oldest first.
std::vector<Call> ended(memory::InMemorySpanData& data) {
    std::vector<Call> calls;
    for (const auto& span : data.GetSpans()) {
        const std::string name(span->GetName().data(), span->GetName().size());
        if (name.rfind("KMIP ", 0) != 0) {
            continue;
        }
        KMIP_CHECK_EQ(span->GetInstrumentationScope().GetVersion(), library_version());
        calls.push_back(
            {name,
             span->GetParentSpanId(),
             span->GetSpanKind() == otel::SpanKind::kClient,
             span->GetStatus() == otel::StatusCode::kError,
             std::string(span->GetDescription().data(), span->GetDescription().size()),
             text(*span, "rpc.method"),
             text(*span, "error.type"),
             text(*span, "kmip.result_reason")});
    }
    return calls;
}

/// The one span called `name`.
Call one(const std::vector<Call>& calls, const std::string& name) {
    const auto is = [&](const Call& call) { return call.name == name; };
    KMIP_CHECK_EQ(std::count_if(calls.begin(), calls.end(), is), std::ptrdiff_t{1});
    return *std::find_if(calls.begin(), calls.end(), is);
}

/// A span of the program, active on this thread while it lives.
struct Program {
    explicit Program(otel::Tracer& tracer) : span(tracer.StartSpan("program")), scope(span) {}
    ~Program() { span->End(); }
    Program(const Program&) = delete;
    Program& operator=(const Program&) = delete;

    [[nodiscard]] otel::SpanId id() const { return span->GetContext().span_id(); }

    nostd::shared_ptr<otel::Span> span;
    otel::Scope scope;
};

/// What a `Kept` was asked, and how to answer it.
using Asked = std::promise<std::pair<std::vector<std::uint8_t>, AsyncReply>>;

/// A transport that keeps its request, and answers nothing.
class Kept : public AsyncTransport {
public:
    explicit Kept(std::shared_ptr<Asked> asked) : asked_(std::move(asked)) {}
    void exchange(std::span<const std::uint8_t> request, AsyncReply reply) override {
        asked_->set_value({{request.begin(), request.end()}, std::move(reply)});
    }
    void close() noexcept override {}

private:
    std::shared_ptr<Asked> asked_;
};

/// Exports what is measured now, alone: the exporter keeps the first value of each it is given.
void export_to(
    memory::SimpleAggregateInMemoryMetricData& data, sdk::metrics::MeterProvider& meters) {
    data.Clear();
    meters.ForceFlush();
}

/// How many measures the histogram `name` has, over all its attributes.
std::uint64_t measures(memory::SimpleAggregateInMemoryMetricData& data, const std::string& name) {
    std::uint64_t count = 0;
    for (const auto& [attributes, point] : data.Get("kmipkit", name)) {
        count += nostd::get<sdk::metrics::HistogramPointData>(point).count_;
    }
    return count;
}

/// How many measures of a call have this *Result Reason*.
std::uint64_t measures_of(
    memory::SimpleAggregateInMemoryMetricData& data, const std::string& reason) {
    std::uint64_t count = 0;
    for (const auto& [attributes, point] : data.Get("kmipkit", "rpc.client.call.duration")) {
        const auto found = attributes.find("kmip.result_reason");
        if (found != attributes.end() && nostd::get<std::string>(found->second) == reason) {
            count += nostd::get<sdk::metrics::HistogramPointData>(point).count_;
        }
    }
    return count;
}

/// The last value of `name` whose attributes have every one of `wanted`, or -1.
std::int64_t value(
    memory::SimpleAggregateInMemoryMetricData& data,
    const std::string& name,
    const std::vector<std::pair<std::string, std::string>>& wanted) {
    for (const auto& [attributes, point] : data.Get("kmipkit", name)) {
        const bool all = std::all_of(wanted.begin(), wanted.end(), [&](const auto& pair) {
            const auto found = attributes.find(pair.first);
            return found != attributes.end() &&
                   nostd::get<std::string>(found->second) == pair.second;
        });
        if (all) {
            return nostd::get<std::int64_t>(nostd::get<sdk::metrics::SumPointData>(point).value_);
        }
    }
    return -1;
}

/// The options of the C library for the test server; their texts are those of `given`.
kmip_options in_c(const ClientOptions& given, kmip_otel* telemetry) {
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = given.host.c_str();
    options.port = given.port.value();
    options.server_name = given.server_name->c_str();
    options.ca_file = given.ca_file->c_str();
    options.certificate_file = given.certificate_file->c_str();
    options.key_file = given.key_file->c_str();
    options.trace = &kmip_otel_trace;
    options.trace_user = telemetry;
    return options;
}

/// A completion of C: how it ended, and the span that was active in it.
struct Ended {
    std::promise<std::pair<kmip_status, otel::SpanId>> told;

    static void now(void* user, kmip_status status) {
        static_cast<Ended*>(user)->told.set_value(
            {status, otel::Tracer::GetCurrentSpan()->GetContext().span_id()});
    }
    static void one(void* user, kmip_status status, const void*, const kmip_error*) {
        now(user, status);
    }
    static void batch(
        void* user, kmip_status status, const kmip_batch_results*, const kmip_error*) {
        now(user, status);
    }
};

} // namespace

int main() {
    auto server = TestServer::start();

    auto spans = std::make_shared<memory::InMemorySpanData>(256);
    const std::shared_ptr<otel::TracerProvider> tracers = sdk::trace::TracerProviderFactory::Create(
        sdk::trace::SimpleSpanProcessorFactory::Create(
            memory::InMemorySpanExporterFactory::Create(spans)));
    const auto metrics = std::make_shared<memory::SimpleAggregateInMemoryMetricData>();
    sdk::metrics::PeriodicExportingMetricReaderOptions every;
    every.export_interval_millis = std::chrono::hours(1);
    every.export_timeout_millis = std::chrono::seconds(5);
    const std::shared_ptr<sdk::metrics::MeterProvider> meters =
        sdk::metrics::MeterProviderFactory::Create();
    meters->AddMetricReader(sdk::metrics::PeriodicExportingMetricReaderFactory::Create(
        memory::InMemoryMetricExporterFactory::Create(metrics), every));
    const auto tracer = tracers->GetTracer("program");

    Telemetry telemetry{
        nostd::shared_ptr<opentelemetry::metrics::MeterProvider>(meters),
        nostd::shared_ptr<otel::TracerProvider>(tracers)};

    return run_suite("Telemetry", {
        {"a_call_of_a_client_is_a_measure_and_a_span_under_that_of_the_program", [&] {
            auto options = server.tls_options();
            options.trace = telemetry.trace();
            auto client = Client::connect(options);
            (void)ended(*spans);
            otel::SpanId program;
            {
                const Program active(*tracer);
                program = active.id();
                (void)client.query(query_operations());
                (void)error_of<ServerError>(
                    [&] { (void)client.get("no-such-object").send(); }, ErrorKind::Server);
                auto batch = client.batch();
                (void)batch.add(client.locate().into_request());
                (void)batch.send();
            }
            const auto calls = ended(*spans);
            KMIP_CHECK_EQ(calls.size(), std::size_t{3});
            const Call query = one(calls, "KMIP Query");
            KMIP_CHECK(query.parent == program);
            KMIP_CHECK(query.is_client);
            KMIP_CHECK(!query.failed);
            KMIP_CHECK_EQ(query.method, std::string("Query"));
            KMIP_CHECK_EQ(query.error, std::string());
            const Call missing = one(calls, "KMIP Get");
            KMIP_CHECK(missing.parent == program);
            KMIP_CHECK(missing.failed);
            KMIP_CHECK_EQ(missing.error, std::string(to_string(ErrorKind::Server)));
            KMIP_CHECK_EQ(missing.status, missing.error);
            KMIP_CHECK(!missing.reason.empty());
            KMIP_CHECK(one(calls, "KMIP Batch").parent == program);

            export_to(*metrics, *meters);
            KMIP_CHECK_EQ(measures(*metrics, "rpc.client.call.duration"), std::uint64_t{3});
        }},
        // The server chooses the number: the span says it, and the measure, whose attributes a
        // backend keeps, does not.
        {"a_reason_kmip_does_not_name_is_one_value_of_the_measure", [&] {
            const nostd::shared_ptr<opentelemetry::metrics::MeterProvider> own_meters(meters);
            const nostd::shared_ptr<otel::TracerProvider> own_tracers(tracers);
            kmip_otel* in_c = kmip_otel_new_with(&own_meters, &own_tracers);
            const auto in_cpp = telemetry.trace();
            (void)ended(*spans);
            for (const char* reason : {"0x80000001", "0x80000002"}) {
                kmip_event event{};
                event.size = sizeof event;
                event.kind = KMIP_EVENT_CALL;
                event.operation = "Get";
                event.error_kind = KMIP_STATUS_SERVER;
                event.result_reason = reason;
                kmip_otel_trace(in_c, &event);
                TraceEvent same{};
                same.kind = EventKind::Call;
                same.operation = "Get";
                same.error_kind = ErrorKind::Server;
                same.result_reason = reason;
                in_cpp(same);
            }
            std::vector<std::string> said;
            for (const Call& call : ended(*spans)) {
                said.push_back(call.reason);
            }
            KMIP_CHECK(said == std::vector<std::string>(
                {"0x80000001", "0x80000001", "0x80000002", "0x80000002"}));
            export_to(*metrics, *meters);
            KMIP_CHECK_EQ(measures_of(*metrics, "_OTHER"), std::uint64_t{4});
            KMIP_CHECK_EQ(measures_of(*metrics, "0x80000001"), std::uint64_t{0});
            kmip_otel_free(in_c);
        }},
        {"a_request_of_an_asynchronous_pool_is_under_the_span_where_it_was_made", [&] {
            auto options = server.tls_options();
            options.trace = telemetry.trace();
            auto pool = AsyncPool::open(options, 2);
            (void)ended(*spans);
            otel::SpanId first;
            otel::SpanId second;
            otel::SpanId third;
            std::future<QueryResponse> query;
            std::future<Item> locate;
            std::future<BatchResults> batched;
            // Two in flight, each made under its own span.
            {
                const Program active(*tracer);
                first = active.id();
                query = pool.query(query_operations());
            }
            {
                const Program active(*tracer);
                second = active.id();
                locate = pool.send_raw(pool.locate().into_request());
            }
            (void)query.get();
            (void)locate.get();
            {
                const Program active(*tracer);
                third = active.id();
                auto batch = pool.batch();
                (void)batch.add(pool.create_aes_key(128, kmipkit::KeyPurpose::Encrypt).into_request());
                batched = batch.send_async();
            }
            (void)batched.get();
            // The trace is called before the answer is given: the spans are there.
            auto calls = ended(*spans);
            KMIP_CHECK(first != second);
            KMIP_CHECK(one(calls, "KMIP Query").parent == first);
            KMIP_CHECK(one(calls, "KMIP Locate").parent == second);
            KMIP_CHECK(one(calls, "KMIP Batch").parent == third);

            // Without the context of the program's tracing library, as before 1.4.0: no parent.
            set_trace_context({});
            {
                const Program active(*tracer);
                query = pool.query(query_operations());
            }
            (void)query.get();
            set_trace_context(Telemetry::context());
            calls = ended(*spans);
            KMIP_CHECK(!one(calls, "KMIP Query").parent.IsValid());
        }},
        {"a_request_that_is_cancelled_is_a_span_with_its_error", [&] {
            const auto asked = std::make_shared<Asked>();
            auto pool = AsyncPool::over(std::make_unique<Kept>(asked), Version::V2_1);
            pool.set_trace(telemetry.trace());
            (void)ended(*spans);
            std::stop_source stop;
            otel::SpanId program;
            std::future<QueryResponse> sent;
            {
                const Program active(*tracer);
                program = active.id();
                sent = pool.query(query_operations(), {}, stop.get_token());
            }
            auto [request, reply] = asked->get_future().get();
            stop.request_stop();
            (void)error_of<CancelledError>([&] { (void)sent.get(); }, ErrorKind::Cancelled);
            const auto calls = ended(*spans);
            const Call query = one(calls, "KMIP Query");
            KMIP_CHECK(query.parent == program);
            KMIP_CHECK(query.failed);
            KMIP_CHECK_EQ(query.error, std::string("CANCELLED"));
            pool.close();
            reply.set(respond(Handler{}, request).response);
        }},
        {"the_connections_of_a_pool_are_reported_while_it_is_observed", [&] {
            auto pool = Pool::open(server.tls_options(), 3);
            auto observed = telemetry.observe_pool("kms", pool);
            const std::vector<std::pair<std::string, std::string>> used{
                {"kmip.pool.name", "kms"}, {"kmip.client.connection.state", "used"}};
            {
                auto client = pool.acquire();
                export_to(*metrics, *meters);
                KMIP_CHECK_EQ(value(*metrics, "kmip.client.connection.count", used), 1);
                KMIP_CHECK_EQ(
                    value(*metrics, "kmip.client.connection.max", {{"kmip.pool.name", "kms"}}), 3);
            }
            export_to(*metrics, *meters);
            KMIP_CHECK_EQ(value(*metrics, "kmip.client.connection.count", used), 0);
            KMIP_CHECK_EQ(
                value(
                    *metrics,
                    "kmip.client.connection.count",
                    {{"kmip.pool.name", "kms"}, {"kmip.client.connection.state", "idle"}}),
                1);
            // Observed again, it is reported once, under its last name. What the SDK goes on
            // exporting under the other is the last it was told.
            auto again = telemetry.observe_pool("kms-2", pool);
            {
                const auto client = pool.acquire();
                export_to(*metrics, *meters);
            }
            KMIP_CHECK_EQ(value(*metrics, "kmip.client.connection.count", used), 0);
            const std::vector<std::pair<std::string, std::string>> renamed{
                {"kmip.pool.name", "kms-2"}, {"kmip.client.connection.state", "used"}};
            KMIP_CHECK_EQ(value(*metrics, "kmip.client.connection.count", renamed), 1);
            // The first observation is not of this pool any more.
            observed.stop();
            export_to(*metrics, *meters);
            KMIP_CHECK_EQ(value(*metrics, "kmip.client.connection.count", renamed), 0);
            // Stopped, the pool is not read any more, and may go.
            again.stop();
            {
                const auto client = pool.acquire();
                export_to(*metrics, *meters);
            }
            KMIP_CHECK_EQ(value(*metrics, "kmip.client.connection.count", renamed), 0);
            // Closed while it is observed, it reports nothing, and not that it has none.
            const auto last = telemetry.observe_pool("kms-3", pool);
            export_to(*metrics, *meters);
            pool.close();
            export_to(*metrics, *meters);
            KMIP_CHECK_EQ(
                value(*metrics, "kmip.client.connection.max", {{"kmip.pool.name", "kms-3"}}), 3);
        }},
        {"in_c_a_call_is_a_measure_and_a_span_where_it_was_made", [&] {
            const nostd::shared_ptr<opentelemetry::metrics::MeterProvider> own_meters(meters);
            const nostd::shared_ptr<otel::TracerProvider> own_tracers(tracers);
            kmip_otel* in_use = kmip_otel_new_with(&own_meters, &own_tracers);
            KMIP_CHECK(in_use != nullptr);
            const auto given = server.tls_options();
            const kmip_options options = in_c(given, in_use);
            (void)ended(*spans);
            export_to(*metrics, *meters);
            const std::uint64_t before = measures(*metrics, "rpc.client.call.duration");

            kmip_client* client = nullptr;
            KMIP_CHECK_EQ(kmip_connect(&options, &client, nullptr), KMIP_STATUS_OK);
            kmip_get_request get = KMIP_GET_REQUEST_INIT;
            get.unique_identifier.text = "no-such-object";
            kmip_get_response got = KMIP_GET_RESPONSE_INIT;
            otel::SpanId program;
            {
                const Program active(*tracer);
                program = active.id();
                KMIP_CHECK_EQ(kmip_get(client, &get, &got, nullptr), KMIP_STATUS_SERVER);
            }
            kmip_client_free(client);
            auto calls = ended(*spans);
            const Call missing = one(calls, "KMIP Get");
            KMIP_CHECK(missing.parent == program);
            KMIP_CHECK(missing.is_client && missing.failed);
            KMIP_CHECK_EQ(missing.error, std::string("SERVER"));
            KMIP_CHECK(!missing.reason.empty());
            export_to(*metrics, *meters);
            KMIP_CHECK_EQ(measures(*metrics, "rpc.client.call.duration"), before + 1);

            kmip_async_pool* pool = nullptr;
            KMIP_CHECK_EQ(kmip_async_pool_new(&options, 2, NULL, &pool, nullptr), KMIP_STATUS_OK);
            kmip_otel_observation* observed = kmip_otel_observe_async_pool(in_use, "c", pool);
            KMIP_CHECK(observed != nullptr);
            export_to(*metrics, *meters);
            KMIP_CHECK_EQ(
                value(*metrics, "kmip.client.connection.max", {{"kmip.pool.name", "c"}}), 2);
            // Observed again, it is reported under its last name, and the first is freed all the same.
            kmip_otel_observation* again = kmip_otel_observe_async_pool(in_use, "c-2", pool);
            KMIP_CHECK(again != nullptr);
            kmip_otel_observation_free(observed);
            export_to(*metrics, *meters);
            KMIP_CHECK_EQ(
                value(*metrics, "kmip.client.connection.max", {{"kmip.pool.name", "c-2"}}), 2);
            kmip_otel_observation_free(again);

            // Two in flight, each made under its own span, and one that takes none along.
            const kmip_locate_request locate = KMIP_LOCATE_REQUEST_INIT;
            Ended first;
            Ended second;
            Ended plain;
            otel::SpanId other;
            {
                const Program active(*tracer);
                program = active.id();
                KMIP_CHECK_EQ(
                    kmip_async_get(
                        pool, &get, &kmip_otel_completion, kmip_otel_call(&Ended::one, &first),
                        nullptr),
                    KMIP_STATUS_OK);
            }
            {
                const Program active(*tracer);
                other = active.id();
                KMIP_CHECK_EQ(
                    kmip_async_locate(
                        pool, &locate, &kmip_otel_completion, kmip_otel_call(&Ended::one, &second),
                        nullptr),
                    KMIP_STATUS_OK);
            }
            KMIP_CHECK(first.told.get_future().get() == std::pair(KMIP_STATUS_SERVER, program));
            KMIP_CHECK(second.told.get_future().get() == std::pair(KMIP_STATUS_OK, other));
            calls = ended(*spans);
            KMIP_CHECK(one(calls, "KMIP Get").parent == program);
            KMIP_CHECK(one(calls, "KMIP Locate").parent == other);
            {
                const Program active(*tracer);
                KMIP_CHECK_EQ(
                    kmip_async_locate(pool, &locate, &Ended::one, &plain, nullptr), KMIP_STATUS_OK);
            }
            KMIP_CHECK_EQ(plain.told.get_future().get().first, KMIP_STATUS_OK);
            calls = ended(*spans);
            KMIP_CHECK(!one(calls, "KMIP Locate").parent.IsValid());

            kmip_batch* batch = kmip_async_batch_new(pool);
            KMIP_CHECK_EQ(kmip_batch_add_locate(batch, &locate, nullptr, nullptr), KMIP_STATUS_OK);
            Ended batched;
            {
                const Program active(*tracer);
                program = active.id();
                KMIP_CHECK_EQ(
                    kmip_async_batch_send(
                        pool, batch, &kmip_otel_batch_completion,
                        kmip_otel_batch_call(&Ended::batch, &batched), nullptr),
                    KMIP_STATUS_OK);
            }
            KMIP_CHECK(batched.told.get_future().get() == std::pair(KMIP_STATUS_OK, program));
            kmip_batch_free(batch);
            calls = ended(*spans);
            KMIP_CHECK(one(calls, "KMIP Batch").parent == program);

            // Never sent: nothing is left of it. Nothing is made for no completion.
            kmip_otel_call_drop(kmip_otel_call(&Ended::one, &plain));
            KMIP_CHECK(kmip_otel_call(nullptr, nullptr) == nullptr);
            KMIP_CHECK(kmipkit_otel_detail::calls().waiting.empty());
            kmip_async_pool_free(pool);
            kmip_otel_free(in_use);
        }},
    });
}
