#pragma once

/// Metrics and spans of every call through OpenTelemetry (docs/cpp/telemetry.md). From 1.4.0 on.
///
/// This header is not part of `kmipkit.hpp`: a program includes it only if it uses
/// opentelemetry-cpp, whose API headers it needs (`opentelemetry/...`, 1.12 or later). The library
/// itself does not depend on them.
///
///     kmipkit::Telemetry telemetry; // the providers the program installed
///     options.trace = telemetry.trace();
///     auto pool = kmipkit::Pool::open(options, 4);
///     auto observed = telemetry.observe_pool("kms", pool);

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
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

#include "kmipkit/async_pool.hpp"
#include "kmipkit/enums.hpp"
#include "kmipkit/logs.hpp"
#include "kmipkit/pool.hpp"
#include "kmipkit/version.hpp"

namespace kmipkit {

/// Makes OpenTelemetry metrics and spans of the events of a trace, with the names of
/// docs/telemetry.md. Make one for the program, after its SDK is installed. Safe to use from
/// several threads.
///
/// Making one sets the `TraceContext` of the program (`set_trace_context`) to that of
/// opentelemetry-cpp, so that the span of a request of an asynchronous pool has as its parent the
/// span that was active where the request was made.
class Telemetry {
public:
    /// The instruments, made with the providers the program installed.
    Telemetry()
        : Telemetry(
              opentelemetry::metrics::Provider::GetMeterProvider(),
              opentelemetry::trace::Provider::GetTracerProvider()) {}

    /// The instruments, made with the providers given. The version of the meter and of the tracer
    /// is that of the library (`library_version`).
    Telemetry(
        const opentelemetry::nostd::shared_ptr<opentelemetry::metrics::MeterProvider>& meters,
        const opentelemetry::nostd::shared_ptr<opentelemetry::trace::TracerProvider>& tracers)
        : state_(std::make_shared<State>()) {
        state_->meter = meters->GetMeter(kScope, library_version());
        state_->tracer = tracers->GetTracer(kScope, library_version());
        state_->calls = state_->meter->CreateDoubleHistogram(
            "rpc.client.call.duration", "How long each KMIP call took, retries included.", "s");
        state_->waits = state_->meter->CreateDoubleHistogram(
            "kmip.client.connection.wait_time",
            "How long a call waited for a connection of a full pool.",
            "s");
        set_trace_context(context());
    }

    /// The trace function (`ClientOptions::trace`, `set_trace`). It keeps what it needs: it can
    /// outlive this object.
    [[nodiscard]] TraceCallback trace() const {
        return [state = state_](const TraceEvent& event) { record(*state, event); };
    }

    /// Records one event, for a program that has a trace function of its own and calls this from
    /// it: a call is a measure of `rpc.client.call.duration` and a span; a wait for a pool, a
    /// measure of `kmip.client.connection.wait_time`. Other events are not used.
    void record(const TraceEvent& event) const { record(*state_, event); }

    /// What `set_trace_context` is given: the active context of opentelemetry-cpp.
    [[nodiscard]] static TraceContext context() {
        using opentelemetry::context::Context;
        using opentelemetry::context::RuntimeContext;
        using opentelemetry::context::Token;
        TraceContext how;
        how.capture = []() -> std::shared_ptr<void> {
            return std::make_shared<Context>(RuntimeContext::GetCurrent());
        };
        how.enter = [](const std::shared_ptr<void>& made) -> std::shared_ptr<void> {
            // Detached when it is destroyed.
            return std::shared_ptr<Token>(
                RuntimeContext::Attach(*std::static_pointer_cast<Context>(made)).release());
        };
        return how;
    }

    /// Reports of a pool, until it is destroyed. Destroy it before the pool.
    class Observation {
    public:
        Observation() = default;
        Observation(Observation&&) noexcept = default;
        Observation& operator=(Observation&& other) noexcept {
            stop();
            stop_ = std::move(other.stop_);
            other.stop_ = nullptr;
            return *this;
        }
        Observation(const Observation&) = delete;
        Observation& operator=(const Observation&) = delete;
        ~Observation() { stop(); }

        /// Stops the reports now.
        void stop() noexcept {
            if (stop_) {
                stop_();
                stop_ = nullptr;
            }
        }

    private:
        friend class Telemetry;
        explicit Observation(std::function<void()> how) : stop_(std::move(how)) {}
        std::function<void()> stop_;
    };

    /// Reports the connections of `pool` as `kmip.client.connection.count` (`used` and `idle`) and
    /// `kmip.client.connection.max`, with `kmip.pool.name` `name`, until what it returns is
    /// destroyed: before the pool, which is read when the metrics are collected, and which is not
    /// moved meanwhile. With a
    /// `kmipkit_c` older than 1.2.0, which does not say how many are used, the others are
    /// reported. A pool that is closed reports nothing, and one is reported once: observed again,
    /// under its last name.
    [[nodiscard]] Observation observe_pool(std::string name, const Pool& pool) {
        return observe(std::move(name), &pool, [&pool] { return usage(pool); });
    }

    /// `observe_pool` for an asynchronous pool.
    [[nodiscard]] Observation observe_async_pool(std::string name, const AsyncPool& pool) {
        return observe(std::move(name), &pool, [&pool] { return usage(pool); });
    }

private:
    static constexpr const char* kScope = "kmipkit";

    /// Connections used (-1 if the library does not say), idle, and the most.
    struct Usage {
        std::int64_t used;
        std::int64_t idle;
        std::int64_t most;
    };

    struct Observed {
        std::string name;
        const void* pool;
        /// None if the pool is closed.
        std::function<std::optional<Usage>()> read;
    };

    struct State {
        opentelemetry::nostd::shared_ptr<opentelemetry::metrics::Meter> meter;
        opentelemetry::nostd::shared_ptr<opentelemetry::trace::Tracer> tracer;
        opentelemetry::nostd::unique_ptr<opentelemetry::metrics::Histogram<double>> calls;
        opentelemetry::nostd::unique_ptr<opentelemetry::metrics::Histogram<double>> waits;
        /// While the two instruments are made. Not `mutex`: a collection takes that one with the lock
        /// of the meter, which adding a callback takes too.
        std::mutex making;
        std::mutex mutex;
        std::vector<std::shared_ptr<Observed>> pools;
        opentelemetry::nostd::shared_ptr<opentelemetry::metrics::ObservableInstrument> count;
        opentelemetry::nostd::shared_ptr<opentelemetry::metrics::ObservableInstrument> most;

        ~State() {
            if (count) {
                count->RemoveCallback(&Telemetry::observe_count, this);
                most->RemoveCallback(&Telemetry::observe_most, this);
            }
        }
    };

    template <typename AnyPool>
    static std::optional<Usage> usage(const AnyPool& pool) {
        if (!pool.is_open()) {
            return std::nullopt;
        }
        Usage now{-1, 0, 0};
        try {
            now.idle = static_cast<std::int64_t>(pool.idle());
            now.most = static_cast<std::int64_t>(pool.size());
            now.used = static_cast<std::int64_t>(pool.in_use());
        } catch (...) {
            // A kmipkit_c older than 1.2.0 does not say how many are used.
        }
        return now;
    }

    static void record(State& state, const TraceEvent& event) {
        const double seconds = std::chrono::duration<double>(event.duration).count();
        if (event.kind == EventKind::PoolWaited) {
            state.waits->Record(seconds, opentelemetry::context::RuntimeContext::GetCurrent());
            return;
        }
        if (event.kind != EventKind::Call) {
            return;
        }
        const bool failed = event.error_kind != ErrorKind::Ok;
        const std::string error(to_string(event.error_kind));
        std::map<std::string, std::string> attributes{
            {"rpc.system.name", "kmip"}, {"rpc.method", event.operation}};
        if (failed) {
            attributes.emplace("error.type", error);
        }
        if (!event.result_reason.empty()) {
            attributes.emplace("kmip.result_reason", event.result_reason);
        }
        // The span that is active here is the one of the program: where the call was made.
        const auto current = opentelemetry::context::RuntimeContext::GetCurrent();
        state.calls->Record(seconds, attributes, current);
        const auto system_end = std::chrono::system_clock::now();
        const auto steady_end = std::chrono::steady_clock::now();
        opentelemetry::trace::StartSpanOptions options;
        options.kind = opentelemetry::trace::SpanKind::kClient;
        options.start_system_time = opentelemetry::common::SystemTimestamp(
            system_end - std::chrono::duration_cast<std::chrono::system_clock::duration>(
                             event.duration));
        options.start_steady_time = opentelemetry::common::SteadyTimestamp(
            steady_end - std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                             event.duration));
        options.parent = current;
        const auto span = state.tracer->StartSpan("KMIP " + event.operation, attributes, options);
        if (failed) {
            span->SetStatus(opentelemetry::trace::StatusCode::kError, error);
        }
        opentelemetry::trace::EndSpanOptions end;
        end.end_steady_time = opentelemetry::common::SteadyTimestamp(steady_end);
        span->End(end);
    }

    Observation observe(
        std::string name, const void* pool, std::function<std::optional<Usage>()> read) {
        auto entry = std::make_shared<Observed>(Observed{std::move(name), pool, std::move(read)});
        const std::weak_ptr<State> weak = state_;
        // Made before the pool is among those read: if it cannot be, none is left there.
        Observation observation([weak, entry] {
            if (const auto state = weak.lock()) {
                // Under the lock a collection reads with: after this the pool is not read.
                const std::lock_guard<std::mutex> lock(state->mutex);
                std::erase(state->pools, entry);
            }
        });
        {
            const std::lock_guard<std::mutex> lock(state_->making);
            // Made once: each instrument reads every pool observed.
            if (!state_->count) {
                state_->count = state_->meter->CreateInt64ObservableUpDownCounter(
                    "kmip.client.connection.count",
                    "Connections of a pool, used or idle.",
                    "{connection}");
                state_->most = state_->meter->CreateInt64ObservableUpDownCounter(
                    "kmip.client.connection.max",
                    "The most connections a pool opens.",
                    "{connection}");
                state_->count->AddCallback(&Telemetry::observe_count, state_.get());
                state_->most->AddCallback(&Telemetry::observe_most, state_.get());
            }
        }
        const std::lock_guard<std::mutex> lock(state_->mutex);
        std::erase_if(state_->pools, [pool](const auto& other) { return other->pool == pool; });
        state_->pools.push_back(entry);
        return observation;
    }

    using Int64Result = opentelemetry::nostd::shared_ptr<
        opentelemetry::metrics::ObserverResultT<std::int64_t>>;

    /// Gives `report` the name and the connections of every pool observed.
    template <typename Report>
    static void each(
        const opentelemetry::metrics::ObserverResult& result, void* given, const Report& report) {
        if (!opentelemetry::nostd::holds_alternative<Int64Result>(result)) {
            return;
        }
        const auto& observer = opentelemetry::nostd::get<Int64Result>(result);
        auto* state = static_cast<State*>(given);
        const std::lock_guard<std::mutex> lock(state->mutex);
        for (const auto& pool : state->pools) {
            if (const std::optional<Usage> now = pool->read()) {
                report(*observer, pool->name, *now);
            }
        }
    }

    static void observe_count(opentelemetry::metrics::ObserverResult result, void* given) {
        each(result, given, [](auto& observer, const std::string& name, const Usage& now) {
            if (now.used >= 0) {
                observer.Observe(
                    now.used,
                    std::map<std::string, std::string>{
                        {"kmip.pool.name", name}, {"kmip.client.connection.state", "used"}});
            }
            observer.Observe(
                now.idle,
                std::map<std::string, std::string>{
                    {"kmip.pool.name", name}, {"kmip.client.connection.state", "idle"}});
        });
    }

    static void observe_most(opentelemetry::metrics::ObserverResult result, void* given) {
        each(result, given, [](auto& observer, const std::string& name, const Usage& now) {
            observer.Observe(now.most, std::map<std::string, std::string>{{"kmip.pool.name", name}});
        });
    }

    std::shared_ptr<State> state_;
};

} // namespace kmipkit
