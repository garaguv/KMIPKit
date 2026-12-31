// Metrics of every call from the events of the trace: the operation, how long it took and why it
// failed (`EventKind::Call`), and how long a call waited for a connection of a pool
// (`EventKind::PoolWaited`). A program hands them to its metrics library (the OpenTelemetry C++
// SDK, a Prometheus client); this one counts them and prints them.

#include "common.hpp"

#include <chrono>
#include <iostream>
#include <mutex>

namespace {

using namespace kmipkit;

/// What the trace counts. The clients of a pool call it from several threads.
struct Metrics {
    std::mutex lock;
    int calls{0};
    int failed{0};
    std::chrono::microseconds time{0};
};

} // namespace

int main() {
    Metrics metrics;
    auto options = examples::options_from_env();
    options.trace = [&metrics](const TraceEvent& event) {
        if (event.kind == EventKind::Call) {
            std::cout << event.operation << " took " << event.duration.count() << " us";
            if (event.error_kind != ErrorKind::Ok) {
                std::cout << ", failed (" << static_cast<unsigned>(event.error_kind)
                          << (event.result_reason.empty() ? "" : ", ") << event.result_reason << ')';
            }
            std::cout << '\n';
            const std::lock_guard<std::mutex> guard(metrics.lock);
            ++metrics.calls;
            metrics.failed += event.error_kind != ErrorKind::Ok ? 1 : 0;
            metrics.time += event.duration;
        } else if (event.kind == EventKind::PoolWaited) {
            std::cout << "waited " << event.duration.count() << " us for a connection\n";
        }
    };
    auto pool = Pool::open(options, 2);
    {
        auto client = pool.acquire();
        // A pool says how many of its connections are lent: a gauge.
        std::cout << "connections in use: " << pool.in_use() << " of " << pool.size() << '\n';
        const Id key = client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).send().unique_identifier;
        // A failure is a call too, with its kind and the server's reason.
        try {
            (void)client.get("no such object").send();
        } catch (const ServerError&) {
        }
        client.retire(key, examples::revocation_reason());
    }
    std::cout << metrics.calls << " calls, " << metrics.failed << " failed, "
              << metrics.time.count() / 1000.0 << " ms in all\n";
    return 0;
}
