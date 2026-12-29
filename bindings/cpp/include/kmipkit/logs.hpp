#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

#include "kmipkit/enums.hpp"

namespace kmipkit {

/// A log record emitted by the native KMIPKit library.
struct LogRecord {
    LogLevel level{LogLevel::Off};
    std::string target{};
    std::string message{};
};

/// Callback receiving native KMIPKit log records.
using LogCallback = std::function<void(const LogRecord&)>;

/// Turns the library's logs on, from the most important down to `level`, or off. Each line goes
/// to `callback`, from any thread and from several at once, or to the standard error if it is
/// empty. Once this returns, the callback given before is called no more: it waits for its
/// calls in progress (but not when called from a callback of the library), so hold no lock the
/// callback takes.
void set_logger(LogLevel level, LogCallback callback = {});

namespace detail {
/// The `kmip_log_set` of another library of KMIPKit (`kmipkit::agility`): the logs of that library go
/// where these do, now and whenever `set_logger` is called. Not for programs.
using LogSet = std::uint32_t (*)(
    std::uint32_t, void (*)(void*, std::uint32_t, const char*, const char*), void*);
void logs_too(LogSet set);
} // namespace detail

/// Returns the active native log level.
[[nodiscard]] LogLevel log_level() noexcept;

/// RAII guard that installs a logger and disables logging on destruction.
class ScopedLogger {
public:
    ScopedLogger(LogLevel level, LogCallback callback);
    ScopedLogger(const ScopedLogger&) = delete;
    ScopedLogger& operator=(const ScopedLogger&) = delete;
    ScopedLogger(ScopedLogger&& other) noexcept;
    ScopedLogger& operator=(ScopedLogger&& other) noexcept;
    ~ScopedLogger() noexcept;

private:
    bool active_{false};
};

/// An event emitted during client request/response/retry/reconnect activity.
struct TraceEvent {
    EventKind kind{EventKind::Request};
    std::string text{};
    std::string message{};
    std::chrono::microseconds elapsed{0};
    std::string host{};
    std::uint16_t port{0};
    std::uint32_t attempt{0};
    std::uint32_t attempts{0};
    std::string error{};
    std::string hint{};
    /// The operation of the call as KMIP names it, `Batch` for a batch, `Message`
    /// for one already encoded (`Call`). From 1.2.0 on.
    std::string operation{};
    /// How long the whole call took (`Call`), or how long it waited for a connection
    /// (`PoolWaited`). From 1.2.0 on.
    std::chrono::microseconds duration{0};
    /// The kind of error the call failed with; `ErrorKind::Ok` if it succeeded (`Call`).
    /// From 1.2.0 on.
    ErrorKind error_kind{ErrorKind::Ok};
    /// The server's Result Reason as KMIP names it (`Item Not Found`), or empty (`Call`).
    /// From 1.2.0 on.
    std::string result_reason{};
    /// Of a call that was cancelled (`Call`, with `ErrorKind::Cancelled`), whether it is certain that
    /// nothing of it was sent: false if the server may have done it. In every other event it is
    /// false, and says nothing. From 1.6.0 on.
    bool nothing_was_sent{false};
};

/// Callback receiving client trace events.
using TraceCallback = std::function<void(const TraceEvent&)>;

/// How the program's tracing library keeps what is current (its active span): what lets the trace
/// of an asynchronous pool, which is called on the thread of the pool, run as where its request was
/// made. `kmipkit/telemetry.hpp` gives the one of opentelemetry-cpp. Neither function can close an
/// `AsyncPool`: that throws. From 1.4.0 on.
struct TraceContext {
    /// What is current on the thread that calls it: called where a request of an asynchronous
    /// pool that has a trace is made. Kept with the request until it is answered.
    std::function<std::shared_ptr<void>()> capture{};
    /// Makes current, on the thread that calls it, what `capture` gave, until what it returns is
    /// destroyed: called on the thread of the pool round the trace of each event of that request,
    /// and round what the program is given when the request is answered.
    std::function<std::shared_ptr<void>(const std::shared_ptr<void>&)> enter{};
};

/// Sets the `TraceContext` of the program, for every asynchronous pool; an empty one sets none,
/// which is how it starts. The requests made before keep what they took. From 1.4.0 on.
void set_trace_context(TraceContext context);

} // namespace kmipkit
