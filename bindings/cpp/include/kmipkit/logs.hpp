#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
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
    /// The operation of the call as KMIP names it, `Batch` for a batch (`Call`). From 1.2.0 on.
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
};

/// Callback receiving client trace events.
using TraceCallback = std::function<void(const TraceEvent&)>;

} // namespace kmipkit
