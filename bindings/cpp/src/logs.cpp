#include "kmipkit/logs.hpp"
#include "kmipkit/version.hpp"
#include "detail/convert.hpp"
#include "detail/state.hpp"

#include <array>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "kmipkit.h"

namespace kmipkit {

namespace {

// One change of the logs at a time.
std::mutex g_setting;

using Callback = std::shared_ptr<const LogCallback>;

// Held only to read or change the callbacks, never during a call: kmip_log_set waits for them.
std::mutex g_callback_mutex;
// Those the library may have, by the number each was given with: it says which it calls, so a
// change is in one place, where the library makes it.
std::map<std::uintptr_t, Callback> g_given;
// The last one set, for the lines of the binding's own.
// shortcut: of two changes at once, the last to return; matters if the two callbacks differ.
Callback g_callback;
// The number of the last change begun, and how many are in progress.
std::uintptr_t g_begun = 0;
unsigned g_changing = 0;
// The `kmip_log_set` of the other libraries of KMIPKit in the program, and what they are given: what
// the program said last, if it said anything.
std::vector<detail::LogSet> g_others;
struct Said {
    std::uint32_t level;
    void (*function)(void*, std::uint32_t, const char*, const char*);
    void* number;
};
std::optional<Said> g_said;
// Held while the callback has a line of the binding's own, for which kmip_log_set does not wait.
std::shared_mutex g_own_line;

Callback current_callback() {
    const std::lock_guard<std::mutex> lock(g_callback_mutex);
    return g_callback;
}

Callback given_callback(void* number) {
    const std::lock_guard<std::mutex> lock(g_callback_mutex);
    const auto found = g_given.find(reinterpret_cast<std::uintptr_t>(number));
    return found != g_given.end() ? found->second : nullptr;
}

/// A line with the names of C++. Only the hint of an error is the library's own text: the
/// rest may quote the server.
std::string in_cpp(std::uint32_t level, std::string_view line) {
    const auto hint = level == KMIP_LOG_ERROR ? line.find("; hint: ") : std::string_view::npos;
    if (hint == std::string_view::npos) {
        return std::string(line);
    }
    return std::string(line.substr(0, hint)) + detail::translate_c_names(line.substr(hint));
}

extern "C" void log_trampoline(
    void* user, std::uint32_t level, const char* target, const char* message) {
    const detail::Inside inside(&detail::kCallback);
    const detail::Inside pool(&detail::kPoolCallback);
    const detail::Inside line(&g_own_line);
    try {
        if (const auto callback = given_callback(user)) {
            (*callback)(LogRecord{
                static_cast<LogLevel>(level),
                detail::get_text(target),
                in_cpp(level, message != nullptr ? message : "")});
        }
    } catch (...) {
        // Never allow C++ exceptions to unwind across the C callback boundary.
    }
}

void turn_off() noexcept {
    try {
        set_logger(LogLevel::Off);
    } catch (...) {
        // Nothing to turn off: the library is not the one of this binding.
    }
}

} // namespace

void set_logger(LogLevel level, LogCallback callback) {
    check_abi();
    // Destroyed last, without the locks: what they let go of may be anything of the program.
    Callback given;
    std::map<std::uintptr_t, Callback> replaced;
    std::unique_lock<std::mutex> setting(g_setting, std::defer_lock);
    // Another thread may have it while it waits for the function this one is in.
    if (!detail::Inside::of(&detail::kCallback)) {
        setting.lock();
    }
    if (level != LogLevel::Off && callback) {
        given = std::make_shared<const LogCallback>(std::move(callback));
    }
    const auto function = given ? &log_trampoline : nullptr;
    std::uintptr_t number = 0;
    bool alone = false;
    {
        const std::lock_guard<std::mutex> lock(g_callback_mutex);
        if (given) {
            g_given.emplace(g_begun + 1, given);
        }
        number = ++g_begun;
        alone = g_changing++ == 0;
    }
    const Said said{static_cast<std::uint32_t>(level), function, reinterpret_cast<void*>(number)};
    const kmip_status st = kmip_log_set(said.level, said.function, said.number);
    if (st == KMIP_STATUS_OK) {
        std::vector<detail::LogSet> others;
        {
            const std::lock_guard<std::mutex> lock(g_callback_mutex);
            g_said = said;
            others = g_others;
        }
        // Before the callbacks replaced are let go: these had them too.
        for (const detail::LogSet set : others) {
            set(said.level, said.function, said.number);
        }
    }
    {
        const std::lock_guard<std::mutex> lock(g_callback_mutex);
        --g_changing;
        auto own = g_given.extract(number);
        if (st == KMIP_STATUS_OK) {
            // Two changes at once, one from inside a callback, leave unknown which the library has
            // last: the callbacks stay until the next change.
            if (alone && number == g_begun) {
                replaced.swap(g_given);
            }
            g_given.insert(std::move(own));
            g_callback.swap(given);
        }
    }
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, nullptr);
    }
    if (setting.owns_lock()) {
        const std::lock_guard<std::shared_mutex> no_line_in_progress(g_own_line);
    }
}

void detail::logs_too(LogSet set) {
    std::optional<Said> said;
    {
        const std::lock_guard<std::mutex> lock(g_callback_mutex);
        g_others.push_back(set);
        said = g_said;
    }
    if (said) {
        set(said->level, said->function, said->number);
    }
}

LogLevel log_level() noexcept {
    return static_cast<LogLevel>(kmip_log_level());
}

ScopedLogger::ScopedLogger(LogLevel level, LogCallback callback) : active_(true) {
    set_logger(level, std::move(callback));
}

ScopedLogger::ScopedLogger(ScopedLogger&& other) noexcept : active_(other.active_) {
    other.active_ = false;
}

ScopedLogger& ScopedLogger::operator=(ScopedLogger&& other) noexcept {
    if (this != &other) {
        // There is one logger: if `other` has one, it replaced that of this already.
        if (active_ && !other.active_) {
            turn_off();
        }
        active_ = std::exchange(other.active_, false);
    }
    return *this;
}

ScopedLogger::~ScopedLogger() noexcept {
    if (active_) {
        turn_off();
    }
}

namespace {

/// `text` as the library writes its own lines: on one, with a control character, U+2028 and U+2029 as
/// an escape. What the server sent and an exception quotes cannot pass for another line.
std::string on_one_line(std::string_view text) {
    std::string line;
    for (std::size_t at = 0; at < text.size();) {
        const auto octet = [&](std::size_t next) {
            return at + next < text.size() ? static_cast<unsigned char>(text[at + next]) : 0U;
        };
        unsigned code = octet(0);
        std::size_t bytes = 1;
        if (code == 0xC2 && octet(1) >= 0x80 && octet(1) < 0xA0) {
            code = octet(1);
            bytes = 2;
        } else if (code == 0xE2 && octet(1) == 0x80 && (octet(2) == 0xA8 || octet(2) == 0xA9)) {
            code = 0x2028 + (octet(2) - 0xA8);
            bytes = 3;
        } else if (code >= 0x20 && code != 0x7F) {
            line += text[at++];
            continue;
        }
        at += bytes;
        if (code == '\n') {
            line += "\\n";
        } else if (code == '\r') {
            line += "\\r";
        } else if (code == '\t') {
            line += "\\t";
        } else {
            std::array<char, 12> escape{};
            std::snprintf(escape.data(), escape.size(), "\\u{%x}", code);
            line += escape.data();
        }
    }
    return line;
}

} // namespace

namespace detail {

void log_failure(const char* message, const char* what) noexcept {
    // A logger that itself answers a request is not told of it in the middle of a line, as with
    // the lines of the library: it could be for ever.
    if (Inside::of(&g_own_line)) {
        return;
    }
    try {
        const std::shared_lock<std::shared_mutex> line(g_own_line);
        const Inside own(&g_own_line);
        const Inside inside(&kCallback);
        const LogRecord record{LogLevel::Error, "kmipkit", std::string(message) + ": " + on_one_line(what)};
        if (const auto callback = current_callback()) {
            (*callback)(record);
        } else if (log_level() != LogLevel::Off) {
            std::cerr << "ERROR " + record.target + ": " + record.message + "\n";
        }
    } catch (...) {
        // Not even from a logger does an exception cross into the library.
    }
}

namespace {
std::mutex trace_context_mutex;
std::shared_ptr<const TraceContext> trace_context;
} // namespace

#ifndef KMIP_NO_ASYNC
std::shared_ptr<const TraceContext> trace_context_now() {
    const std::lock_guard<std::mutex> lock(trace_context_mutex);
    return trace_context;
}
#endif

extern "C" void kmipkit_cpp_trace(void* user, const kmip_event* ev) {
    const auto& callback = *static_cast<const TraceCallback*>(user);
    const Inside inside(&kCallback);
    try {
        callback(event_from_c(*ev));
    } catch (const std::exception& failure) {
        // Never allow C++ exceptions to unwind across C callbacks.
        log_failure("a trace failed; the call goes on", failure.what());
    } catch (...) {
        log_failure("a trace failed; the call goes on", "not a std::exception");
    }
}

TraceEvent event_from_c(const kmip_event& ev) {
    TraceEvent out{};
    out.kind = static_cast<EventKind>(ev.kind);
    out.text = get_text(ev.text);
    out.message = get_text(ev.message);
    out.elapsed = std::chrono::microseconds(ev.elapsed_us);
    out.host = get_text(ev.host);
    out.port = ev.port;
    out.attempt = ev.attempt;
    out.attempts = ev.attempts;
    if (ev.error != nullptr) {
        out.error = ev.error; // It may quote the server: only the hint is the library's alone.
    }
    if (ev.hint != nullptr) {
        out.hint = translate_c_names(ev.hint);
    }
    out.operation = get_text(ev.operation);
    out.duration = std::chrono::microseconds(ev.duration_us);
    out.error_kind = static_cast<ErrorKind>(ev.error_kind);
    out.nothing_was_sent = ev.nothing_was_sent;
    out.result_reason = get_text(ev.result_reason);
    return out;
}

} // namespace detail

void set_trace_context(TraceContext context) {
    std::shared_ptr<const TraceContext> given;
    if (context.capture && context.enter) {
        given = std::make_shared<const TraceContext>(std::move(context));
    }
    // Let go of after the lock: the old one is the program's, and may destroy anything.
    const std::lock_guard<std::mutex> lock(detail::trace_context_mutex);
    detail::trace_context.swap(given);
}

} // namespace kmipkit
