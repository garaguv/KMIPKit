#pragma once

#include <atomic>
#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "kmipkit/batch.hpp"
#include "kmipkit/errors.hpp"
#include "kmipkit/logs.hpp"
#include "kmipkit/request_hook.hpp"
#include "kmipkit/transport.hpp"

#include "kmipkit.h"

/// The native handles of the binding. Each is in a state shared by the object of the
/// program and by what came from it (a batch, a lent client, a call in progress), so
/// that none is left with a handle another freed.
namespace kmipkit::detail {

/// Marks, while it lives, that this thread is in a call made with `what`: a function
/// the library calls can then be refused what would wait for that very call.
class Inside {
public:
    explicit Inside(const void* what) noexcept : what_(what), before_(top_) { top_ = this; }
    Inside(const Inside&) = delete;
    Inside& operator=(const Inside&) = delete;
    ~Inside() noexcept { top_ = before_; }

    [[nodiscard]] static bool of(const void* what) noexcept {
        for (const Inside* at = top_; at != nullptr; at = at->before_) {
            if (at->what_ == what) {
                return true;
            }
        }
        return false;
    }

private:
    const void* what_;
    const Inside* before_;
    static inline thread_local const Inside* top_ = nullptr;
};

/// What a thread is `Inside` of while the library calls a trace, a request hook or a logger.
/// The two marks are told apart by their address, and their values differ because MSVC's linker
/// may give equal constants one address (`/OPT:ICF`).
inline constexpr char kCallback = 1;

/// What a thread is `Inside` of, as well, while an asynchronous pool calls a function, on its own
/// thread or, its request hook, on that of a `validate_request`; and in a logger, which does not
/// know its thread. Closing an asynchronous pool there could wait for itself.
inline constexpr char kPoolCallback = 2;

/// The `kmip_trace_function` of every trace: `user` is the `TraceCallback`.
extern "C" void kmipkit_cpp_trace(void* user, const kmip_event* ev);

/// The `kmip_request_hook` of every request hook: `user` is the `RequestHook`.
extern "C" void kmipkit_cpp_request_hook(
    void* user, const std::uint8_t* message, std::size_t len, kmip_verdict* verdict);

[[noreturn]] inline void throw_closed(const char* what) {
    throw ClosedError(std::string(what) + " is closed");
}

[[noreturn]] inline void throw_inside(const char* what) {
    throw InvalidArgumentError(std::string(what) +
            " is in a call on this thread: a function the library calls (trace, request "
            "hook, transport, handler, stream, logger) cannot use or close what it runs under");
}

struct PoolState;

struct ClientState {
    static constexpr const char* kName = "Client";
    std::mutex mutex;
    std::atomic<kmip_client*> handle{nullptr};
    std::uint32_t version{0}; // told after it is closed, too
    std::shared_ptr<PoolState> pool; // of a lent client: freed after it
    TraceCallback trace;
    RequestHook hook;
    std::unique_ptr<CustomTransport> transport;
    Responder* responder{nullptr}; // of `transport`, which is asked for it once

    ~ClientState() noexcept { kmip_client_free(handle); }
};

struct ConnectionState {
    static constexpr const char* kName = "Connection";
    std::mutex mutex;
    std::atomic<kmip_connection*> handle{nullptr};
    /// Had by whoever frees the handle, or ends a call that has `mutex`.
    std::mutex freeing;
    /// Closed by a function of the handler: `serve` frees the handle when it ends.
    std::atomic<bool> closing{false};
    /// Read once, when it is accepted: `serve` has `mutex` for as long as it lasts.
    std::string peer;
    std::vector<std::uint8_t> peer_certificate;

    ~ConnectionState() noexcept { kmip_connection_free(handle); }
};

/// The use of a client or a connection by one thread; the others wait.
template <typename State>
class Use {
public:
    explicit Use(std::shared_ptr<State> state) : state_(std::move(state)) {
        if (!state_) {
            throw_closed(State::kName);
        }
        if (Inside::of(state_.get())) {
            throw_inside(State::kName);
        }
        lock_ = std::unique_lock(state_->mutex);
        inside_.emplace(state_.get());
    }

    [[nodiscard]] State* operator->() const noexcept { return state_.get(); }

    /// The handle; throws if it is closed.
    [[nodiscard]] auto* handle() const {
        auto* open = state_->handle.load();
        bool closed = open == nullptr;
        if constexpr (requires { state_->pool; }) {
            closed = closed || (state_->pool && state_->pool->closing);
        }
        if (closed) {
            throw_closed(State::kName);
        }
        return open;
    }

private:
    std::shared_ptr<State> state_;
    std::unique_lock<std::mutex> lock_;
    std::optional<Inside> inside_;
};

/// Closes a client, or gives it back to its pool, once the call another thread makes
/// with it ends.
void close_client(const std::shared_ptr<ClientState>& state);

/// What several threads use at once: they share `mutex`, and whoever frees has it alone.
template <typename Handle>
struct SharedState {
    std::shared_mutex mutex;
    /// Set before waiting for `mutex`, so that no new use holds up the closing.
    std::atomic<bool> closing{false};
    Handle* handle{nullptr};
};

struct PoolState : SharedState<kmip_pool> {
    std::mutex freeing;
    std::size_t size{0}; // told after it is closed, too
    TraceCallback trace;
    RequestHook hook;
    std::mutex lent_mutex;
    std::vector<std::weak_ptr<ClientState>> lent;

    ~PoolState() noexcept { kmip_pool_free(handle); }
};

struct ListenerState : SharedState<kmip_listener> {
    std::uint16_t port{0};
    std::string address; // told after it is closed, too

    ~ListenerState() noexcept { kmip_listener_free(handle); }
};

#ifndef KMIP_NO_ASYNC
/// A trace or a request hook of an asynchronous pool, which can be replaced while requests run.
///
/// A request may call the one the pool had when it was sent, and those set since, until it is
/// answered. So each refers to the one that replaced it, and each request to the one it started
/// with: one that was replaced goes with the last request that could call it.
template <typename Function>
struct Replaceable {
    explicit Replaceable(Function given)
        : function(std::make_shared<const Function>(std::move(given))) {}
    explicit Replaceable(std::shared_ptr<const Function> given) : function(std::move(given)) {}
    Replaceable(const Replaceable&) = delete;
    Replaceable& operator=(const Replaceable&) = delete;

    /// Frees those after it in a loop: each in the destructor of the one before would take as
    /// much stack as replacements were made while one request was in flight.
    ~Replaceable() noexcept {
        static thread_local std::shared_ptr<Replaceable>* rest = nullptr;
        if (rest == nullptr) {
            rest = &next;
            while (next) {
                std::exchange(next, nullptr).reset();
            }
            rest = nullptr;
        } else if (!*rest) {
            *rest = std::move(next);
        }
    }

    /// What C calls; never null.
    const std::shared_ptr<const Function> function;
    std::shared_ptr<Replaceable> next;
    /// In a client taken from a pool, the others of the pool that its connection may have.
    std::vector<std::shared_ptr<const Function>> others;
};

/// What a client has that was asked for when the pool had `first`: the last of those that replaced
/// it until now, and not what holds those set later. With the lock of the functions of the pool.
template <typename Function>
[[nodiscard]] std::shared_ptr<Replaceable<Function>> lent(
    const std::shared_ptr<Replaceable<Function>>& first) {
    std::vector<std::shared_ptr<const Function>> others;
    const auto* last = first.get();
    for (; last->next; last = last->next.get()) {
        others.push_back(last->function);
    }
    auto mine = std::make_shared<Replaceable<Function>>(last->function);
    mine->others = std::move(others);
    return mine;
}

/// What the program gave to `set_trace_context`, or null.
[[nodiscard]] std::shared_ptr<const TraceContext> trace_context_now();

/// What `capture` gave where a request was made, and how to make it current.
struct Captured {
    std::shared_ptr<const TraceContext> how;
    std::shared_ptr<void> what;

    /// Current until what it returns is destroyed; nothing if nothing was taken.
    [[nodiscard]] std::shared_ptr<void> enter() const noexcept {
        try {
            if (how && how->enter) {
                return how->enter(what);
            }
        } catch (...) {
            // The program's: the trace runs without it.
        }
        return nullptr;
    }
};

/// What an asynchronous pool, or one of its requests, may call.
struct PoolFunctions {
    std::shared_ptr<Replaceable<TraceCallback>> trace;
    std::shared_ptr<Replaceable<RequestHook>> hook;
};

struct AsyncPoolState : SharedState<kmip_async_pool> {
    std::mutex freeing;
    /// Whether a thread of its own is closing it (`close_now`): who destroys the pool does not wait.
    std::atomic<bool> left{false};
    std::unique_ptr<AsyncTransport> transport;
    std::mutex functions_mutex;
    PoolFunctions functions;
    /// The pool C cancels the requests of this one in: itself, or the one a client was taken from.
    const kmip_async_pool* requests{nullptr};
    std::uint32_t version{0}; // told after it is closed, too
    std::size_t size{0}; // the same
    std::mutex lent_mutex;
    std::vector<std::weak_ptr<AsyncPoolState>> lent;

    // Of a client taken from a pool (`AsyncClient`): `handle` is the pool of one connection that
    // it is, and goes with `client`.
    std::shared_ptr<AsyncPoolState> from; // freed after it
    kmip_async_client* client{nullptr};
    void (*free_client)(kmip_async_client*){nullptr};

    /// Frees what `handle` was; not with a lock held, for a pool waits for its answers.
    void free(kmip_async_pool* had) noexcept {
        if (from) {
            free_client(std::exchange(client, nullptr));
        } else {
            kmip_async_pool_free(had);
        }
    }

    /// Those a request made now may call: it keeps them until it ends.
    [[nodiscard]] PoolFunctions functions_now() {
        const std::lock_guard<std::mutex> lock(functions_mutex);
        return functions;
    }

    ~AsyncPoolState() noexcept { free(handle); }
};
#else
struct AsyncPoolState {};
#endif

/// The use of a pool or a listener, shared with other threads.
template <typename State>
class Share {
public:
    explicit Share(std::shared_ptr<State> state)
        : state_(std::move(state)), nested_(Inside::of(state_.get())), inside_(state_.get()) {
        bool closed = !state_ || state_->closing;
        if constexpr (requires { state_->from; }) {
            closed = closed || (state_->from && state_->from->closing);
        }
        if (!closed) {
            // A callback of a call this thread makes already shares it.
            if (!nested_) {
                lock_ = std::shared_lock(state_->mutex);
            }
            handle_ = state_->handle;
        }
    }

    /// The handle, or null if it is closed.
    [[nodiscard]] auto* handle() const noexcept { return handle_; }

private:
    std::shared_ptr<State> state_;
    bool nested_;
    Inside inside_;
    std::shared_lock<std::shared_mutex> lock_;
    decltype(State::handle) handle_{nullptr};
};

/// What a batch is: its handle in C, and how to read the answer to each of its requests.
struct BatchState {
    BatchState() = default;
    BatchState(const BatchState&) = delete;
    BatchState& operator=(const BatchState&) = delete;
    ~BatchState() noexcept;

    kmip_batch* handle{nullptr};
    std::uint64_t number{0}; // which batch of the process it is, in its receipts and its results
    std::shared_ptr<ClientState> client;
    std::shared_ptr<AsyncPoolState> pool;
    /// Of each request, what C gave for it and what reads its response. A list, for one made
    /// before C has the request can be put here after with nothing that fails.
    std::list<std::pair<std::size_t, Batch::Extractor>> requests;
    bool keep_payloads{false};
};

} // namespace kmipkit::detail
