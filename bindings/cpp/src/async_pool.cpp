#include "kmipkit/async_pool.hpp"
#include "kmipkit/errors.hpp"
#include "kmipkit/version.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"
#include "detail/kem.hpp"
#include "detail/parts.hpp"
#include "detail/purge.hpp"
#include "detail/rotate.hpp"
#include "detail/state.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <stop_token>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "kmipkit.h"

namespace kmipkit {

namespace detail {
// Generated in src/generated/operations.cpp:
DestroyResponse from_c(const kmip_destroy_response& c);
PollResponse from_c(const kmip_poll_response& c);
} // namespace detail

AsyncPool::AsyncPool(std::shared_ptr<detail::AsyncPoolState> state) noexcept
    : state_(std::move(state)) {}

AsyncPool::AsyncPool(AsyncPool&& other) noexcept = default;

AsyncPool& AsyncPool::operator=(AsyncPool&& other) noexcept {
    AsyncPool taken(std::move(other));
    std::swap(state_, taken.state_);
    return *this;
}

AsyncPool::~AsyncPool() noexcept {
#ifndef KMIP_NO_ASYNC
    if (state_ && state_->left) {
        return;
    }
#endif
    try {
        close();
    } catch (...) {
        // Destroyed by a function the library calls: `let_go` frees it.
    }
}

AsyncClient::AsyncClient(std::shared_ptr<detail::AsyncPoolState> state) noexcept
    : AsyncPool(std::move(state)) {}

#ifdef KMIP_NO_ASYNC

// Without the asynchronous pool in the library, none can be opened: what else is here only
// has to link.

namespace {

[[noreturn]] void throw_no_async() {
    throw LibraryError(
        ErrorKind::Configuration,
        "kmipkit_c was built without asynchronous pool support (KMIP_NO_ASYNC)");
}

} // namespace

namespace detail {
struct AsyncPartsState {};
} // namespace detail

template <typename Response>
template <typename Piece>
std::future<Piece> AsyncPartsOf<Response>::add_c(
    std::span<const std::uint8_t>, bool, std::stop_token) {
    throw_no_async();
}
template <typename Response>
std::future<void> AsyncPartsOf<Response>::add_file_c(
    std::string_view, std::size_t, std::stop_token) {
    throw_no_async();
}
template <typename Response>
std::future<Response> AsyncPartsOf<Response>::finish(std::stop_token) {
    throw_no_async();
}
template <typename Response>
void AsyncPartsOf<Response>::close() {}

#define KMIPKIT_NONE(name, Name, Made)                                              \
    Async##Made AsyncClient::name##_parts(const Name##Request&, const CallOptions&) const { \
        throw_no_async();                                                           \
    }
KMIPKIT_PARTS(KMIPKIT_NONE)
#undef KMIPKIT_NONE

AsyncPool AsyncPool::open(const ClientOptions&, std::size_t, std::stop_token) { throw_no_async(); }
std::future<AsyncPool> AsyncPool::open_async(ClientOptions, std::size_t, std::stop_token) {
    throw_no_async();
}
AsyncPool AsyncPool::over(std::unique_ptr<AsyncTransport>, std::optional<Version>) {
    throw_no_async();
}
void AsyncPool::add_credential(const Item&) { throw_no_async(); }
bool AsyncPool::remove_credential(const Item&) { throw_no_async(); }
void AsyncPool::add_vendor(const Vendor&) { throw_no_async(); }
void AsyncPool::set_settings(const Settings&) { throw_no_async(); }
Settings AsyncPool::settings() const { throw_no_async(); }
void AsyncPool::set_trace(TraceCallback) { throw_no_async(); }
void AsyncPool::set_request_hook(RequestHook) { throw_no_async(); }
AsyncReply::AsyncReply(std::shared_ptr<detail::AsyncReplyState> state) noexcept
    : state_(std::move(state)) {}
void AsyncReply::set(std::span<const std::uint8_t>) const noexcept {}
void AsyncReply::fail(std::string_view) const {}
void AsyncReply::fail(ErrorKind, std::string_view) const {}
void AsyncReply::fail_unsent(std::string_view) const {}
void AsyncPool::close() {}
void AsyncPool::close_now() {}
bool AsyncPool::is_open() const noexcept { return false; }
Version AsyncPool::version() const { throw_no_async(); }
std::optional<TlsDetails> AsyncPool::tls_details() const { throw_no_async(); }
std::size_t AsyncPool::size() const noexcept { return 0; }
std::size_t AsyncPool::idle() const noexcept { return 0; }
std::size_t AsyncPool::in_use() const noexcept { return 0; }
std::size_t AsyncPool::in_flight() const noexcept { return 0; }
void AsyncPool::submit_c(
    std::uint32_t,
    const ToC&,
    const CallOptions&,
    std::stop_token,
    std::function<void(const void*)>,
    std::function<void(std::exception_ptr)>) const {
    throw_no_async();
}
std::future<Item> AsyncPool::send_raw_c(
    std::uint32_t, const ToC&, const CallOptions&, std::stop_token) const {
    throw_no_async();
}
void AsyncPool::send_raw_then_c(
    std::uint32_t,
    const ToC&,
    const CallOptions&,
    std::stop_token,
    std::function<void(Item)>,
    std::function<void(std::exception_ptr)>) const {
    throw_no_async();
}
std::future<Item> AsyncPool::send_operation(
    std::uint32_t, const std::vector<Item>&, const CallOptions&, std::stop_token) const {
    throw_no_async();
}
void AsyncPool::send_operation_then(
    std::uint32_t,
    const std::vector<Item>&,
    const CallOptions&,
    std::stop_token,
    std::function<void(Item)>,
    std::function<void(std::exception_ptr)>) const {
    throw_no_async();
}
std::future<Secret> AsyncPool::exchange(
    std::span<const std::uint8_t>, const CallOptions&, std::stop_token) const {
    throw_no_async();
}
void AsyncPool::exchange_then(
    std::span<const std::uint8_t>,
    const CallOptions&,
    std::stop_token,
    std::function<void(Secret)>,
    std::function<void(std::exception_ptr)>) const {
    throw_no_async();
}
std::future<AsyncClient> AsyncPool::acquire(std::stop_token) const { throw_no_async(); }
void AsyncPool::acquire_then(
    std::stop_token, std::function<void(AsyncClient)>, std::function<void(std::exception_ptr)>)
    const {
    throw_no_async();
}
void AsyncPool::validate_request_c(std::uint32_t, const void*, const CallOptions&) const {
    throw_no_async();
}
std::string AsyncPool::preview_request_c(
    std::uint32_t, const void*, const CallOptions&) const {
    throw_no_async();
}
std::future<DetectedProfile> AsyncPool::detect_profile(std::stop_token) const {
    throw_no_async();
}
std::future<PostQuantumReadiness> AsyncPool::post_quantum_readiness(std::stop_token) const {
    throw_no_async();
}
std::future<DestroyResponse> AsyncPool::retire(
    const Id&, const Item&, std::optional<spec::State>, std::stop_token) const {
    throw_no_async();
}
std::future<PurgePlan> AsyncPool::plan_purge(
    const Id&, const std::optional<Item>&, const CallOptions&, std::stop_token) const {
    throw_no_async();
}
std::future<Purged> AsyncPool::purge(const PurgePlan&, const CallOptions&, std::stop_token) const {
    throw_no_async();
}
std::future<RotatedKey> AsyncPool::rotate_key(const Id&, const CallOptions&, std::stop_token) const {
    throw_no_async();
}
std::future<SharedKey> AsyncPool::encapsulate_aes_key(const Id&,
    std::int32_t,
    const std::vector<std::uint8_t>&,
    const SharedKeyOptions&,
    std::stop_token) const {
    throw_no_async();
}

std::future<SharedKey> AsyncPool::decapsulate_aes_key(const Id&,
    const std::vector<std::uint8_t>&,
    std::int32_t,
    const std::vector<std::uint8_t>&,
    const SharedKeyOptions&,
    std::stop_token) const {
    throw_no_async();
}

std::future<PollResponse> AsyncPool::wait_for(const std::vector<std::uint8_t>&,
    std::optional<std::chrono::milliseconds>,
    const WaitOptions&,
    std::stop_token) const {
    throw_no_async();
}
Batch AsyncPool::batch() const { throw_no_async(); }
std::future<BatchResults> Batch::send_async(std::stop_token) { throw_no_async(); }
void Batch::send_async_then(
    std::stop_token, std::function<void(BatchResults)>, std::function<void(std::exception_ptr)>) {
    throw_no_async();
}

#else

namespace detail {

struct AsyncReplyState {
    explicit AsyncReplyState(kmip_async_reply* given) noexcept : reply(given) {}
    AsyncReplyState(const AsyncReplyState&) = delete;
    AsyncReplyState& operator=(const AsyncReplyState&) = delete;
    ~AsyncReplyState() noexcept { fail("the transport never answered the request"); }

    /// The reply, for the first that asks; C takes null from the others.
    [[nodiscard]] kmip_async_reply* take() noexcept { return reply.exchange(nullptr); }
    void fail(const char* why) noexcept { kmip_async_reply_fail(take(), why); }
    void fail(ErrorKind kind, const char* why) noexcept {
        kmip_async_reply_fail_with(take(), static_cast<kmip_status>(kind), why);
    }
    void fail_unsent(const char* why) noexcept {
        kmip_async_reply_fail_unsent(take(), why);
    }

    std::atomic<kmip_async_reply*> reply;
};

} // namespace detail

AsyncReply::AsyncReply(std::shared_ptr<detail::AsyncReplyState> state) noexcept
    : state_(std::move(state)) {}

void AsyncReply::set(std::span<const std::uint8_t> response) const noexcept {
    if (state_) {
        kmip_async_reply_set(state_->take(), detail::address(response), response.size());
    }
}

void AsyncReply::fail(std::string_view why) const {
    if (state_) {
        state_->fail(std::string(why).c_str());
    }
}

void AsyncReply::fail(ErrorKind kind, std::string_view why) const {
    if (state_) {
        state_->fail(kind, std::string(why).c_str());
    }
}

void AsyncReply::fail_unsent(std::string_view why) const {
    if (state_) {
        state_->fail_unsent(std::string(why).c_str());
    }
}

namespace {

[[noreturn]] void throw_closed(const std::shared_ptr<detail::AsyncPoolState>& state) {
    detail::throw_closed(state && state->from ? "AsyncClient" : "AsyncPool");
}

extern "C" void async_exchange_trampoline(
    void* user, const std::uint8_t* data, std::size_t len, kmip_async_reply* c_reply) {
    const detail::Inside inside(&detail::kCallback);
    const detail::Inside pool(&detail::kPoolCallback);
    std::shared_ptr<detail::AsyncReplyState> reply;
    try {
        reply = std::make_shared<detail::AsyncReplyState>(c_reply);
    } catch (...) {
        kmip_async_reply_fail(c_reply, "out of memory");
        return;
    }
    try {
        static_cast<AsyncTransport*>(user)->exchange(std::span(data, len), AsyncReply(reply));
    } catch (const std::exception& ex) {
        if (const char* why = detail::not_sent(ex)) {
            reply->fail_unsent(why);
        } else {
            reply->fail(detail::kind_of(ex), ex.what());
        }
    } catch (...) {
        reply->fail("the transport threw an unknown exception");
    }
}

/// What the request given with `user` took where it was made (`Completion`, below).
detail::Captured captured_of(const void* user);

extern "C" void async_trace_trampoline(void* user, const kmip_event* event) {
    // `enter`, and what it returns, may destroy this pool.
    const detail::Inside inside(&detail::kCallback);
    const detail::Inside pool(&detail::kPoolCallback);
    // The trace of a request runs as where it was made. Every request of this pool was given with a `Completion`.
    std::shared_ptr<void> as_made;
    if (event->call_user != nullptr) {
        as_made = captured_of(event->call_user).enter();
    }
    detail::kmipkit_cpp_trace(user, event);
}

extern "C" void async_hook_trampoline(
    void* user, const std::uint8_t* message, std::size_t len, kmip_verdict* verdict) {
    const detail::Inside pool(&detail::kPoolCallback);
    detail::kmipkit_cpp_request_hook(user, message, len, verdict);
}

extern "C" void async_tls_trampoline(void* user, kmip_tls_details* details) {
    const detail::Inside inside(&detail::kCallback);
    const detail::Inside pool(&detail::kPoolCallback);
    detail::say_tls(*static_cast<AsyncTransport*>(user), details);
}

extern "C" void async_limit_trampoline(void* user, std::int64_t timeout_ms) {
    const detail::Inside inside(&detail::kCallback);
    const detail::Inside pool(&detail::kPoolCallback);
    try {
        static_cast<AsyncTransport*>(user)->limit_next_exchange(
            std::chrono::milliseconds(timeout_ms));
    } catch (...) {
        // Only told: the pool ends the exchange by itself.
    }
}

extern "C" void async_close_trampoline(void* user) {
    const detail::Inside inside(&detail::kCallback);
    const detail::Inside pool(&detail::kPoolCallback);
    static_cast<AsyncTransport*>(user)->close();
}

/// Frees the state. Not on the library's thread, for which freeing waits: on another.
// shortcut: a program that ends at once may end before that thread frees it; wait for it at exit if a
// pool destroyed by its own callback must always say goodbye to the server.
// shortcut: without a thread to free it on, it is not freed; matters if a program destroys pools in
// callbacks while it has no threads left.
void let_go(detail::AsyncPoolState* state) noexcept {
    if (!detail::Inside::of(&detail::kCallback)) {
        delete state;
        return;
    }
    try {
        std::thread([state] { delete state; }).detach();
    } catch (...) {
    }
}

/// What a stop token does with a request that the library has. Until it is answered its pool lives.
class InFlight {
public:
    void stop() {
        const std::lock_guard<std::mutex> lock(mutex_);
        stopped_ = true;
        cancel();
    }

    void given(const kmip_async_pool* pool, const void* user) {
        const std::lock_guard<std::mutex> lock(mutex_);
        pool_ = pool;
        user_ = user;
        if (stopped_) {
            cancel();
        }
    }

    void answered() {
        const std::lock_guard<std::mutex> lock(mutex_);
        answered_ = true;
    }

private:
    void cancel() {
        if (pool_ != nullptr && !answered_) {
            (void)kmip_async_pool_cancel(pool_, user_);
        }
    }

    std::mutex mutex_;
    const kmip_async_pool* pool_ = nullptr;
    const void* user_ = nullptr;
    bool stopped_ = false;
    bool answered_ = false;
};

struct Completion {
    std::function<void(const void*)> on_ok;
    std::function<void(std::exception_ptr)> on_err;
    /// What the request may call until it is answered.
    detail::PoolFunctions functions;
    std::shared_ptr<InFlight> flight;
    std::optional<std::stop_callback<std::function<void()>>> on_stop;
    /// What was current where the request was made, if the pool has a trace and the program a
    /// `TraceContext`: written before the library has the request, and only read after.
    detail::Captured made_in;
};

detail::Captured captured_of(const void* user) {
    return static_cast<const Completion*>(user)->made_in;
}

extern "C" void completion_trampoline(
    void* user, kmip_status status, const void* response, const kmip_error* err) {
    // Letting go of a trace or a hook may destroy anything of the program, this pool included.
    const detail::Inside inside(&detail::kCallback);
    const detail::Inside pool(&detail::kPoolCallback);
    const std::unique_ptr<Completion> completion(static_cast<Completion*>(user));
    completion->functions = {};
    completion->flight->answered();
    // What a function of the program throws does not go on into C.
    try {
        // What the program does with the answer, the next request of a chain included, is as
        // where this one was made.
        const auto as_made = completion->made_in.enter();
        if (status == KMIP_STATUS_OK) {
            completion->on_ok(response);
        } else {
            completion->on_err(detail::make_error_ptr(status, err));
        }
    } catch (const std::exception& failure) {
        detail::log_failure("a function given for an answer failed", failure.what());
    } catch (...) {
        detail::log_failure("a function given for an answer failed", "not a std::exception");
    }
}

extern "C" void batch_completion_trampoline(
    void* user, kmip_status status, const kmip_batch_results* results, const kmip_error* err) {
    completion_trampoline(user, status, results, err);
}

extern "C" void client_completion_trampoline(
    void* user, kmip_status status, kmip_async_client* client, const kmip_error* err) {
    completion_trampoline(user, status, client, err);
}

/// Makes the call of `start(pool, user, &error)`, to which the completion belongs only once
/// it succeeded: whatever fails before is told to `on_err`.
template <typename Start>
void launch(
    // Its own: `capture`, of the program, may move the pool meanwhile.
    std::shared_ptr<detail::AsyncPoolState> state,
    const std::stop_token& stop,
    std::function<void(const void*)> on_ok,
    std::function<void(std::exception_ptr)> on_err,
    const Start& start) {
    const auto flight = std::make_shared<InFlight>();
    auto completion = std::make_unique<Completion>();
    completion->on_ok = std::move(on_ok);
    completion->on_err = std::move(on_err);
    completion->flight = flight;
    try {
        if (stop.stop_requested()) {
            std::rethrow_exception(detail::cancelled_error());
        }
        const detail::Share pool(state);
        if (pool.handle() == nullptr) {
            throw_closed(state);
        }
        completion->functions = state->functions_now();
        if (completion->functions.trace && *completion->functions.trace->function) {
            // `capture` runs with the pool shared: closing it there would wait for itself.
            const detail::Inside inside(&detail::kCallback);
            const detail::Inside in_pool(&detail::kPoolCallback);
            if (auto how = detail::trace_context_now()) {
                try {
                    completion->made_in = {how, how->capture()};
                } catch (...) {
                    // The program's: the request goes on, and its trace runs with nothing current.
                }
            }
        }
        completion->on_stop.emplace(stop, [flight] { flight->stop(); });
        kmip_error* err = nullptr;
        const kmip_status st = start(pool.handle(), completion.get(), &err);
        if (st != KMIP_STATUS_OK) {
            detail::throw_error(st, err);
        }
        // It is the library's now, and may be gone already: only its address is used.
        flight->given(state->requests, completion.release());
    } catch (...) {
        completion->on_err(std::current_exception());
    }
}

/// `launch` for a promise of what `parse` makes of the response.
template <typename Response, typename Parse, typename Start>
std::future<Response> launch_future(
    const std::shared_ptr<detail::AsyncPoolState>& state,
    const std::stop_token& stop,
    Parse parse,
    const Start& start) {
    auto promise = std::make_shared<std::promise<Response>>();
    auto future = promise->get_future();
    launch(
        state,
        stop,
        [promise, parse = std::move(parse)](const void* raw) {
            try {
                promise->set_value(parse(raw));
            } catch (...) {
                promise->set_exception(std::current_exception());
            }
        },
        [promise](std::exception_ptr ex) { promise->set_exception(std::move(ex)); },
        start);
    return future;
}

/// A future of what `send(on_ok, on_err)` gives one of them.
template <typename Response, typename Send>
std::future<Response> future_of(const Send& send) {
    auto promise = std::make_shared<std::promise<Response>>();
    auto future = promise->get_future();
    send(
        [promise](Response response) { promise->set_value(std::move(response)); },
        [promise](std::exception_ptr why) { promise->set_exception(std::move(why)); });
    return future;
}

/// Makes the call of `change(pool, &error)`, which changes the pool or reads what it has.
template <typename Change>
void with_pool(const std::shared_ptr<detail::AsyncPoolState>& state, const Change& change) {
    const detail::Share pool(state);
    if (pool.handle() == nullptr) {
        throw_closed(state);
    }
    kmip_error* err = nullptr;
    const kmip_status st = change(pool.handle(), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

/// Puts `function` in the place of `current`, one of the functions of `state`, with the call of
/// `set(pool, c_function, user, &error)`.
template <typename Function, typename CFunction, typename Set>
void replace(
    const std::shared_ptr<detail::AsyncPoolState>& state,
    std::shared_ptr<detail::Replaceable<Function>> detail::PoolFunctions::*current,
    Function function,
    CFunction trampoline,
    const Set& set) {
    // Destroyed last, without the lock: what it lets go of may be anything of the program.
    auto other = std::make_shared<detail::Replaceable<Function>>(std::move(function));
    with_pool(state, [&](const kmip_async_pool* pool, kmip_error** err) {
        // Two that replace it at once leave C and the binding with the same one.
        const std::lock_guard<std::mutex> lock(state->functions_mutex);
        const kmip_status st = set(
            pool,
            *other->function ? trampoline : nullptr,
            const_cast<Function*>(other->function.get()),
            err);
        if (st == KMIP_STATUS_OK) {
            auto& now = state->functions.*current;
            now->next = other;
            std::swap(now, other);
        }
        return st;
    });
}

/// A state with these functions, and nothing open.
std::shared_ptr<detail::AsyncPoolState> new_state(TraceCallback trace, RequestHook hook) {
    std::shared_ptr<detail::AsyncPoolState> state(new detail::AsyncPoolState, &let_go);
    state->functions.trace =
        std::make_shared<detail::Replaceable<TraceCallback>>(std::move(trace));
    state->functions.hook = std::make_shared<detail::Replaceable<RequestHook>>(std::move(hook));
    return state;
}

} // namespace

void AsyncPool::close() {
    const auto state = state_;
    if (!state) {
        return;
    }
    // Giving a client back waits for nothing, but for a call of this thread that is in it.
    if (state->from ? detail::Inside::of(state.get()) : detail::Inside::of(&detail::kPoolCallback)) {
        detail::throw_inside(state->from ? "AsyncClient" : "AsyncPool");
    }
    if (detail::Inside::of(&state->freeing)) {
        return; // The transport that this closes calls it.
    }
    std::vector<std::shared_ptr<detail::AsyncPoolState>> lent;
    {
        const std::lock_guard<std::mutex> lock(state->lent_mutex);
        for (const auto& weak : state->lent) {
            if (auto client = weak.lock()) {
                lent.push_back(std::move(client));
            }
        }
        state->closing = true;
    }
    for (const auto& client : lent) {
        AsyncClient(client).close();
    }
    // Destroyed without the locks: what they let go of may be anything of the program.
    detail::PoolFunctions functions;
    std::unique_ptr<AsyncTransport> transport;
    const std::lock_guard<std::mutex> freeing(state->freeing);
    const detail::Inside here(&state->freeing);
    kmip_async_pool* pool = nullptr;
    {
        const std::unique_lock<std::shared_mutex> lock(state->mutex);
        pool = std::exchange(state->handle, nullptr);
    }
    if (pool != nullptr) {
        state->free(pool); // a pool waits for the answers, without the lock
    }
    const std::lock_guard<std::mutex> lock(state->functions_mutex);
    std::swap(functions, state->functions);
    transport = std::move(state->transport);
}

void AsyncPool::close_now() {
    const auto state = state_;
    if (!state) {
        return;
    }
    {
        const detail::Share pool(state);
        state->closing = true;
        if (pool.handle() != nullptr) {
            kmip_async_pool_close_now(pool.handle());
        }
    }
    // shortcut: as in `let_go`, a program that ends at once may end before that thread.
    std::thread([state] { AsyncPool(state).close(); }).detach();
    state->left = true;
}

bool AsyncPool::is_open() const noexcept {
    return detail::Share(state_).handle() != nullptr;
}

std::future<AsyncPool> AsyncPool::open_async(
    ClientOptions options, std::size_t size, std::stop_token stop) {
    std::promise<AsyncPool> promise;
    auto future = promise.get_future();
    std::thread(
        [promise = std::move(promise), options = std::move(options), size,
            stop = std::move(stop)]() mutable {
            try {
                promise.set_value(open(options, size, std::move(stop)));
            } catch (...) {
                promise.set_exception(std::current_exception());
            }
        })
        .detach();
    return future;
}

AsyncPool AsyncPool::open(const ClientOptions& options, std::size_t size, std::stop_token stop) {
    check_abi();
    auto state = new_state(options.trace, options.request_hook);
    detail::Arena arena;
    kmip_options c_opts = arena.build_options(
        options, *state->functions.trace->function, *state->functions.hook->function);
    if (c_opts.trace != nullptr) {
        c_opts.trace = &async_trace_trampoline;
    }
    if (c_opts.request_hook != nullptr) {
        c_opts.request_hook = &async_hook_trampoline;
    }
    kmip_error* err = nullptr;
    const detail::Owned<kmip_async_opening, kmip_async_opening_free> opening(
        kmip_async_opening_new());
    const std::stop_callback ending(
        std::move(stop), [&opening] { kmip_async_opening_cancel(opening.get()); });
    const kmip_status st =
        kmip_async_pool_new(&c_opts, size, opening.get(), &state->handle, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    state->requests = state->handle;
    state->version = kmip_async_pool_version(state->handle);
    state->size = kmip_async_pool_size(state->handle);
    return AsyncPool(std::move(state));
}

AsyncPool AsyncPool::over(
    std::unique_ptr<AsyncTransport> transport, std::optional<Version> version) {
    check_abi();
    if (!transport) {
        throw InvalidArgumentError("AsyncTransport must not be null");
    }
    auto state = new_state({}, {});
    state->transport = std::move(transport);

    kmip_async_transport c_transport = {};
    c_transport.size = sizeof(c_transport);
    c_transport.user = state->transport.get();
    c_transport.exchange = &async_exchange_trampoline;
    c_transport.close = &async_close_trampoline;
    detail::say_carried(c_transport, *state->transport);
    c_transport.tls_details = &async_tls_trampoline;
    c_transport.limit_next_exchange = &async_limit_trampoline;
    c_transport.exchange_timeout_ms = state->transport->exchange_timeout().count();
    c_transport.pool_wait_ms = detail::pool_wait(state->transport->pool_wait());

    kmip_error* err = nullptr;
    const kmip_status st = kmip_async_pool_over(
        &c_transport, version ? static_cast<std::uint32_t>(*version) : 0u, &state->handle, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    state->requests = state->handle;
    state->version = kmip_async_pool_version(state->handle);
    state->size = kmip_async_pool_size(state->handle);
    return AsyncPool(std::move(state));
}

void AsyncPool::add_credential(const Item& credential) {
    detail::Arena arena;
    with_pool(state_, [&](const kmip_async_pool* pool, kmip_error** err) {
        return kmip_async_pool_add_credential(pool, arena.item(credential), err);
    });
}

bool AsyncPool::remove_credential(const Item& credential) {
    detail::Arena arena;
    bool removed = false;
    with_pool(state_, [&](const kmip_async_pool* pool, kmip_error** err) {
        return kmip_async_pool_remove_credential(pool, arena.item(credential), &removed, err);
    });
    return removed;
}

void AsyncPool::add_vendor(const Vendor& vendor) {
    detail::Arena arena;
    kmip_vendor c_vendor = {};
    arena.fill_vendor(c_vendor, vendor);
    with_pool(state_, [&](const kmip_async_pool* pool, kmip_error** err) {
        return kmip_async_pool_add_vendor(pool, &c_vendor, err);
    });
}

void AsyncPool::set_settings(const Settings& s) {
    detail::Arena arena;
    with_pool(state_, [&](const kmip_async_pool* pool, kmip_error** err) {
        return kmip_async_pool_set_settings(pool, arena.settings(s), err);
    });
}

Settings AsyncPool::settings() const {
    kmip_settings c_settings = {};
    c_settings.size = sizeof(c_settings);
    with_pool(state_, [&](const kmip_async_pool* pool, kmip_error** err) {
        return kmip_async_pool_settings(pool, &c_settings, err);
    });
    return detail::get_settings(c_settings);
}

void AsyncPool::set_trace(TraceCallback callback) {
    replace(
        state_,
        &detail::PoolFunctions::trace,
        std::move(callback),
        &async_trace_trampoline,
        &kmip_async_pool_set_trace);
}

void AsyncPool::set_request_hook(RequestHook hook) {
    replace(
        state_,
        &detail::PoolFunctions::hook,
        std::move(hook),
        &async_hook_trampoline,
        &kmip_async_pool_set_request_hook);
}

Version AsyncPool::version() const {
    if (!state_) {
        throw_closed(state_);
    }
    return static_cast<Version>(state_->version);
}

std::optional<TlsDetails> AsyncPool::tls_details() const {
    const detail::Share pool(state_);
    if (pool.handle() == nullptr) {
        throw_closed(state_);
    }
    std::array<char*, 3> texts{};
    (void)kmip_async_pool_copy_tls_details(
        pool.handle(), &texts[0], &texts[1], &texts[2]);
    return detail::tls_details(texts);
}

std::size_t AsyncPool::size() const noexcept {
    return state_ ? state_->size : 0;
}

std::size_t AsyncPool::idle() const noexcept {
    const detail::Share pool(state_);
    return pool.handle() != nullptr ? kmip_async_pool_idle(pool.handle()) : 0;
}

std::size_t AsyncPool::in_use() const noexcept {
    const detail::Share pool(state_);
    return pool.handle() != nullptr ? kmip_async_pool_in_use(pool.handle()) : 0;
}

std::size_t AsyncPool::in_flight() const noexcept {
    const detail::Share pool(state_);
    return pool.handle() != nullptr ? kmip_async_pool_in_flight(pool.handle()) : 0;
}

void AsyncPool::submit_c(
    std::uint32_t op,
    const ToC& request,
    const CallOptions& call,
    std::stop_token stop,
    std::function<void(const void*)> on_ok,
    std::function<void(std::exception_ptr)> on_err) const {
    detail::Arena arena;
    launch(
        state_,
        stop,
        std::move(on_ok),
        std::move(on_err),
        [&](const kmip_async_pool* pool, void* user, kmip_error** err) {
            return kmip_async_send_with(
                pool,
                op,
                request(arena),
                arena.call_options(call),
                &completion_trampoline,
                user,
                err);
        });
}

std::future<Item> AsyncPool::send_raw_c(
    std::uint32_t op,
    const ToC& request,
    const CallOptions& call,
    std::stop_token stop) const {
    return future_of<Item>([&](auto on_ok, auto on_err) {
        send_raw_then_c(op, request, call, stop, std::move(on_ok), std::move(on_err));
    });
}

void AsyncPool::send_raw_then_c(
    std::uint32_t op,
    const ToC& request,
    const CallOptions& call,
    std::stop_token stop,
    std::function<void(Item)> on_ok,
    std::function<void(std::exception_ptr)> on_err) const {
    detail::require_both("send_raw_then", on_err, static_cast<bool>(on_ok));
    detail::Arena arena;
    launch(
        state_,
        stop,
        detail::parsed<Item>(
            [](const void* raw) { return detail::get_item(static_cast<const kmip_item*>(raw)); },
            std::move(on_ok),
            on_err),
        on_err,
        [&](const kmip_async_pool* pool, void* user, kmip_error** err) {
            return kmip_async_send_raw(
                pool,
                op,
                request(arena),
                arena.call_options(call),
                &completion_trampoline,
                user,
                err);
        });
}

std::future<Item> AsyncPool::send_operation(
    std::uint32_t operation,
    const std::vector<Item>& payload,
    const CallOptions& call,
    std::stop_token stop) const {
    return future_of<Item>([&](auto on_ok, auto on_err) {
        send_operation_then(operation, payload, call, stop, std::move(on_ok), std::move(on_err));
    });
}

void AsyncPool::send_operation_then(
    std::uint32_t operation,
    const std::vector<Item>& payload,
    const CallOptions& call,
    std::stop_token stop,
    std::function<void(Item)> on_ok,
    std::function<void(std::exception_ptr)> on_err) const {
    detail::require_both("send_operation_then", on_err, static_cast<bool>(on_ok));
    detail::Arena arena;
    launch(
        state_,
        stop,
        detail::parsed<Item>(
            [](const void* raw) { return detail::get_item(static_cast<const kmip_item*>(raw)); },
            std::move(on_ok),
            on_err),
        on_err,
        [&](const kmip_async_pool* pool, void* user, kmip_error** err) {
            return kmip_async_send_operation(
                pool,
                operation,
                arena.vendor_payload(payload),
                arena.call_options(call),
                &completion_trampoline,
                user,
                err);
        });
}

std::future<Secret> AsyncPool::exchange(
    std::span<const std::uint8_t> message, const CallOptions& call, std::stop_token stop) const {
    return future_of<Secret>([&](auto on_ok, auto on_err) {
        exchange_then(message, call, stop, std::move(on_ok), std::move(on_err));
    });
}

void AsyncPool::exchange_then(
    std::span<const std::uint8_t> message,
    const CallOptions& call,
    std::stop_token stop,
    std::function<void(Secret)> on_ok,
    std::function<void(std::exception_ptr)> on_err) const {
    detail::require_both("exchange_then", on_err, static_cast<bool>(on_ok));
    detail::Arena arena;
    launch(
        state_,
        stop,
        detail::parsed<Secret>(
            [](const void* raw) {
                return detail::get_secret(*static_cast<const kmip_bytes*>(raw));
            },
            std::move(on_ok),
            on_err),
        on_err,
        [&](const kmip_async_pool* pool, void* user, kmip_error** err) {
            return kmip_async_exchange(
                pool,
                detail::address(message),
                message.size(),
                arena.call_options(call),
                &completion_trampoline,
                user,
                err);
        });
}

std::future<AsyncClient> AsyncPool::acquire(std::stop_token stop) const {
    return future_of<AsyncClient>([&](auto on_ok, auto on_err) {
        acquire_then(stop, std::move(on_ok), std::move(on_err));
    });
}

void AsyncPool::acquire_then(
    std::stop_token stop,
    std::function<void(AsyncClient)> on_ok,
    std::function<void(std::exception_ptr)> on_err) const {
    detail::require_both("acquire_then", on_err, static_cast<bool>(on_ok));
    // Made before, so that nothing fails between having the client and owning it.
    auto taken = std::make_shared<detail::AsyncPoolState>();
    detail::PoolFunctions first;
    if (state_) {
        taken->free_client = kmip_async_client_free;
        taken->from = state_;
        taken->requests = state_->requests;
        taken->version = state_->version;
        first = state_->functions_now(); // none once it is closed
    }
    launch(
        state_,
        stop,
        detail::parsed<AsyncClient>(
            [taken, first](const void* raw) {
                taken->client =
                    const_cast<kmip_async_client*>(static_cast<const kmip_async_client*>(raw));
                taken->handle = const_cast<kmip_async_pool*>(kmip_async_client_pool(taken->client));
                taken->size = kmip_async_pool_size(taken->handle);
                auto& pool = *taken->from;
                {
                    const std::lock_guard<std::mutex> functions(pool.functions_mutex);
                    taken->functions = {detail::lent(first.trace), detail::lent(first.hook)};
                }
                const std::lock_guard<std::mutex> lock(pool.lent_mutex);
                if (pool.closing) {
                    // Closed while this waited for a connection.
                    throw_closed(taken->from);
                }
                std::erase_if(pool.lent, [](const auto& lent) { return lent.expired(); });
                pool.lent.push_back(taken);
                return AsyncClient(taken);
            },
            std::move(on_ok),
            on_err),
        on_err,
        [&](const kmip_async_pool* pool, void* user, kmip_error** err) {
            return kmip_async_pool_acquire(pool, &client_completion_trampoline, user, err);
        });
}

void AsyncPool::validate_request_c(
    std::uint32_t op, const void* c_request, const CallOptions& call) const {
    detail::PoolFunctions kept; // the hook runs in this call; let go of without the lock
    const detail::Share pool(state_);
    if (pool.handle() == nullptr) {
        throw_closed(state_);
    }
    kept = state_->functions_now();
    detail::Arena arena;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_async_request_validate(
        pool.handle(), op, c_request, arena.call_options(call), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

std::string AsyncPool::preview_request_c(
    std::uint32_t op, const void* c_request, const CallOptions& call) const {
    detail::PoolFunctions kept; // the hook runs in this call; let go of without the lock
    const detail::Share pool(state_);
    if (pool.handle() == nullptr) {
        throw_closed(state_);
    }
    kept = state_->functions_now();
    detail::Arena arena;
    char* text = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_async_request_preview(
        pool.handle(), op, c_request, arena.call_options(call), &text, &err);
    const detail::Owned<char, kmip_string_free> owned(text);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return detail::get_text(text);
}

std::future<DetectedProfile> AsyncPool::detect_profile(std::stop_token stop) const {
    return launch_future<DetectedProfile>(
        state_,
        stop,
        [](const void* raw) {
            return detail::detected_from_c(static_cast<const kmip_detected*>(raw));
        },
        [](const kmip_async_pool* pool, void* user, kmip_error** err) {
            return kmip_async_detect_profile(pool, &completion_trampoline, user, err);
        });
}

std::future<PostQuantumReadiness> AsyncPool::post_quantum_readiness(std::stop_token stop) const {
    return launch_future<PostQuantumReadiness>(
        state_,
        stop,
        [](const void* raw) {
            return detail::readiness_from_c(static_cast<const kmip_readiness*>(raw));
        },
        [](const kmip_async_pool* pool, void* user, kmip_error** err) {
            return kmip_async_post_quantum_readiness(pool, &completion_trampoline, user, err);
        });
}

std::future<DestroyResponse> AsyncPool::retire(
    const Id& unique_identifier,
    const Item& revocation_reason,
    std::optional<spec::State> known_state,
    std::stop_token stop) const {
    detail::Arena arena;
    return launch_future<DestroyResponse>(
        state_,
        stop,
        [](const void* raw) {
            return detail::from_c(
                *static_cast<const kmip_destroy_response*>(raw));
        },
        [&](const kmip_async_pool* pool, void* user, kmip_error** err) {
            return kmip_async_retire(
                pool,
                arena.id_pointer(unique_identifier),
                arena.item(revocation_reason),
                known_state ? spec::to_raw(*known_state) : 0u,
                &completion_trampoline,
                user,
                err);
        });
}

std::future<PurgePlan> AsyncPool::plan_purge(const Id& unique_identifier,
    const std::optional<Item>& revocation_reason,
    const CallOptions& call,
    std::stop_token stop) const {
    detail::Arena arena;
    return launch_future<PurgePlan>(
        state_,
        stop,
        [](const void* raw) { return detail::Purging::plan(*static_cast<const kmip_purge_plan*>(raw)); },
        [&](const kmip_async_pool* pool, void* user, kmip_error** err) {
            return kmip_async_plan_purge(pool, arena.id_pointer(unique_identifier),
                arena.optional_item(revocation_reason), arena.call_options(call), &completion_trampoline, user,
                err);
        });
}

std::future<Purged> AsyncPool::purge(
    const PurgePlan& plan, const CallOptions& call, std::stop_token stop) const {
    detail::Arena arena;
    const kmip_purge_plan told = detail::Purging::write(plan);
    return launch_future<Purged>(
        state_,
        stop,
        [](const void* raw) { return detail::Purging::purged(*static_cast<const kmip_purged*>(raw)); },
        [&](const kmip_async_pool* pool, void* user, kmip_error** err) {
            return kmip_async_purge(pool, &told, arena.call_options(call), &completion_trampoline, user, err);
        });
}

std::future<RotatedKey> AsyncPool::rotate_key(const Id& key, const CallOptions& call, std::stop_token stop) const {
    detail::Arena arena;
    return launch_future<RotatedKey>(
        state_,
        stop,
        [](const void* raw) { return detail::get_rotated(*static_cast<const kmip_rotated_key*>(raw)); },
        [&](const kmip_async_pool* pool, void* user, kmip_error** err) {
            return kmip_async_rotate_key(pool, arena.id_pointer(key), arena.call_options(call),
                &completion_trampoline, user, err);
        });
}

namespace {

/// The future of the shared key that `call(pool, arena, usage, user, &error)` starts.
template <typename Call>
std::future<SharedKey> shared_key(const std::shared_ptr<detail::AsyncPoolState>& state,
    const std::stop_token& stop,
    const SharedKeyOptions& how,
    const Call& call) {
    detail::Arena arena;
    const std::uint32_t usage = detail::usage_of(how);
    return launch_future<SharedKey>(
        state, stop,
        [](const void* raw) { return detail::get_shared(*static_cast<const kmip_shared_key*>(raw)); },
        [&](const kmip_async_pool* pool, void* user, kmip_error** err) {
            return call(pool, arena, usage, user, err);
        });
}

}  // namespace

std::future<SharedKey> AsyncPool::encapsulate_aes_key(const Id& public_key,
    std::int32_t bits,
    const std::vector<std::uint8_t>& information,
    const SharedKeyOptions& how,
    std::stop_token stop) const {
    return shared_key(state_, stop, how, [&](auto* pool, auto& arena, auto usage, auto* user, auto** err) {
        const kmip_bytes info = arena.bytes(information);
        return kmip_async_encapsulate_aes_key(pool, arena.id_pointer(public_key), bits, info.data, info.len,
            usage, arena.call_options(how.call), &completion_trampoline, user, err);
    });
}

std::future<SharedKey> AsyncPool::decapsulate_aes_key(const Id& private_key,
    const std::vector<std::uint8_t>& encapsulated,
    std::int32_t bits,
    const std::vector<std::uint8_t>& information,
    const SharedKeyOptions& how,
    std::stop_token stop) const {
    return shared_key(state_, stop, how, [&](auto* pool, auto& arena, auto usage, auto* user, auto** err) {
        const kmip_bytes sent = arena.bytes(encapsulated);
        const kmip_bytes info = arena.bytes(information);
        return kmip_async_decapsulate_aes_key(pool, arena.id_pointer(private_key), sent.data, sent.len, bits,
            info.data, info.len, usage, arena.call_options(how.call), &completion_trampoline, user, err);
    });
}

std::future<PollResponse> AsyncPool::wait_for(const std::vector<std::uint8_t>& value,
    std::optional<std::chrono::milliseconds> up_to,
    const WaitOptions& how,
    std::stop_token stop) const {
    detail::Arena arena;
    return launch_future<PollResponse>(
        state_,
        stop,
        [](const void* raw) { return detail::from_c(*static_cast<const kmip_poll_response*>(raw)); },
        [&](const kmip_async_pool* pool, void* user, kmip_error** err) {
            const kmip_bytes given = arena.bytes(value);
            return kmip_async_wait_for(pool, given.data, given.len, arena.wait(up_to, how),
                arena.call_options(how.call), &completion_trampoline, user, err);
        });
}

Batch AsyncPool::batch() const {
    const auto state = state_;
    const detail::Share pool(state);
    if (pool.handle() == nullptr) {
        throw_closed(state);
    }
    kmip_batch* b = kmip_async_batch_new(pool.handle());
    if (b == nullptr) {
        throw LibraryError(ErrorKind::Internal, "failed to create async Batch");
    }
    return Batch(b, nullptr, state);
}

std::future<BatchResults> Batch::send_async(std::stop_token stop) {
    return future_of<BatchResults>([&](auto on_ok, auto on_err) {
        send_async_then(stop, std::move(on_ok), std::move(on_err));
    });
}

void Batch::send_async_then(
    std::stop_token stop,
    std::function<void(BatchResults)> on_ok,
    std::function<void(std::exception_ptr)> on_err) {
    const auto sent = (state(), state_);
    if (sent->pool == nullptr) {
        throw InvalidArgumentError("this Batch belongs to a synchronous Client; call send() instead");
    }
    detail::require_both("send_async_then", on_err, static_cast<bool>(on_ok));
    launch(
        sent->pool,
        stop,
        detail::parsed<BatchResults>(
            [sent](const void* raw) { return materialize_c(raw, *sent); }, std::move(on_ok), on_err),
        on_err,
        [&](const kmip_async_pool* pool, void* user, kmip_error** err) {
            return kmip_async_batch_send(
                pool, sent->handle, &batch_completion_trampoline, user, err);
        });
}

namespace detail {

/// The parts of a client of a pool.
struct AsyncPartsState {
    std::shared_ptr<AsyncPoolState> client;
    /// Had by whoever gives a part, or frees them: C keeps what a part under way needs.
    std::mutex mutex;
    kmip_async_parts* handle{nullptr};

    AsyncPartsState() = default;
    AsyncPartsState(const AsyncPartsState&) = delete;
    AsyncPartsState& operator=(const AsyncPartsState&) = delete;
    ~AsyncPartsState() noexcept { kmip_async_parts_free(handle); }
};

} // namespace detail

namespace {

/// The parts take nothing more: something was not added, and with what comes after, the result would
/// be of other data.
void shut(const std::shared_ptr<detail::AsyncPartsState>& state) {
    if (state) {
        const std::lock_guard<std::mutex> lock(state->mutex);
        kmip_async_parts_close(state->handle);
    }
}

/// The future of what `call(parts, user, &error)` starts, as `parse` reads it.
template <typename Response, typename Parse, typename Call>
std::future<Response> part_of(const std::shared_ptr<detail::AsyncPartsState>& state,
    const std::stop_token& stop,
    Parse parse,
    const Call& call) {
    if (!state) {
        detail::throw_closed("data in parts");
    }
    const auto start = [&](const kmip_async_pool*, void* user, kmip_error** err) {
        const std::lock_guard<std::mutex> lock(state->mutex);
        if (state->handle == nullptr) {
            detail::throw_closed("data in parts");
        }
        return call(state->handle, user, err);
    };
    auto promise = std::make_shared<std::promise<Response>>();
    auto future = promise->get_future();
    launch(
        state->client, stop,
        [promise, parse = std::move(parse)]([[maybe_unused]] const void* raw) {
            if constexpr (std::is_void_v<Response>) {
                static_cast<void>(parse); // Clang: it is not used here.
                promise->set_value();
            } else {
                try {
                    promise->set_value(parse(raw));
                } catch (...) {
                    promise->set_exception(std::current_exception());
                }
            }
        },
        // Also what never reached the library: a client that is closed, a stop that came before.
        [promise, state](std::exception_ptr ex) {
            shut(state);
            promise->set_exception(std::move(ex));
        },
        start);
    return future;
}

} // namespace

template <typename Response>
template <typename Piece>
std::future<Piece> AsyncPartsOf<Response>::add_c(
    std::span<const std::uint8_t> data, bool unverified, std::stop_token stop) {
    return part_of<Piece>(
        state_, stop,
        [](const void* raw) { return Piece(detail::get_bytes(*static_cast<const kmip_bytes*>(raw))); },
        [&](const kmip_async_parts* parts, void* user, kmip_error** err) {
            const auto add = unverified ? kmip_async_decrypt_parts_add : kmip_async_parts_add;
            return add(parts, data.data(), data.size(), &completion_trampoline, user, err);
        });
}

template <typename Response>
std::future<void> AsyncPartsOf<Response>::add_file_c(
    std::string_view source, std::size_t part_size, std::stop_token stop) {
    detail::Arena arena;
    return part_of<void>(state_, stop, nullptr,
        [&](const kmip_async_parts* parts, void* user, kmip_error** err) {
            return kmip_async_parts_add_file(
                parts, arena.c_str(source), part_size, &completion_trampoline, user, err);
        });
}

template <typename Response>
std::future<Response> AsyncPartsOf<Response>::finish(std::stop_token stop) {
    using Answer = typename detail::ResponseOf<Response>::type;
    return part_of<Response>(
        state_, stop,
        [](const void* raw) { return detail::from_c(*static_cast<const Answer*>(raw)); },
        [&](const kmip_async_parts* parts, void* user, kmip_error** err) {
            return kmip_async_parts_finish(parts, &completion_trampoline, user, err);
        });
}

template <typename Response>
void AsyncPartsOf<Response>::close() {
    if (state_) {
        const std::lock_guard<std::mutex> lock(state_->mutex);
        kmip_async_parts_free(std::exchange(state_->handle, nullptr));
    }
}

namespace {

std::shared_ptr<detail::AsyncPartsState> begin_parts(
    const std::shared_ptr<detail::AsyncPoolState>& client,
    spec::Operation operation,
    const void* request,
    const CallOptions& call,
    detail::Arena& arena) {
    auto state = std::make_shared<detail::AsyncPartsState>();
    state->client = client;
    with_pool(client, [&](const kmip_async_pool*, kmip_error** err) {
        return kmip_async_parts_new(client->client, spec::to_raw(operation), request,
            arena.call_options(call), &state->handle, err);
    });
    return state;
}

} // namespace

#define KMIPKIT_MADE(name, Name, Made)                                              \
    Async##Made AsyncClient::name##_parts(                                          \
        const Name##Request& request, const CallOptions& call) const {              \
        detail::Arena arena;                                                        \
        const auto* c = detail::to_c(request, arena);                               \
        return Async##Made(begin_parts(state_, spec::Operation::Name, c, call, arena)); \
    }
KMIPKIT_PARTS(KMIPKIT_MADE)
#undef KMIPKIT_MADE

#endif // KMIP_NO_ASYNC

#define KMIPKIT_INSTANCE(name, Name, Made) template class AsyncPartsOf<Name##Response>;
KMIPKIT_PARTS(KMIPKIT_INSTANCE)
#undef KMIPKIT_INSTANCE
#define KMIPKIT_INSTANCE(name, Name, Made)                                                               \
    template std::future<void> AsyncPartsOf<Name##Response>::add_c<void>(                          \
        std::span<const std::uint8_t>, bool, std::stop_token);
KMIPKIT_PARTS(KMIPKIT_INSTANCE)
#undef KMIPKIT_INSTANCE
template std::future<std::vector<std::uint8_t>>
AsyncPartsOf<EncryptResponse>::add_c<std::vector<std::uint8_t>>(
    std::span<const std::uint8_t>, bool, std::stop_token);
template std::future<Unverified> AsyncPartsOf<DecryptResponse>::add_c<Unverified>(
    std::span<const std::uint8_t>, bool, std::stop_token);

} // namespace kmipkit
