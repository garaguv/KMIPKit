#include "kmipkit/pool.hpp"
#include "kmipkit/errors.hpp"
#include "kmipkit/version.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"
#include "detail/state.hpp"
#include "detail/waiting.hpp"

#include <mutex>
#include <thread>
#include <utility>
#include <vector>

#include "kmipkit.h"

namespace kmipkit {

namespace {

/// The client of a connection C lent, which gives it back when it is freed.
std::shared_ptr<detail::ClientState> lend(
    const std::shared_ptr<detail::PoolState>& pool, kmip_client* raw) {
    detail::Owned<kmip_client, kmip_client_free> owned(raw);
    auto client = std::make_shared<detail::ClientState>();
    client->version = kmip_client_version(owned.get());
    client->handle = owned.release();
    client->pool = pool;
    const std::lock_guard<std::mutex> lock(pool->lent_mutex);
    if (pool->closing) {
        // Closed while this waited for a connection.
        detail::throw_closed("Pool");
    }
    std::erase_if(pool->lent, [](const auto& lent) { return lent.expired(); });
    pool->lent.push_back(client);
    return client;
}

/// Adds to `lent` the clients the pool lent that are not freed, with `lent_mutex` held. Refused in
/// a function one of them calls: what waits for that one there would wait for itself.
void gather(
    const detail::PoolState& pool, std::vector<std::shared_ptr<detail::ClientState>>& lent) {
    for (const auto& weak : pool.lent) {
        if (auto client = weak.lock()) {
            if (detail::Inside::of(client.get())) {
                detail::throw_inside("a Client of the Pool");
            }
            lent.push_back(std::move(client));
        }
    }
}

} // namespace

Pool::Pool(std::shared_ptr<detail::PoolState> state) noexcept : state_(std::move(state)) {}
Pool::Pool(Pool&& other) noexcept = default;
Pool& Pool::operator=(Pool&& other) noexcept = default;
Pool::~Pool() noexcept = default;

void Pool::close() {
    const auto state = state_;
    if (!state) {
        return;
    }
    if (detail::Inside::of(state.get())) {
        detail::throw_inside("Pool");
    }
    std::vector<std::shared_ptr<detail::ClientState>> lent;
    {
        const std::lock_guard<std::mutex> lock(state->lent_mutex);
        gather(*state, lent);
        state->closing = true;
    }
    // A second one waits for the first, unless it is of a logger the first calls: refused above.
    const std::lock_guard<std::mutex> freeing(state->freeing);
    const detail::Inside inside(state.get());
    // First the clients, so that a get() that waits for one of them ends.
    for (const auto& client : lent) {
        detail::close_client(client);
    }
    // Freed without the lock: it writes to the logger, and what it lets go of may be anything of
    // the program.
    TraceCallback trace;
    RequestHook hook;
    detail::Owned<kmip_pool, kmip_pool_free> pool;
    const std::unique_lock<std::shared_mutex> lock(state->mutex);
    pool.reset(std::exchange(state->handle, nullptr));
    trace.swap(state->trace);
    hook.swap(state->hook);
}

void Pool::close_now() {
    const auto state = state_;
    if (!state) {
        return;
    }
    if (detail::Inside::of(state.get())) {
        detail::throw_inside("Pool");
    }
    {
        // Let go of without the lock: one may be the last of its client.
        std::vector<std::shared_ptr<detail::ClientState>> lent;
        const detail::Share pool(state);
        {
            const std::lock_guard<std::mutex> lock(state->lent_mutex);
            gather(*state, lent);
            state->closing = true;
        }
        if (pool.handle() != nullptr) {
            kmip_pool_close(pool.handle());
        }
    }
    std::thread([state] { Pool(state).close(); }).detach();
}

Pool Pool::open(const ClientOptions& options, std::size_t size) {
    check_abi();
    auto state = std::make_shared<detail::PoolState>();
    state->trace = options.trace;
    state->hook = options.request_hook;
    detail::Arena arena;
    kmip_options c_opts = arena.build_options(options, state->trace, state->hook);
    kmip_pool* pool = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_pool_new(&c_opts, size, &pool, &err);
    if (st != KMIP_STATUS_OK) {
        if (pool != nullptr) {
            kmip_pool_free(pool);
        }
        detail::throw_error(st, err);
    }
    state->handle = pool;
    return Pool(std::move(state));
}

Client Pool::get() const {
    // A logger called meanwhile may destroy or move this object.
    const auto state = state_;
    const detail::Share pool(state);
    if (pool.handle() == nullptr) {
        detail::throw_closed("Pool");
    }
    {
        // Let go of without the lock: one may be the last of its client.
        std::vector<std::shared_ptr<detail::ClientState>> lent;
        const std::lock_guard<std::mutex> lock(state->lent_mutex);
        gather(*state, lent);
    }
    kmip_client* client = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_pool_get(pool.handle(), &client, &err);
    if (st != KMIP_STATUS_OK) {
        if (client != nullptr) {
            kmip_client_free(client);
        }
        detail::throw_error(st, err);
    }
    return Client(lend(state, client));
}

PollResponse Pool::wait_for(const std::vector<std::uint8_t>& value,
    std::optional<std::chrono::milliseconds> up_to,
    const WaitOptions& how,
    std::stop_token stop) const {
    // A logger called meanwhile may destroy or move this object.
    const auto state = state_;
    const detail::Share pool(state);
    if (pool.handle() == nullptr) {
        detail::throw_closed("Pool");
    }
    return detail::blocking_wait(value, up_to, how, [&] { return stop.stop_requested() || state->closing; },
        [&](kmip_bytes given, const kmip_wait* wait, const kmip_call* call, kmip_poll_response* polled,
            kmip_error** err) {
            return kmip_pool_wait_for(pool.handle(), given.data, given.len, wait, call, polled, err);
        });
}

std::optional<Client> Pool::try_get() const {
    // A logger called meanwhile may destroy or move this object.
    const auto state = state_;
    const detail::Share pool(state);
    if (pool.handle() == nullptr) {
        detail::throw_closed("Pool");
    }
    kmip_client* client = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_pool_try_get(pool.handle(), &client, &err);
    if (st != KMIP_STATUS_OK) {
        if (client != nullptr) {
            kmip_client_free(client);
        }
        detail::throw_error(st, err);
    }
    if (client == nullptr) {
        return std::nullopt;
    }
    return Client(lend(state, client));
}

bool Pool::is_open() const noexcept {
    return state_ && !state_->closing;
}

std::size_t Pool::size() const noexcept {
    const detail::Share pool(state_);
    return pool.handle() != nullptr ? kmip_pool_size(pool.handle()) : 0;
}

std::size_t Pool::idle() const noexcept {
    const detail::Share pool(state_);
    return pool.handle() != nullptr ? kmip_pool_idle(pool.handle()) : 0;
}

std::size_t Pool::in_use() const noexcept {
    const detail::Share pool(state_);
    return pool.handle() != nullptr ? kmip_pool_in_use(pool.handle()) : 0;
}

void Pool::validate_request_c(
    std::uint32_t op, const void* c_request, const CallOptions& call) const {
    // The request hook, called meanwhile, may destroy or move this object.
    const auto state = state_;
    const detail::Share pool(state);
    if (pool.handle() == nullptr) {
        detail::throw_closed("Pool");
    }
    detail::Arena arena;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_pool_request_validate(
        pool.handle(), op, c_request, arena.call_options(call), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

std::string Pool::preview_request_c(
    std::uint32_t op, const void* c_request, const CallOptions& call) const {
    // The request hook, called meanwhile, may destroy or move this object.
    const auto state = state_;
    const detail::Share pool(state);
    if (pool.handle() == nullptr) {
        detail::throw_closed("Pool");
    }
    detail::Arena arena;
    char* text = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_pool_request_preview(
        pool.handle(), op, c_request, arena.call_options(call), &text, &err);
    const detail::Owned<char, kmip_string_free> owned(text);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return detail::get_text(text);
}

} // namespace kmipkit
