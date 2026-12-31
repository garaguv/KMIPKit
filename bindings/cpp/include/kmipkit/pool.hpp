#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>
#include <vector>

#include "kmipkit/client.hpp"
#include "kmipkit/options.hpp"

namespace kmipkit {

namespace detail {
struct PoolState;
} // namespace detail

/// Thread-safe synchronous connection pool lending RAII `Client` handles.
///
/// A `Client` borrowed from `Pool::acquire()` or `Pool::try_acquire()` is automatically
/// returned to the pool when destroyed (or closed). It can outlive the `Pool` object:
/// the connections are then closed when the last borrowed client is.
class Pool {
public:
    Pool(const Pool&) = delete;
    Pool& operator=(const Pool&) = delete;
    Pool(Pool&& other) noexcept;
    Pool& operator=(Pool&& other) noexcept;
    ~Pool() noexcept;

    /// Opens a pool of up to `size` connections using `options`.
    [[nodiscard]] static Pool open(const ClientOptions& options, std::size_t size);

    /// Borrows a client, waiting up to `options.pool_wait` if all connections are busy.
    /// Throws `LibraryError` in a function that a client of this pool calls: it could wait for
    /// the connection of that call.
    [[nodiscard]] Client acquire() const;

    /// Borrows a client immediately if one is idle or capacity remains, else `std::nullopt`.
    [[nodiscard]] std::optional<Client> try_acquire() const;

    /// Sends a request through a client of the pool, taken for it with `acquire` and given back at the
    /// end: `Client::send`. For several requests one after another take a client. From 1.5.0 on.
    template <typename Request>
    [[nodiscard]] typename OperationTraits<Request>::response_type send(
        const Request& request, const CallOptions& call = {}) const {
        return acquire().send(request, call);
    }

    /// `Client::wait_for` with the clients of the pool: each *Poll* takes one, and gives it back
    /// before the pause. From 2.0.0 on.
    [[nodiscard]] PollResponse wait_for(
        const std::vector<std::uint8_t>& value,
        std::optional<std::chrono::milliseconds> up_to,
        const WaitOptions& how = {},
        std::stop_token stop = {}) const;

    /// Whether it is open: not closed, being closed, nor moved from. From 1.3.0 on.
    [[nodiscard]] bool is_open() const noexcept;

    /// Maximum number of connections in the pool, also once it is closed.
    [[nodiscard]] std::size_t size() const noexcept;

    /// How many connections nobody is using. One that was closed, after a failure, a cancelled
    /// request or each request, counts too: its next request opens it again. 0 once it is closed.
    [[nodiscard]] std::size_t idle() const noexcept;
    /// Number of connections lent and not given back yet: 0 once the pool is closed. From 1.2.0
    /// on.
    [[nodiscard]] std::size_t in_use() const noexcept;

    /// `Client::validate_request` for a request that would go through a client of the pool. It
    /// needs no connection: it neither opens one nor waits for one, and sends nothing. The
    /// request is checked for the version of KMIP the first connection agreed on; before the
    /// pool has opened one, for the newest of `options.versions`. From 1.4.0 on.
    template <typename Request>
    void validate_request(const Request& request, const CallOptions& call = {}) const;

    /// `Client::preview_request` for a request that would go through a client of the pool. Like
    /// `validate_request`, it needs no connection. From 1.4.0 on.
    template <typename Request>
    [[nodiscard]] std::string preview_request(
        const Request& request, const CallOptions& call = {}) const;

    /// Closes the clients it lent (waiting for a call another thread is making with one),
    /// then the pool. Closing twice does nothing. Throws `LibraryError` if this thread is in
    /// a call of the pool or of a client it lent (from its trace, for one). `close_now` does not
    /// wait.
    void close();

    /// `close` without waiting for the calls under way, which end as they would: what the pool has
    /// is freed then, on a thread of its own. Every other call, of the clients it lent too, throws
    /// `ClosedError` from now on, and an `acquire` that waits for a connection `ConfigurationError`. A
    /// `close` after it waits. Throws as `close` in a call of this thread. From 1.6.0 on.
    void close_now();

private:
    explicit Pool(std::shared_ptr<detail::PoolState> state) noexcept;

    void validate_request_c(
        std::uint32_t op, const void* c_request, const CallOptions& call) const;
    std::string preview_request_c(
        std::uint32_t op, const void* c_request, const CallOptions& call) const;

    std::shared_ptr<detail::PoolState> state_;
};

} // namespace kmipkit
