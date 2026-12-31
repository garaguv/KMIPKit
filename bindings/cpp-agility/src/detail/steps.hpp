#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <exception>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include <kmipkit/async_pool.hpp>
#include <kmipkit/batch.hpp>
#include <kmipkit/client.hpp>
#include <kmipkit/generated/operations.hpp>
#include <kmipkit/secret.hpp>

#include "detail/call.hpp"
#include "kmipkit/agility/error.hpp"
#include "kmipkit/agility/keys.hpp"
#include "kmipkit/agility/steps.hpp"

namespace kmipkit::agility::detail {

// Keys by name, rotation, the inventory, the migration and the certificates: the library says each
// request and what the answers mean, and the program's client sends it (decisions 0039, 0040 and
// 0059).

/// How the requests are sent: those of a client of KMIP `version`.
struct Sender {
    Version version{};
    std::function<Item(const AnyRequest&, const CallOptions&)> send;
    std::function<Batch()> batch;
};

Sender sender_of(Client& client);

using OnError = std::function<void(std::exception_ptr)>;

/// The same for an asynchronous pool, whose answers come to a function: maybe before it returns.
struct AsyncSender {
    Version version{};
    std::function<void(const AnyRequest&, const CallOptions&, std::function<void(Item)>, OnError)> send;
    std::function<Batch()> batch;
    std::function<void(Batch&, std::function<void(BatchResults)>, OnError)> send_batch;
    std::stop_token stop;
    /// With `by_hand`, in place of the three functions: where the program finds the requests, and
    /// leaves the answers.
    std::weak_ptr<Mail> mail{};
    bool by_hand{false};
};

/// `stop` if it asks already, or none: a token given with a request abandons it, and the answer to
/// this one may name a new key.
inline std::stop_token before(const std::stop_token& stop) {
    return stop.stop_requested() ? stop : std::stop_token();
}

/// `makes` says whether the task makes an object: if not, a stop abandons the request under way.
AsyncSender sender_of(AsyncPool& pool, std::stop_token stop, bool makes);

/// What a task gave: each field, of the tasks that have it.
struct Done {
    /// The identifier of the key.
    Id key{};
    /// The rotation, the migration or the inventory; "" for none.
    std::string json{};
    /// The data encrypted again.
    std::optional<Encrypted> encrypted{};
    std::array<KeySignature, 2> signatures{};
    std::array<SignatureCheck, 2> checks{};
    /// Whether the task made the key, and what else it may have made.
    bool created{false};
    std::vector<Left> left{};
};

/// Does `task`. Whatever a request throws is told to the library, which knows whether a new key
/// was made: only then does it not end the task, and otherwise it is thrown as it is.
Done run(const kmip_agility_guard* guard, const Sender& sender, const kmip_agility_task& task);

/// The inventory a task gave.
Inventory inventory_in(Done done);

/// Whether `task` makes a key, which must not be lost.
bool makes_a_key(const kmip_agility_task& task) noexcept;

/// Begins a task for a client of a version.
using Start = std::function<kmip_status(
    std::uint32_t version, kmip_agility_steps** out, kmip_agility_error** error)>;

/// Does the task `start` begins, which needs no guard; `makes` says whether it makes an object
/// that must not be lost.
Done run(const Sender& sender, bool makes, const Start& start);

/// The same task without waiting for it: what it gave goes to `on_done`, or what `run` would have
/// thrown to `on_error`, on the thread of the pool. `start` is called before this returns.
void begin(
    AsyncSender sender, bool makes, const Start& start, std::function<void(Done)> on_done,
    OnError on_error);

/// Does a task with a client, and gives what `read` makes of what it gave.
struct Now {
    Client& client;

    template <typename Read>
    auto operator()(bool makes, const Start& start, const Read& read) const {
        return read(run(sender_of(client), makes, start));
    }
};

/// Does it over a pool: the same in a future.
struct Later {
    AsyncPool& pool;
    std::stop_token stop;

    template <typename Read>
    auto operator()(bool makes, const Start& start, const Read& read) const {
        using Result = decltype(read(Done{}));
        auto promise = std::make_shared<std::promise<Result>>();
        auto future = promise->get_future();
        begin(
            sender_of(pool, stop, makes), makes, start,
            [promise, read](Done done) {
                try {
                    promise->set_value(read(std::move(done)));
                } catch (...) {
                    promise->set_exception(std::current_exception());
                }
            },
            [promise](std::exception_ptr why) { promise->set_exception(std::move(why)); });
        return future;
    }
};

/// Where a task leaves its requests, for the program to send them.
std::shared_ptr<Mail> new_mail();
AsyncSender sender_of(Version version, const std::shared_ptr<Mail>& mail);

/// Does it a request at a time, which the program sends: a `Steps`.
struct Stepwise {
    Version version;

    template <typename Read>
    auto operator()(bool makes, const Start& start, const Read& read) const {
        using Result = decltype(read(Done{}));
        auto mail = new_mail();
        const auto promise = std::make_shared<std::promise<Result>>();
        auto future = promise->get_future();
        begin(
            sender_of(version, mail), makes, start,
            [promise, read](Done done) {
                try {
                    promise->set_value(read(std::move(done)));
                } catch (...) {
                    promise->set_exception(std::current_exception());
                }
            },
            [promise](std::exception_ptr why) { promise->set_exception(std::move(why)); });
        return Steps<Result>(std::move(mail), std::move(future));
    }
};

/// A future that fails with `why`, of the type `like` points to.
template <typename Result>
std::future<Result> failed(const std::future<Result>* /*like*/, std::exception_ptr why) {
    std::promise<Result> promise;
    promise.set_exception(std::move(why));
    return promise.get_future();
}

/// The future `start` returns. What it throws before it has one (a closed guard or pool, a recipe
/// the policies do not have, a time that cannot be) fails a future too: an asynchronous function
/// throws nothing itself.
template <typename Start>
auto later(const Start& start) -> decltype(start()) {
    try {
        return start();
    } catch (...) {
        return failed(static_cast<decltype(start())*>(nullptr), std::current_exception());
    }
}

/// The request of `step`, typed. A field this package does not know is an error: without it the
/// request would ask for something else.
AnyRequest request_of(const kmip_agility_step& step);

/// The *Offset* of a new object, in seconds as an unsigned number.
std::uint32_t c_offset(std::chrono::seconds offset);

/// Bytes for C. Those of no bytes are not null, which is absent.
kmip_bytes c_bytes(std::span<const std::uint8_t> bytes) noexcept;

/// Those of an optional field; absent for none.
kmip_bytes c_bytes(const std::optional<std::vector<std::uint8_t>>& bytes) noexcept;
kmip_bytes c_bytes(const std::optional<Secret>& bytes) noexcept;

/// An item for C, in TTLV; none for none. Wiped: parameters of KMIP 3.0 may have key material.
std::optional<Secret> c_item(const std::optional<Item>& item);

/// What an `Encrypted` is for C; it points to `data`.
struct CEncrypted {
    explicit CEncrypted(const Encrypted& data);
    CEncrypted(const CEncrypted&) = delete;
    CEncrypted& operator=(const CEncrypted&) = delete;

    std::string unique_identifier;
    std::optional<Secret> parameters;
    kmip_agility_encrypted c = KMIP_AGILITY_ENCRYPTED_INIT;
};

} // namespace kmipkit::agility::detail
