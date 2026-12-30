#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "kmipkit/agility/connection.hpp"
#include "kmipkit/agility/guard.hpp"
#include "kmipkit/agility/policy.hpp"

struct kmip_agility_source;

namespace kmipkit::agility {

namespace detail {
struct Asking;
struct StoreState;
} // namespace detail

/// What a `Store` reads its policies from. Move-only: a store takes it.
class Source {
public:
    /// A folder: every policy in it (each `*.yaml` and `*.yml` file), each the file that says its
    /// `name:`.
    [[nodiscard]] static Source folder(std::string_view path);

    /// A KMIP server: the policies `names`, each the *Opaque Object* whose *Name* it is.
    [[nodiscard]] static Source kmip(
        const Connection& connection, const std::vector<std::string>& names);
    /// The same, connecting each time as `connection` says then.
    [[nodiscard]] static Source kmip(
        ConnectionFunction connection, const std::vector<std::string>& names);

    /// A central server of policies (docs/agility/central-server.md): every policy it gives this
    /// program, by the Common Name of its certificate, and each new version it sends.
    [[nodiscard]] static Source central(const Connection& connection);
    /// The same, connecting each time as `connection` says then.
    [[nodiscard]] static Source central(ConnectionFunction connection);

private:
    friend struct detail::Access;
    using Pointer = std::unique_ptr<kmip_agility_source, void (*)(kmip_agility_source*)>;
    explicit Source(
        kmip_agility_source* source, std::shared_ptr<detail::Asking> asking = nullptr) noexcept;

    // What gives its connections, or null; freed after the source.
    std::shared_ptr<detail::Asking> asking_;
    Pointer source_;
};

/// The shortest interval of a store or a central server: one above zero and under it is it.
inline constexpr std::chrono::milliseconds kShortestInterval{10};
/// The shortest wait before a lost connection to a central server is opened again, unless
/// `StoreOptions::reconnect_shortest` says another.
inline constexpr std::chrono::milliseconds kDefaultReconnectShortest{1000};
/// The longest one.
inline constexpr std::chrono::milliseconds kDefaultReconnectLongest{300'000};

/// How a store reads; every setting has a default.
struct StoreOptions {
    /// What a store does when a policy cannot be had.
    enum class Unavailable : std::uint32_t {
        /// Keep the last valid version in force.
        KeepLast = 0u,
        /// Refuse every request of its guards until it can be had.
        Refuse = 1u,
    };

    /// Refresh every so often (at least 10 ms), on a thread of the store's own; zero: there is
    /// none, and the program calls `Store::refresh`.
    std::chrono::milliseconds every{0};
    /// A local policy every policy of the store is put under (docs/agility/policy-format.md).
    std::optional<Policy> floor{};
    /// Accept only policies signed by one of these; empty: no signature is asked for. A program
    /// that reads its keys from somewhere has to look at whether it has any.
    std::vector<TrustedKey> signed_by{};
    /// For a central server: the first wait before connecting again; zero for 1 second.
    std::chrono::milliseconds reconnect_shortest{0};
    /// The longest; zero for 5 minutes.
    std::chrono::milliseconds reconnect_longest{0};
    /// With signatures: the file that keeps the highest serial taken of each policy, so that an
    /// older version is refused after a restart. From 1.6.0 on the processes of one program may
    /// give the same file; two programs, two files.
    std::optional<std::string> remember_serials{};
    Unavailable when_unavailable{Unavailable::KeepLast};
};

/// What happened to a policy of a `Store`.
struct Change {
    /// What happened. A number that is not here is one of a newer library: the message says what
    /// happened.
    enum class Kind : std::uint32_t {
        /// A new version was read, checked whole and put in force.
        Applied = 1u,
        /// A new version is invalid, or below the floor: the previous one stays.
        Invalid = 2u,
        /// The policy cannot be had, or the serial of its new version cannot be written.
        Unavailable = 3u,
        /// It can be had again, unchanged.
        Available = 4u,
        /// A new version says `deprecated: true`: it is no longer applied.
        Deprecated = 5u,
        /// The source no longer gives it, and it is no longer applied.
        Withdrawn = 6u,
        /// The source no longer gives it, and it stays in force: with signatures, or because
        /// another needs it.
        Kept = 7u,
    };

    /// The name of the policy; empty for a file of the folder that does not say it.
    std::string policy{};
    Kind kind{};
    /// In words: the new fingerprint, or why.
    std::string message{};
};

/// A policy a `Store` holds.
struct Stored {
    Policy policy;
    /// Its fingerprint, as its source gives it.
    std::string fingerprint{};
};

/// Policies read from a `Source`, kept up to date, and put in force in the guards it gives
/// (`guard`). It reads nothing until the first guard does. Move-only. Its functions may be called
/// from any thread, and `close` while another call of it runs.
///
/// ```cpp
/// agility::Store store(agility::Source::folder("policies"), {.every = 30s});
/// auto guard = store.guard(agility::Mode::Enforce);
/// ```
class Store {
public:
    /// A store of `source`, which it takes, even if this fails.
    explicit Store(Source source, const StoreOptions& options = {});

    Store(const Store&) = delete;
    Store& operator=(const Store&) = delete;
    Store(Store&&) noexcept = default;
    Store& operator=(Store&& other) noexcept;
    /// Its listener is called no more. If it has guards, it goes on until the last is closed.
    ~Store() noexcept;

    /// Stops its thread, once a refresh in progress ends, although it has guards: they keep the
    /// policies they have. Closing twice does nothing.
    void close() noexcept;

    /// A guard of every policy of the store, in `mode`, which the store keeps up to date. The
    /// first reads every policy of the source. Throws `Status::Unavailable` if a policy cannot be
    /// had, `Status::InvalidPolicy` if one cannot be put in force.
    [[nodiscard]] Guard guard(Mode mode) const;

    /// Every policy the store holds, deprecated ones too, by name.
    [[nodiscard]] std::vector<Stored> policies() const;

    /// Reads the source again and puts in force what changed and is valid. What happened: nothing
    /// for a policy that did not change.
    std::vector<Change> refresh() const;

    /// Lets a central server ask whether the KMS of `connection` can make the keys of a policy
    /// (`CentralServer::check`). The store opens the connection for each check; the server is told
    /// `name`, what the KMS says it is and what it can do. The same name again replaces it. Only a
    /// store of `Source::central` is ever asked.
    void check_with(std::string_view name, const Connection& connection) const;
    /// The same, connecting each time as `connection` says then. To replace one waits for a call of
    /// it in progress, so it cannot be done inside one.
    void check_with(std::string_view name, ConnectionFunction connection) const;

    /// Calls `listener` with every change from now on, on the thread that read the policy: the
    /// store's, the program's (`refresh`, the first `guard`), or the connection to a central
    /// server, maybe two at once. An empty one stops it; once this returns, or once the store is
    /// closed, the old listener is called no more. It may use its store (a refresh tells its
    /// changes on the same thread), but not change its own listener (`Status::InvalidArgument`);
    /// what it throws is logged.
    /// Called from inside a listener, of any guard or store, this does not wait for the calls in
    /// progress on other threads.
    void on_change(std::function<void(const Change&)> listener);

private:
    std::shared_ptr<detail::StoreState> state_;
};

} // namespace kmipkit::agility
