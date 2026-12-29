#include "kmipkit/agility/store.hpp"

#include <algorithm>
#include <cstddef>
#include <exception>
#include <thread>
#include <utility>

#include "detail/access.hpp"
#include "detail/call.hpp"
#include "detail/state.hpp"

namespace kmipkit::agility {

using detail::Access;
using detail::c_text;
using detail::call_c;

namespace detail {

namespace {

extern "C" void kmipkit_agility_cpp_change(void* user, const kmip_agility_change* changed) {
    Slot<Change>::tell(
        user, [&] { return change_of(*changed); }, "a listener of changes failed; the store goes on");
}

const std::shared_ptr<StoreState>& live(const std::shared_ptr<StoreState>& state) {
    if (state == nullptr) {
        fail(Status::InvalidArgument, "the store was moved from");
    }
    return state;
}

std::shared_ptr<kmip_agility_store> pointer(const std::shared_ptr<StoreState>& state) {
    return live(state)->handle.get();
}

/// In `calling()`, a function that gives a connection: no slot has this number.
constexpr std::uintptr_t kAsking = 0;

/// Says that this thread is in one.
struct InAsking {
    InAsking() { calling().push_back(kAsking); }
    InAsking(const InAsking&) = delete;
    InAsking& operator=(const InAsking&) = delete;
    ~InAsking() noexcept { calling().pop_back(); }
};

/// Why the program gave no connection. A reason that cannot be read fails it all the same.
void not_connecting(kmip_agility_connecting* connecting, const char* why) noexcept {
    try {
        const std::string whole = std::string("the function that gives the connection failed: ") + why;
        kmip_agility_connecting_fail(connecting, whole.c_str(), nullptr);
    } catch (...) {
        kmip_agility_connecting_fail(connecting, nullptr, nullptr);
    }
}

extern "C" void kmipkit_agility_cpp_connect(void* user, kmip_agility_connecting* connecting) {
    try {
        const Connection connection = [&] {
            const InAsking inside;
            return static_cast<const Asking*>(user)->function();
        }();
        if (std::optional<Client> client = client_of(connection)) {
            kmipkit::detail::relay(std::move(*client), [&](const kmip_relay* relay) {
                call_c([&](auto error) {
                    return kmip_agility_connecting_relay(connecting, relay, error);
                });
            });
            return;
        }
        with_connection(connection, [&](const kmip_agility_connection* given) {
            call_c([&](auto error) { return kmip_agility_connecting_use(connecting, given, error); });
        });
    } catch (const std::exception& failure) {
        not_connecting(connecting, failure.what());
    } catch (...) {
        not_connecting(connecting, "it threw what is not a std::exception");
    }
}

/// `function` as the library calls it.
std::shared_ptr<Asking> asking_of(ConnectionFunction function) {
    if (!function) {
        fail(Status::InvalidArgument, "the function that gives the connection is empty");
    }
    return std::make_shared<Asking>(Asking{std::move(function)});
}

/// The connection that asks `asking`.
kmip_agility_connection asks(Asking& asking) noexcept {
    kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
    connection.connect = kmipkit_agility_cpp_connect;
    connection.connect_user = &asking;
    return connection;
}

/// Gives the library `kms` as the connection `name`, and keeps what it asks, or null.
void check_with(
    const std::shared_ptr<StoreState>& state,
    const std::string& name,
    const kmip_agility_connection* kms,
    std::shared_ptr<Asking> asking) {
    const auto store = pointer(state);
    // The library refuses it too, but the lock may be of a thread that waits for this function.
    if (std::ranges::find(calling(), kAsking) != calling().end()) {
        fail(Status::InvalidArgument, "a function that gives a connection cannot register one");
    }
    Askings& all = *state->askings;
    // One at a time: the function kept is the one the library has. The one replaced goes with
    // `asking`, without the lock: it may hold a store.
    const std::lock_guard lock(all.mutex);
    auto& kept = all.checks[name];
    call_c([&](auto error) {
        return kmip_agility_store_check_with(store.get(), name.c_str(), kms, error);
    });
    kept.swap(asking);
}

/// Frees a store, which waits for its thread; from inside a listener, on another thread: the
/// store's may be waiting for this one. Then, what gave its connections.
// shortcut: without a thread to free it on, it is not freed; matters if a program closes stores in
// listeners while it has no threads left.
void let_go(kmip_agility_store* store, Askings* askings) noexcept {
    const auto free = [store, askings] {
        kmip_agility_store_free(store);
        delete askings;
    };
    if (calling().empty()) {
        free();
        return;
    }
    try {
        std::thread(free).detach();
    } catch (...) {
    }
}

} // namespace

StoreState::StoreState(
    Owned<kmip_agility_store, kmip_agility_store_free> store, std::unique_ptr<Askings> owned)
    : askings(owned.release()),
      handle(
          std::shared_ptr<kmip_agility_store>(
              store.release(), [all = askings](kmip_agility_store* freed) { let_go(freed, all); }),
          "store") {
    call_c([&](auto error) {
        return kmip_agility_store_on_change(
            handle.get().get(), kmipkit_agility_cpp_change, slot.number(), error);
    });
}

Change change_of(const kmip_agility_change& changed) {
    Change change{};
    change.policy = text(changed.policy);
    change.kind = static_cast<Change::Kind>(changed.kind);
    change.message = text(changed.message);
    return change;
}

} // namespace detail

Source::Source(kmip_agility_source* source, std::shared_ptr<detail::Asking> asking) noexcept
    : asking_(std::move(asking)), source_(source, kmip_agility_source_free) {}

Source Source::folder(std::string_view path) {
    const std::string folder = c_text(path);
    kmip_agility_source* source = nullptr;
    call_c([&](auto error) { return kmip_agility_source_folder(folder.c_str(), &source, error); });
    return Source(source);
}

namespace {

kmip_agility_source* kmip_source(
    const kmip_agility_connection* server, const std::vector<std::string>& names) {
    std::vector<const char*> pointers;
    for (const std::string& name : names) {
        c_text(name);
        pointers.push_back(name.c_str());
    }
    kmip_agility_source* source = nullptr;
    call_c([&](auto error) {
        return kmip_agility_source_kmip(server, pointers.data(), pointers.size(), &source, error);
    });
    return source;
}

kmip_agility_source* central_source(const kmip_agility_connection* server) {
    kmip_agility_source* source = nullptr;
    call_c([&](auto error) { return kmip_agility_source_central(server, &source, error); });
    return source;
}

} // namespace

Source Source::kmip(const Connection& connection, const std::vector<std::string>& names) {
    if (detail::needs_a_client(connection)) {
        return kmip([connection] { return connection; }, names);
    }
    kmip_agility_source* source = nullptr;
    detail::with_connection(connection, [&](const kmip_agility_connection* server) {
        source = kmip_source(server, names);
    });
    return Source(source);
}

Source Source::kmip(ConnectionFunction connection, const std::vector<std::string>& names) {
    auto asking = detail::asking_of(std::move(connection));
    const kmip_agility_connection server = detail::asks(*asking);
    return Source(kmip_source(&server, names), std::move(asking));
}

Source Source::central(const Connection& connection) {
    if (detail::needs_a_client(connection)) {
        return central([connection] { return connection; });
    }
    kmip_agility_source* source = nullptr;
    detail::with_connection(connection, [&](const kmip_agility_connection* server) {
        source = central_source(server);
    });
    return Source(source);
}

Source Source::central(ConnectionFunction connection) {
    auto asking = detail::asking_of(std::move(connection));
    const kmip_agility_connection server = detail::asks(*asking);
    return Source(central_source(&server), std::move(asking));
}

Store::Store(Source source, const StoreOptions& options) {
    const auto serials = c_text(options.remember_serials);
    const auto keys = detail::c_keys(options.signed_by);
    kmip_agility_store_options given = KMIP_AGILITY_STORE_OPTIONS_INIT;
    given.every_ms = detail::c_millis(options.every, "every");
    given.floor = options.floor ? Access::get(*options.floor) : nullptr;
    if (options.floor && given.floor == nullptr) {
        // For the library, no floor.
        detail::fail(Status::InvalidArgument, "the policy of the floor was moved from");
    }
    given.signed_by = keys.data();
    given.signed_by_count = keys.size();
    given.reconnect_shortest_ms = detail::c_millis(options.reconnect_shortest, "the shortest wait");
    given.reconnect_longest_ms = detail::c_millis(options.reconnect_longest, "the longest wait");
    given.remember_serials = detail::c_str(serials);
    given.when_unavailable = static_cast<std::uint32_t>(options.when_unavailable);
    auto askings = std::make_unique<detail::Askings>();
    askings->source = Access::asking(source);
    kmip_agility_store* store = nullptr;
    call_c([&](auto error) {
        return kmip_agility_store_new(Access::take(source), &given, &store, error);
    });
    state_ = std::make_shared<detail::StoreState>(
        detail::Owned<kmip_agility_store, kmip_agility_store_free>(store), std::move(askings));
}

Store& Store::operator=(Store&& other) noexcept {
    if (this != &other) {
        // What this one had goes with `gone`, as when it is destroyed.
        Store gone(std::move(*this));
        state_ = std::move(other.state_);
    }
    return *this;
}

Store::~Store() noexcept {
    if (state_ != nullptr) {
        // Its guards may keep the store.
        state_->slot.close();
    }
}

void Store::close() noexcept {
    if (const auto state = state_) {
        state->close();
    }
}

Guard Store::guard(Mode mode) const {
    // A change told meanwhile may destroy or move this object.
    const auto state = detail::live(state_);
    const auto store = state->handle.get();
    kmip_agility_guard* guard = nullptr;
    call_c([&](auto error) {
        return kmip_agility_store_guard(
            store.get(), static_cast<std::uint32_t>(mode), &guard, error);
    });
    return Access::guard(std::make_shared<detail::GuardState>(
        detail::Owned<kmip_agility_guard, kmip_agility_guard_free>(guard), state));
}

std::vector<Stored> Store::policies() const {
    const auto store = detail::pointer(state_);
    kmip_agility_stored* stored = nullptr;
    call_c([&](auto error) { return kmip_agility_store_policies(store.get(), &stored, error); });
    const detail::Owned<kmip_agility_stored, kmip_agility_stored_free> owned(stored);
    std::vector<Stored> policies;
    const std::size_t count = kmip_agility_stored_count(stored);
    for (std::size_t index = 0; index < count; ++index) {
        policies.push_back(Stored{
            Access::policy(kmip_agility_policy_clone(kmip_agility_stored_policy(stored, index))),
            detail::text(kmip_agility_stored_fingerprint(stored, index))});
    }
    return policies;
}

std::vector<Change> Store::refresh() const {
    const auto store = detail::pointer(state_);
    kmip_agility_changes* changes = nullptr;
    call_c([&](auto error) { return kmip_agility_store_refresh(store.get(), &changes, error); });
    const detail::Owned<kmip_agility_changes, kmip_agility_changes_free> owned(changes);
    std::vector<Change> told;
    const std::size_t count = kmip_agility_changes_count(changes);
    for (std::size_t index = 0; index < count; ++index) {
        told.push_back(detail::change_of(*kmip_agility_changes_at(changes, index)));
    }
    return told;
}

void Store::check_with(std::string_view name, const Connection& connection) const {
    if (detail::needs_a_client(connection)) {
        check_with(name, [connection] { return connection; });
        return;
    }
    const auto state = detail::live(state_);
    const std::string named = c_text(name);
    detail::with_connection(connection, [&](const kmip_agility_connection* kms) {
        detail::check_with(state, named, kms, nullptr);
    });
}

void Store::check_with(std::string_view name, ConnectionFunction connection) const {
    const auto state = detail::live(state_);
    const std::string named = c_text(name);
    auto asking = detail::asking_of(std::move(connection));
    const kmip_agility_connection kms = detail::asks(*asking);
    detail::check_with(state, named, &kms, std::move(asking));
}

void Store::on_change(std::function<void(const Change&)> listener) {
    const auto state = detail::live(state_);
    state->slot.set(std::move(listener));
}

} // namespace kmipkit::agility
