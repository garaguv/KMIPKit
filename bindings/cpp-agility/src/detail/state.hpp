#pragma once

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <exception>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "detail/call.hpp"
#include "kmipkit/shortcuts.hpp"
#include "kmipkit/agility/guard.hpp"
#include "kmipkit/agility/store.hpp"

namespace kmipkit::agility::detail {

/// An object of the library that can be closed while calls use it: each holds it, and the last
/// to let go frees it.
template <typename T>
class Handle {
public:
    Handle(std::shared_ptr<T> pointer, const char* what) noexcept
        : pointer_(std::move(pointer)), what_(what) {}

    [[nodiscard]] std::shared_ptr<T> get() const {
        const std::lock_guard lock(mutex_);
        if (pointer_ == nullptr) {
            fail(Status::InvalidArgument, std::string("the ") + what_ + " is closed");
        }
        return pointer_;
    }

    /// Closes it: what it held, or null.
    std::shared_ptr<T> take() noexcept {
        const std::lock_guard lock(mutex_);
        return std::exchange(pointer_, nullptr);
    }

private:
    mutable std::mutex mutex_;
    std::shared_ptr<T> pointer_;
    const char* what_;
};

/// A number no slot has had.
inline std::uintptr_t next_number() noexcept {
    static std::atomic<std::uintptr_t> last{0};
    return ++last;
}

/// The numbers of the slots whose listener this thread is in, of guards and of stores.
inline std::vector<std::uintptr_t>& calling() noexcept {
    thread_local std::vector<std::uintptr_t> slots;
    return slots;
}

/// The listener of a guard or a store. The library is given its number, once, and not its address:
/// a call that comes late finds no listener, instead of freed memory. What is changed is only
/// here: the library would wait for the calls in progress even from inside another listener, and
/// two that change or close each other's would wait for ever.
template <typename Event>
class Slot {
public:
    using Listener = std::function<void(const Event&)>;

    explicit Slot(const char* what) : what_(what), number_(next_number()) {
        All& every = all();
        const std::lock_guard lock(every.mutex);
        every.listeners.emplace(number_, nullptr);
    }
    Slot(const Slot&) = delete;
    Slot& operator=(const Slot&) = delete;
    ~Slot() noexcept {
        close();
        All& every = all();
        const std::lock_guard lock(every.mutex);
        every.listeners.erase(number_);
    }

    /// What the library gives `tell`.
    [[nodiscard]] void* number() const noexcept { return reinterpret_cast<void*>(number_); }

    /// Puts `listener`, or none. Not from inside this slot's, which would wait for itself.
    void set(Listener listener) {
        if (std::ranges::find(calling(), number_) != calling().end()) {
            fail(Status::InvalidArgument, "a listener cannot change its own listener");
        }
        auto given =
            listener ? std::make_shared<const Listener>(std::move(listener)) : nullptr;
        if (!change(std::move(given), false)) {
            fail(Status::InvalidArgument, std::string("the ") + what_ + " is closed");
        }
    }

    /// From now on there is no listener, and none can be put.
    void close() noexcept { change(nullptr, true); }

    /// Calls the listener `number` with what `event` makes. Nothing may cross into the library:
    /// what it throws is said in the logs, as `failed`.
    template <typename Make>
    static void tell(void* number, Make&& event, const char* failed) noexcept {
        try {
            const Call call(reinterpret_cast<std::uintptr_t>(number));
            if (call.listener != nullptr) {
                (*call.listener)(event());
            }
        } catch (const std::exception& failure) {
            kmipkit::detail::log_failure(failed, failure.what());
        } catch (...) {
            kmipkit::detail::log_failure(failed, "not a std::exception");
        }
    }

private:
    using Shared = std::shared_ptr<const Listener>;
    struct Running {
        std::uintptr_t number;
        std::uint64_t since;
    };
    struct All {
        std::mutex mutex;
        std::condition_variable returned;
        std::unordered_map<std::uintptr_t, Shared> listeners;
        std::list<Running> running;
        /// Counts the changes and the calls: which came first.
        std::uint64_t now{0};
    };

    /// A call in progress on this thread.
    struct Call {
        explicit Call(std::uintptr_t number) {
            calling().push_back(number);
            try {
                All& every = all();
                const std::lock_guard lock(every.mutex);
                at = every.running.insert(every.running.end(), Running{number, ++every.now});
                const auto found = every.listeners.find(number);
                listener = found != every.listeners.end() ? found->second : nullptr;
            } catch (...) {
                calling().pop_back();
                throw;
            }
        }
        Call(const Call&) = delete;
        Call& operator=(const Call&) = delete;
        ~Call() noexcept {
            // Replaced meanwhile, it is destroyed here, before whoever waits goes on.
            listener.reset();
            calling().pop_back();
            All& every = all();
            {
                const std::lock_guard lock(every.mutex);
                every.running.erase(at);
            }
            every.returned.notify_all();
        }

        typename std::list<Running>::iterator at;
        Shared listener;
    };

    /// Never destroyed: a thread of the library may call while the program ends.
    static All& all() {
        static All* const every = new All;
        return *every;
    }

    /// Puts `listener` in the place of the one there was, unless it is closed, and waits for the
    /// calls in progress; not from inside a listener, for which one of them may be waiting.
    bool change(Shared listener, bool closing) noexcept {
        const bool waits = calling().empty();
        All& every = all();
        // The one replaced goes with `listener`, without the lock: it may hold a guard.
        std::unique_lock lock(every.mutex);
        if (closed_ && !closing) {
            return false;
        }
        closed_ = closing;
        every.listeners.find(number_)->second.swap(listener);
        const std::uint64_t changed = ++every.now;
        if (waits) {
            every.returned.wait(lock, [&] {
                return std::ranges::none_of(every.running, [&](const Running& call) {
                    return call.number == number_ && call.since < changed;
                });
            });
        }
        return true;
    }

    const char* what_;
    const std::uintptr_t number_;
    bool closed_{false};
};

/// A function of the program that gives connections. The library has its address.
struct Asking {
    ConnectionFunction function;
};

/// Those of a store, destroyed once it is freed: that of its source, or null, and those of the
/// checks, by name.
struct Askings {
    std::shared_ptr<Asking> source;
    std::mutex mutex;
    std::map<std::string, std::shared_ptr<Asking>> checks;
};

struct StoreState {
    StoreState(
        Owned<kmip_agility_store, kmip_agility_store_free> store,
        std::unique_ptr<Askings> askings);
    ~StoreState() noexcept { close(); }

    void close() noexcept {
        const auto held = handle.take();
        slot.close();
    }

    /// To be used only with the store held.
    Askings* const askings;
    Handle<kmip_agility_store> handle;
    Slot<Change> slot{"store"};
};

struct GuardState {
    /// `store` is the one it follows, or null, kept as long as it is.
    GuardState(
        Owned<kmip_agility_guard, kmip_agility_guard_free> guard,
        std::shared_ptr<StoreState> store);
    ~GuardState() noexcept { close(); }

    void close() noexcept {
        const auto held = handle.take();
        slot.close();
    }

    Handle<kmip_agility_guard> handle;
    Slot<Finding> slot{"guard"};
};

struct CentralState;

/// The central server; one closed or moved from throws.
std::shared_ptr<kmip_agility_central> central_pointer(const std::shared_ptr<CentralState>& state);

/// The verdict of the guard's: sent as written only when it says so, filled with `message`; any
/// other is refused, one this package does not know too.
Verdict verdict_of(std::uint32_t verdict, const char* reason, std::span<const std::uint8_t> message);

/// Whether a key request of `kind` is of a key, not of a pair; any other kind throws.
bool is_key(std::uint32_t kind);

Finding finding_of(const kmip_agility_finding& found);
Change change_of(const kmip_agility_change& changed);

/// The attributes of a list in TTLV; empty for none.
std::vector<Item> items_of(const std::uint8_t* data, std::size_t len);

/// The request the library wrote in `asked`.
KeyRequest request_of(const kmip_agility_key_request& asked);

} // namespace kmipkit::agility::detail
