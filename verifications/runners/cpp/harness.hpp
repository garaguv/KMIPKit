/*
 * What the checks of this program are written with: the session of the C
 * harness (../c/harness.c) as a C++ object, with every request made by the
 * C++ binding, and a failure as an exception.
 *
 * What does not use the library is the code of ../c, compiled here too: the
 * options (--suite and --list-suites too), the claims, the catalogue, the
 * report, the run, the records and the local cryptography. Its header,
 * verify.h, says what each part does.
 *
 * HOW A CHECK IS WRITTEN
 *
 *   A check is a function `void body(Session& s)` given to Session::check().
 *   It passes if it returns. Every step that can fail throws Fail, and the
 *   first one that leaves the body is the outcome.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <exception>
#include <format>
#include <functional>
#include <initializer_list>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include <kmipkit/kmipkit.hpp>

#include "../c/local.h"
#include "../c/verify.h"

namespace kmipkit::verify {

using namespace kmipkit::spec;

using kmipkit::ItemType;
using Bytes = std::vector<std::uint8_t>;

/// Why a check does not pass.
class Fail : public std::exception {
public:
    /// What a failed call of the library means, as the C harness classifies it.
    Fail(const std::string& step, const Error& error);
    /// Takes what a function of the C harness recorded in the session.
    explicit Fail(session* recorded);

    /// Everything was exchanged, and the result is not what it must be.
    [[nodiscard]] static Fail wrong(const std::string& what);
    /// What the check sends does not exist in the KMIP version of the session.
    [[nodiscard]] static Fail not_in_version(const std::string& what);
    /// Ends the check as one that was not run: what it needs is not there, as `why` says.
    [[nodiscard]] static Fail not_run(const std::string& why);
    /// A response the check reads itself, and cannot: `what` is why.
    [[nodiscard]] static Fail unreadable(const std::string& step, const std::string& what);
    /// The server refused `step`, for the checks that read the response message themselves.
    [[nodiscard]] static Fail refused(
        const std::string& step, std::optional<ResultReason> reason, const std::string& message);

    [[nodiscard]] const char* what() const noexcept override { return text_.c_str(); }
    /// The request that failed; empty if it was none.
    [[nodiscard]] const std::string& step() const noexcept { return step_; }
    /// Whether the server refused a request.
    [[nodiscard]] bool was_refused() const noexcept { return kind_ == OUTCOME_REFUSED; }
    /// Whether everything was exchanged and the result is not what it must be.
    [[nodiscard]] bool was_wrong() const noexcept { return kind_ == OUTCOME_WRONG; }
    /// Whether the version of KMIP does not have it.
    [[nodiscard]] bool was_not_in_version() const noexcept {
        return kind_ == OUTCOME_NOT_IN_VERSION;
    }
    /// Whether the library failed, not the server.
    [[nodiscard]] bool was_library_error() const noexcept { return kind_ == OUTCOME_LIBRARY; }
    /// The name of the Result Reason of a refusal a check expected; throws this failure if it
    /// is another thing.
    [[nodiscard]] const std::string& refusal() const;
    /// The Result Message of a refusal; empty if there is none.
    [[nodiscard]] const std::string& refusal_message() const noexcept { return message_; }

    /// Records it as the failure of the running attempt.
    void record(session* s) const;

private:
    Fail(outcome taken, std::string message);

    outcome_kind kind_;
    std::string step_;
    std::string reason_;
    std::string text_;
    std::string message_;
};

/// Fails the check unless `condition` holds.
inline void ensure(bool condition, std::string_view what) {
    if (!condition) {
        throw Fail::wrong(std::string(what));
    }
}

/// The same, for a text that is only to be made if it fails.
template <std::invocable What>
void ensure(bool condition, const What& what) {
    if (!condition) {
        throw Fail::wrong(what());
    }
}

/// A connection in one configuration, and what the checks do with it.
class Session {
public:
    using Body = std::function<void(Session&)>;

    explicit Session(session* raw) noexcept : raw_(raw) {}

    /// The session of the C harness, for the functions of local.h.
    [[nodiscard]] session* raw() const noexcept { return raw_; }
    [[nodiscard]] Version version() const noexcept {
        return static_cast<Version>(session_version(raw_));
    }
    /// Whether `--vendor` says the server is this product.
    [[nodiscard]] bool server_is(const char* product) const { return ::server_is(raw_, product); }
    /// Whether the check is running the flexible way.
    [[nodiscard]] bool flexible() const noexcept { return session_flexible(raw_); }

    /// The client, connecting first if there is no connection.
    Client& client();
    /// Another connection, that no check inherits.
    [[nodiscard]] Client another_client(way behaving) const;
    /// How this check connects, for one that wants a pool or says more of the connection.
    [[nodiscard]] ClientOptions options() const;
    /// Forgets the connection, so that the next request opens a clean one.
    void reconnect() { session_reconnect(raw_); }
    /// Reaches the server as `how` says until the check ends.
    void reach(const struct reach& how) { session_reach(raw_, how); }
    /// Sends every request from now on with `credential` too, on a new connection.
    void with_credential(const Item& credential);

    /// Sends one operation; `step` names it if it fails.
    template <typename Request>
        requires requires { Request::operation; }
    auto go(const std::string& step, const Request& request, const CallOptions& call = {}) {
        Client& c = client();
        return settle(step, [&] { return c.send(request, call); });
    }

    /// Sends what a shortcut of the client made.
    template <typename Shortcut>
        requires requires(Shortcut& shortcut) { shortcut.send(); }
    auto go(const std::string& step, Shortcut&& shortcut) {
        return settle(step, [&] { return shortcut.send(); });
    }

    /// Sends one operation, and gives the payload of the response as the server sent it.
    template <typename Request>
    Item go_raw(const std::string& step, const Request& request, const CallOptions& call = {}) {
        Client& c = client();
        return settle(step, [&] { return c.send_raw(request, call); });
    }

    /// Makes a call of the library; `step` names it if it fails.
    template <typename Call>
    auto settle(const std::string& step, const Call& call) {
        try {
            return call();
        } catch (const Error& error) {
            throw failed(step, error);
        }
    }

    /// What the failure of a call means, forgetting the connection if it may be unusable.
    Fail failed(const std::string& step, const Error& error);

    /// A name no other object of this run has.
    [[nodiscard]] std::string name();
    /// Remembers an object to destroy when the check ends.
    void track(const std::string& id) { ::track(raw_, id.c_str()); }
    void track(const Id& id) { track(id.text); }
    /// Remembers a user, a group or a credential to remove when the check ends.
    void track_system(const std::string& id) { ::track_system(raw_, id.c_str()); }
    /// Says that the server was left other than it was.
    void left_behind(const std::string& what) { strings_add(&raw_->left_behind, what.c_str()); }
    /// Adds a fact to the record of the running check.
    void note(const std::string& fact) { ::note(raw_, "%s", fact.c_str()); }

    /// Runs one check and records its outcome (check() in verify.h).
    void check(
        area table,
        const std::string& row,
        const std::string& variant,
        const std::string& sent,
        const Body& body);
    /// A check that cannot be done without some `needs` (check_if() in verify.h).
    void check_if(
        area table,
        const std::string& row,
        const std::string& variant,
        const std::string& sent,
        const char* const* needs,
        const Body& body);
    /// Records that a check was not run, and why.
    void not_run(
        area table,
        const std::string& row,
        const std::string& variant,
        const std::string& sent,
        const std::string& why) {
        ::not_run(raw_, table, row.c_str(), variant.c_str(), sent.c_str(), why.c_str());
    }
    /// Records, for another row, the outcome the last check had.
    void also(area table, const std::string& row) { ::also(raw_, table, row.c_str()); }

private:
    static bool run(session* raw, const void* body) noexcept;

    session* raw_;
};

// ---- Local cryptography ----

/// What a function of local.h takes for an argument: the bytes of C++ as those of C, and the
/// rest as it is.
template <typename Argument>
decltype(auto) local_argument(const Argument& argument) {
    if constexpr (std::is_same_v<Argument, Secret>) {
        return kmip_bytes{argument.data(), argument.size()};
    } else if constexpr (std::is_convertible_v<const Argument&, std::span<const std::uint8_t>>) {
        const std::span<const std::uint8_t> bytes = argument;
        return kmip_bytes{bytes.data(), bytes.size()};
    } else if constexpr (std::is_same_v<Argument, HashingAlgorithm>) {
        return to_raw(argument);
    } else {
        return argument;
    }
}

/// Calls a function of local.h that gives bytes, `attempt(s, local_cmac, key, data)`; nothing if
/// OpenSSL could not.
template <typename Function, typename... Arguments>
std::optional<Bytes> attempt(Session& s, Function function, const Arguments&... arguments) {
    kmip_bytes out{};
    const bool worked = function(s.raw(), local_argument(arguments)..., &out);
    if (!worked) {
        return std::nullopt;
    }
    return Bytes(out.data, out.data + out.len);
}

/// The same, for what must work: fails the check, with the reason of OpenSSL, if it did not.
template <typename Function, typename... Arguments>
Bytes local(Session& s, Function function, const Arguments&... arguments) {
    auto out = attempt(s, function, arguments...);
    if (!local_ok(s.raw(), out.has_value())) {
        throw Fail(s.raw());
    }
    return std::move(*out);
}

/// What an AEAD cipher gives.
struct Sealed {
    Bytes ciphertext;
    Bytes tag;
};

/// Encrypts with an AEAD cipher (local_seal).
Sealed seal(
    Session& s,
    const EVP_CIPHER* cipher,
    const Bytes& key,
    const Bytes& iv,
    const Bytes& aad,
    const Bytes& plaintext);
/// What a function of local.h made, which the session keeps; fails the check if it could not.
template <typename Made>
Made* made(Session& s, Made* result) {
    if (!local_ok(s.raw(), result != nullptr)) {
        throw Fail(s.raw());
    }
    return result;
}

} // namespace kmipkit::verify
