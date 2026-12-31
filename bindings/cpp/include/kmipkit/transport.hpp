#pragma once

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "kmipkit/enums.hpp"

namespace kmipkit {

/// What TLS agreed on for a connection (`Client::tls_details`, `AsyncPool::tls_details`): a program checks with it that a
/// server accepted what was asked of it, such as a post-quantum group (`ClientOptions::groups`).
struct TlsDetails {
    /// The version, as OpenSSL names it: `"TLSv1.3"`, `"TLSv1.2"`.
    std::string version{};
    /// The cipher suite, by its OpenSSL name (`"TLS_AES_256_GCM_SHA384"`).
    std::optional<std::string> cipher_suite{};
    /// The key exchange group, by its name in the IANA registry of TLS Supported Groups
    /// (`"X25519MLKEM768"`, `"x25519"`, `"secp256r1"`), the name `ClientOptions::groups` takes;
    /// a group without a name there is its number (`"0x11ee"`). None when the key exchange used
    /// no group (TLS 1.2 with RSA key transport or finite-field Diffie-Hellman).
    std::optional<std::string> group{};
};

/// A connection on which the server sends the requests, once the two ends have exchanged roles:
/// what `Client::serve` asks of a transport of the program (`CustomTransport::responder`). The
/// messages are in the `encoding` of the transport. What either function throws ends `serve` with
/// a `ConnectionError` that says its `what()`. From 1.4.0 on.
class Responder {
public:
    virtual ~Responder() = default;

    /// Waits for the next request message of the server; none if it closed the connection.
    virtual std::optional<std::vector<std::uint8_t>> receive() = 0;

    /// Sends the response to the request just received. The bytes live only during this call.
    virtual void reply(std::span<const std::uint8_t> response) = 0;

    /// The largest message `receive` may give, in bytes: a larger one ends `Client::serve`. 0, the
    /// default: 16 MiB. Asked once, by `Client::over`. From 1.5.0 on.
    [[nodiscard]] virtual std::size_t max_message_size() const { return 0; }

    /// The deepest nesting of such a message, in levels. 0, the default: 64; more than 128 is 128.
    /// Asked once, by `Client::over`. From 1.5.0 on.
    [[nodiscard]] virtual std::size_t max_depth() const { return 0; }

    /// The most items of such a message, counting each structure and each field. 0, the default:
    /// 262,144, or one for each 64 bytes of `max_message_size` if that is more. Asked once, by
    /// `Client::over`. From 1.6.0 on.
    [[nodiscard]] virtual std::size_t max_message_items() const { return 0; }
};

/// Custom transport for `Client::over`, replacing KMIPKit's built-in TLS/HTTPS transport.
class CustomTransport {
public:
    virtual ~CustomTransport() = default;

    /// Sends one request message, in TTLV or in `encoding`, and returns the response message, in
    /// the same.
    /// If its connection is lost it fails, and does not open another by itself: the library cannot see
    /// that, and `Client::purge` would destroy an object through a connection on which nobody looked at it.
    /// Throwing any exception fails the call and closes the transport. Only one says that nothing
    /// was sent: an `Error` whose `kind()` is `ErrorKind::Configuration`
    /// (`LibraryError(ErrorKind::Configuration, why)`), for what the transport finds before it
    /// writes anything. The call fails with a `ConfigurationError`, `nothing_was_sent()` is true,
    /// and the transport is kept for the next call. From 1.5.0 on.
    /// The call fails with a `ConnectionError`, whatever is thrown, but for an `Error` of one of the
    /// other kinds a connection fails with, which is that of the call too: `ErrorKind::Timeout`,
    /// `ErrorKind::Tls` (the handshake failed, so that nothing was sent), `ErrorKind::Http` and
    /// `ErrorKind::InvalidResponse`. A `std::system_error` of `std::errc::timed_out` is
    /// `ErrorKind::Timeout` too. From 1.6.0 on.
    virtual std::vector<std::uint8_t> exchange(std::span<const std::uint8_t> request) = 0;

    /// Called when the client closes the transport.
    virtual void close() noexcept {}

    /// What the messages are written in: TTLV by default. With JSON or XML, `exchange` is given
    /// that text, and the answer is read as it: the library translates. Asked once, by
    /// `Client::over`. From 1.4.0 on.
    [[nodiscard]] virtual Encoding encoding() const { return Encoding::Ttlv; }

    /// What TLS agreed on for the connection the messages travel on, for
    /// `Client::tls_details`, if this transport opened one. Asked each time that is, on its
    /// thread. None by default: not TLS, or not said.
    [[nodiscard]] virtual std::optional<TlsDetails> tls_details() const { return std::nullopt; }

    /// Called before `exchange` for a call with a time limit of its own
    /// (`CallOptions::exchange_timeout`): what the next exchange, and only that one, may take;
    /// negative is no limit. The transport keeps it: the library cannot interrupt `exchange`.
    /// Returns whether it can. False, the default: the call fails with a `ConfigurationError` and
    /// nothing is sent. From 1.4.0 on.
    virtual bool limit_next_exchange(std::chrono::milliseconds timeout) {
        static_cast<void>(timeout);
        return false;
    }

    /// This connection as a `Responder`, if the server can send requests on it; null, the default,
    /// if not. Asked once, by `Client::over`; it lives as long as the transport.
    virtual Responder* responder() { return nullptr; }
};

namespace detail {
struct AsyncReplyState;
} // namespace detail

/// Where an `AsyncTransport` gives the answer to one request, from any thread and at any time,
/// even after the call ended or the pool was closed: the answer is then ignored.
///
/// Its copies are the same reply, and the first answer is the one that counts. If the last copy
/// is destroyed without one, the exchange fails.
class AsyncReply {
public:
    /// Gives the whole response message, in TTLV or in the `encoding` of the transport. The bytes
    /// are copied. An empty one is an invalid response.
    void set(std::span<const std::uint8_t> response) const noexcept;

    /// Says why there is no answer: the request fails with a `ConnectionError` that says it, and
    /// the transport is closed.
    void fail(std::string_view why) const;

    /// The same, with the kind of the failure, as what `CustomTransport::exchange` throws says it:
    /// any other than the four it names is `ErrorKind::Connection`. From 1.6.0 on.
    void fail(ErrorKind kind, std::string_view why) const;

    /// Says that nothing was sent, and why: the request fails with a `ConfigurationError`, its
    /// `nothing_was_sent()` is true, and the transport is kept for the next one. From 1.5.0 on.
    void fail_unsent(std::string_view why) const;

    explicit AsyncReply(std::shared_ptr<detail::AsyncReplyState> state) noexcept;

private:
    std::shared_ptr<detail::AsyncReplyState> state_;
};

/// What carries the messages of an `AsyncPool` (`AsyncPool::over`) instead of TLS, without
/// blocking a thread.
///
/// A pool cannot open its transport again: once an exchange fails, the transport is closed and
/// every later request of the pool fails with a `ConnectionError`, without sending anything.
class AsyncTransport {
public:
    virtual ~AsyncTransport() = default;

    /// Starts sending one request message, in TTLV or in `encoding`, and returns without waiting:
    /// it is called on the pool's thread, one request at a time. The answer is given to `reply`,
    /// here or later.
    ///
    /// `request` holds the whole message, key material included, and lives only during this
    /// call: copy what is needed later (a `Secret` erases its bytes). Throwing fails the
    /// exchange with the `what()` of the exception; an `Error` whose `kind()` is
    /// `ErrorKind::Configuration` is `AsyncReply::fail_unsent`, and one of another kind the `fail` that
    /// takes it. One not answered in `exchange_timeout`, or in the `CallOptions::exchange_timeout` of its request, fails with a `TimeoutError`.
    virtual void exchange(std::span<const std::uint8_t> request, AsyncReply reply) = 0;

    /// Called once: when an exchange has failed or run out of time, or else when the pool is
    /// closed. It must not block, nor close the pool. The object is destroyed with the pool.
    virtual void close() noexcept {}

    /// What the messages are written in: TTLV by default. With JSON or XML, `exchange` is given
    /// that text, and the answer is read as it: the library translates. Asked once, by
    /// `AsyncPool::over`. From 1.4.0 on.
    [[nodiscard]] virtual Encoding encoding() const { return Encoding::Ttlv; }

    /// What TLS agreed on for the connection the messages travel on, for
    /// `AsyncPool::tls_details`, if this transport opened one. Asked each time that is while no
    /// request is under way, on its thread, and once by `AsyncPool::over`. None by default: not
    /// TLS, or not said.
    [[nodiscard]] virtual std::optional<TlsDetails> tls_details() const { return std::nullopt; }

    /// Told, before `exchange` of a call with a time limit of its own
    /// (`CallOptions::exchange_timeout`), what that exchange may take; negative is no limit. For a
    /// transport that passes it on: the pool ends the exchange by itself when the time is over. It
    /// runs on the pool's thread and must not block. By default nothing. From 1.5.0 on.
    virtual void limit_next_exchange(std::chrono::milliseconds timeout) {
        static_cast<void>(timeout);
    }

    /// How long an exchange may take if its call does not say. 0, the default: 120 seconds;
    /// negative: no limit. Asked once, by `AsyncPool::over`. From 1.6.0 on.
    [[nodiscard]] virtual std::chrono::milliseconds exchange_timeout() const {
        return std::chrono::milliseconds{0};
    }

    /// How long a request waits for the transport while another has it, as `ClientOptions::pool_wait`.
    /// None, the default: until 30 seconds pass without the end of any; negative: no limit; 0: it
    /// does not wait. Asked once, by `AsyncPool::over`. From 2.0.0 on.
    [[nodiscard]] virtual std::optional<std::chrono::milliseconds> pool_wait() const {
        return std::nullopt;
    }
};

} // namespace kmipkit
