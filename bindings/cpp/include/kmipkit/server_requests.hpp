#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include "kmipkit/enums.hpp"
#include "kmipkit/generated/operations.hpp"
#include "kmipkit/options.hpp"

namespace kmipkit {

namespace detail {
struct ConnectionState;
struct ListenerState;
} // namespace detail

/// Exception thrown from a `Handler` callback to refuse a server-to-client request
/// with a specific KMIP `ResultReason` and optional message sent back to the server.
///
/// Any other exception thrown by a handler is redacted to a generic message so internal
/// details are never leaked over the wire.
class Refusal : public std::runtime_error {
public:
    explicit Refusal(spec::ResultReason reason, std::string message = {})
        : std::runtime_error(message.empty() ? spec::to_string(reason) : message),
          reason_(reason),
          message_(std::move(message)) {}

    [[nodiscard]] spec::ResultReason reason() const noexcept { return reason_; }
    [[nodiscard]] const std::string& refusal_message() const noexcept { return message_; }

private:
    spec::ResultReason reason_;
    std::string message_;
};

/// Callbacks handling server-to-client KMIP operations (`Put`, `Notify`, `Query`). Serving uses
/// those it has when it starts: a change of the handler is for the next time.
struct Handler {
    /// Called when the server pushes an object with `Put`. Throw `Refusal` to reject.
    std::function<void(const PutRequest&)> on_put{};

    /// Called when the server sends a `Notify` event. Throw `Refusal` to reject.
    std::function<void(const NotifyRequest&)> on_notify{};

    /// Called when the server queries this client's capabilities, with the version of KMIP of
    /// the message and the library's answer, for the function to change what it wants of it.
    /// Throw `Refusal` to reject. Without this function the library's answer is sent.
    std::function<void(const QueryRequest&, Version, QueryResponse& answer)> on_query{};

    /// Told the version of KMIP of each message of the server, before the functions above are
    /// called for its requests.
    std::function<void(Version)> on_message{};
};

/// An accepted TLS/HTTPS connection from a KMIP server sending requests to the client.
class Connection {
public:
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;
    Connection(Connection&& other) noexcept;
    Connection& operator=(Connection&& other) noexcept;
    ~Connection() noexcept;

    /// Whether it is open: not closed, nor moved from. From 1.3.0 on.
    [[nodiscard]] bool is_open() const noexcept;

    /// Returns the remote peer address (host:port). It and `peer_certificate` answer in any
    /// thread, in a function of the handler too, and also once the connection is closed.
    [[nodiscard]] std::string peer() const;

    /// Returns the DER-encoded peer certificate, or empty if none was presented.
    [[nodiscard]] std::vector<std::uint8_t> peer_certificate() const;

    /// Serves incoming server-to-client requests until the peer disconnects or roles restore.
    /// Throws a `ConnectionError` if another thread closes the connection (`close`), and a
    /// `TimeoutError` if a message takes longer than `ListenerOptions::message_timeout`.
    ServeEnd serve(const Handler& handler);

    /// Closes the connection. A `serve` in another thread, whatever it waits for, throws a
    /// `ConnectionError` at once, or as soon as the handler's function it is in returns, and
    /// this waits for that. With a kmipkit_c older than 1.2.0, or linked statically, it waits
    /// until the server closes the connection or `ListenerOptions::timeout` passes. Throws
    /// `LibraryError` if this thread is serving with it (from a function of its handler).
    void close();

private:
    friend class Listener;
    explicit Connection(std::shared_ptr<detail::ConnectionState> state) noexcept;

    std::shared_ptr<detail::ConnectionState> state_;
};

/// Listening TLS/HTTPS socket accepting server-initiated KMIP connections.
class Listener {
public:
    Listener(const Listener&) = delete;
    Listener& operator=(const Listener&) = delete;
    Listener(Listener&& other) noexcept;
    Listener& operator=(Listener&& other) noexcept;
    ~Listener() noexcept;

    /// Binds a listener according to `options`.
    [[nodiscard]] static Listener bind(const ListenerOptions& options);

    /// Whether it is open: not closed, being closed, nor moved from. From 1.3.0 on.
    [[nodiscard]] bool is_open() const noexcept;

    /// Returns the local TCP port bound by this listener.
    [[nodiscard]] std::uint16_t port() const noexcept;

    /// Accepts the next incoming connection (or throws `TimeoutError` / `ListenerClosedError`).
    [[nodiscard]] Connection accept() const;

    /// Interrupts any blocked `accept()`, waits for it to return (it throws
    /// `ListenerClosedError`) and releases the port. Every `accept()` after it throws the
    /// same. Closing twice does nothing. Throws `LibraryError` if this thread is accepting.
    void close();

private:
    explicit Listener(std::shared_ptr<detail::ListenerState> state) noexcept;

    std::shared_ptr<detail::ListenerState> state_;
};

/// The answer to one request message of a server.
struct RespondResult {
    /// The response message, in TTLV.
    std::vector<std::uint8_t> response{};
    /// The role this side has after it: `Server`, which answers, until the server gives the
    /// roles back with *Set Endpoint Role*.
    spec::EndpointRole role{spec::EndpointRole::Server};
};

/// Answers one request message of a server (TTLV) with `handler`, for whoever carries the
/// messages on its own.
[[nodiscard]] RespondResult respond(
    const Handler& handler, std::span<const std::uint8_t> request_bytes);

} // namespace kmipkit
