#pragma once

#include <chrono>
#include <cstddef>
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
#include "kmipkit/generated/types.hpp"
#include "kmipkit/options.hpp"

struct kmip_incoming;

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
/// those it has when it starts: a change of the handler is for the next time. Written, as every
/// structure, with the names of its members: `Handler{.on_put = store}`; a MINOR may add one.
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

    /// Called for each request that has Message Extensions, what vendors add to it, with all of
    /// them, before any request of the message is performed: with the operation of the request, the
    /// extensions in their order and the version of KMIP of the message. Returns the Message
    /// Extensions to put in the response, if any. If it does not understand one that is critical,
    /// or any of them, it throws a `Refusal` with `ResultReason::UnknownMessageExtension`: they are
    /// ignored if none is critical, and the whole message is refused if one is, as KMIP asks. Any
    /// other `Refusal` refuses the whole message, of which nothing is performed. Without this
    /// function none is understood. From 1.5.0 on.
    std::function<std::vector<types::MessageExtension>(
        spec::Operation, const std::vector<types::MessageExtension>&, Version)>
        on_message_extensions{};

    /// Called when the server sends *Discover Versions*, to ask which versions of KMIP the client
    /// speaks, as `on_query`: `answer` arrives with those of the library that the server lists, or
    /// all if it lists none, and may have fewer. From 2.0.0 on.
    std::function<void(const DiscoverVersionsRequest&, Version, DiscoverVersionsResponse& answer)>
        on_discover_versions{};

    /// Called when the server sends *Set Endpoint Role*, to ask this program to take a role on the
    /// connection, as `on_query`. The `endpoint_role` of the request and of `answer` are of this end,
    /// not of the server: the end that is `EndpointRole::Client` sends the next request. A server
    /// that is done asks for `Client`, and `answer` has it: return, and the next request is yours
    /// (`ServeEnd::RolesRestored`). Throw a `Refusal`, or answer `Server`, and it is still the
    /// server's. From 2.0.0 on.
    std::function<void(const SetEndpointRoleRequest&, Version, SetEndpointRoleResponse& answer)>
        on_set_endpoint_role{};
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

    /// The encoding of the last request that was received, or that could not be read: the one its
    /// response goes in. Over HTTPS each request chooses it, and it is TTLV before the first;
    /// without HTTPS it is that of the listener's options. It answers in any thread, in a function
    /// of the handler too, until the connection is closed. From 1.5.0 on.
    [[nodiscard]] Encoding encoding() const;

    /// Serves incoming server-to-client requests until the peer disconnects or roles restore.
    /// With `ListenerOptions::hand_over_unreadable`, a request over HTTPS that cannot be read ends
    /// it with an `InvalidResponseError`, unanswered: the connection goes on, `reply` answers it,
    /// and this can be called again.
    /// Throws a `ConnectionError`, with `closed_here()`, if this program closes the connection
    /// (`close`), and a `TimeoutError` if a message takes longer than
    /// `ListenerOptions::message_timeout`.
    ServeEnd serve(const Handler& handler);

    /// Waits for the next request message of the server, for a program that answers them one by
    /// one instead of with `serve`: with `respond` and `reply`. In TTLV whatever the encoding of the
    /// connection; none if the server closed the connection. The times and the limits are those of
    /// the listener's options. After an exception the connection is of no more use, but for a
    /// request that cannot be read with `ListenerOptions::hand_over_unreadable`: `reply` answers
    /// that one. Over HTTPS, one whose head cannot be read, or that is too large, is answered `400
    /// Bad Request` or `413 Content Too Large` before this throws, of the kind `ErrorKind::Http`,
    /// and the next call gives none. From 1.5.0 on.
    [[nodiscard]] std::optional<std::vector<std::uint8_t>> receive();

    /// Sends the response to the request `receive` gave, in TTLV: it is written in the encoding of
    /// the connection. What `RespondResult::role` says is for the program to follow. From 1.5.0 on,
    /// as `receive`.
    void reply(std::span<const std::uint8_t> response);

    /// Closes the connection. A `serve` in another thread, whatever it waits for, throws a
    /// `ConnectionError` at once, or as soon as the handler's function it is in returns, and
    /// this waits for that. A function of the handler may call it for its own connection: it
    /// returns at once, and `serve` throws when that function has returned.
    void close();

private:
    friend class Incoming;
    friend class Listener;
    explicit Connection(std::shared_ptr<detail::ConnectionState> state) noexcept;

    std::shared_ptr<detail::ConnectionState> state_;
};

/// A server that connected to a `Listener`, before the TLS handshake (`Listener::incoming`). Any
/// thread may make the handshake, not only the one that accepted it. Destroying it closes the
/// connection, if its handshake was not made. From 1.4.0 on.
class Incoming {
public:
    /// The address of the server (host:port), or empty if it cannot be known. It answers also
    /// after the handshake.
    [[nodiscard]] const std::string& peer() const noexcept { return peer_; }

    /// The socket of the connection, for an option of it that the listener has no setting for
    /// (`setsockopt`): a file descriptor or, on Windows, a `SOCKET`. It stays the library's: do not
    /// close, read nor write it, and do not use it once this is closed or has made the handshake.
    /// -1 once it is. From 1.6.0 on.
    [[nodiscard]] std::int64_t socket() const noexcept;

    /// Reads the next `length` bytes of what comes before the TLS handshake: the header by which a
    /// balancer tells who connected (the PROXY protocol). It takes that many from the connection,
    /// and none beyond. Call it as many times as the header needs, and ask for no byte that is not
    /// of it: ONE BYTE TOO MANY AND THE HANDSHAKE FAILS. A length that comes in the header is of
    /// whoever sent it: put a bound on it first.
    ///
    /// The first of these reads starts the time of the handshake
    /// (`ListenerOptions::handshake_timeout`), which is for all of them and the handshake together:
    /// past it, this throws `TimeoutError`. If the other end closes the connection before, it throws
    /// `ConnectionError`. After either the connection is of no use. For one thread at a time. From
    /// 1.5.0 on.
    [[nodiscard]] std::vector<std::uint8_t> read_exactly(std::size_t length);

    /// Makes the TLS handshake, within `ListenerOptions::handshake_timeout`; the listener may be
    /// closed meanwhile. It can be made once, whether it fails or not: again, it throws
    /// `LibraryError`. Throws `TlsError` if the server is not accepted, or not in time.
    [[nodiscard]] Connection handshake();

    /// Closes the connection, if its handshake was not made; nothing otherwise.
    void close() noexcept { handle_.reset(); }

    /// Whether its handshake can still be made: not once it was made, or this was closed.
    [[nodiscard]] bool is_open() const noexcept { return static_cast<bool>(handle_); }

private:
    friend class Listener;
    struct Free {
        void operator()(::kmip_incoming* incoming) const noexcept;
    };
    explicit Incoming(::kmip_incoming* incoming);

    std::unique_ptr<::kmip_incoming, Free> handle_;
    std::string peer_;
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

    /// The whole address it listens at ("127.0.0.1:5697"), with the port the system chose if the
    /// options asked for port 0; empty if it was moved from. From 1.4.0 on.
    [[nodiscard]] std::string address() const;

    /// Waits for a server to connect and makes the TLS handshake with it. Throws `TimeoutError` if
    /// nobody connects in `ListenerOptions::accept_timeout`, `TlsError` if who connected is not
    /// accepted or does not finish its handshake in time, and `ListenerClosedError` once this is
    /// closed. After the first two THE LISTENER IS STILL USABLE: a loop that serves accepts again.
    /// Anybody who reaches the port can cause the second.
    ///
    /// The handshakes of several servers go on beside each other, and the first that ends is the
    /// one given: a server that connects and says nothing holds no other (from 1.6.0 on).
    [[nodiscard]] Connection accept() const;

    /// Waits for a server to connect, as `accept` does, and gives it before the TLS handshake:
    /// look at who connected (`Incoming::peer`) and make the handshake (`Incoming::handshake`)
    /// in a thread of the connection's own. From 1.4.0 on.
    [[nodiscard]] Incoming incoming() const;

    /// Interrupts any blocked `accept()` or `incoming()`, waits for it to return (it throws
    /// `ListenerClosedError`) and releases the port. Every `accept()` or `incoming()` after it
    /// throws the same. Closing twice does nothing. Throws `LibraryError` if this thread is accepting.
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

/// What `respond` may be told. From 1.5.0 on.
struct RespondOptions {
    /// The Time Stamp of the response, to the second. None: now.
    std::optional<std::chrono::system_clock::time_point> time_stamp{};
    /// The largest request read, in bytes. 0: 16 MiB. One over a limit is answered with an Invalid
    /// Message failure.
    std::size_t max_message_size{0};
    /// The deepest nesting read. 0: 64 levels.
    std::size_t max_depth{0};
    /// The most items read, counting each structure and each field. 0: 262,144, or one for each 64
    /// bytes of `max_message_size` if that is more. From 1.6.0 on.
    std::size_t max_message_items{0};
};

/// Answers one request message of a server (TTLV) with `handler`, for whoever carries the
/// messages on its own.
[[nodiscard]] RespondResult respond(
    const Handler& handler,
    std::span<const std::uint8_t> request_bytes,
    const RespondOptions& options = {});

/// The size in bytes, header included, of the TTLV message that starts with `header`, its first 8
/// bytes or more: for a `CustomTransport` that reads its messages from a stream. Throws if they do
/// not start a KMIP message, or if it is larger than `max_message_size` (0: 16 MiB). From 1.4.0
/// on.
[[nodiscard]] std::size_t message_length(
    std::span<const std::uint8_t> header, std::size_t max_message_size = 0);

} // namespace kmipkit
