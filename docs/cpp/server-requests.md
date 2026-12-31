# Answering the server

Part of the [C++ guide](../cpp.md). Complete example:
[`bindings/cpp/examples/listener.cpp`](../../bindings/cpp/examples/listener.cpp).

KMIP defines five server-to-client operations: *Put*, *Notify*, *Query*,
*Discover Versions*, and *Set Endpoint Role*. A C++ program populates a
`kmipkit::Handler` struct and either accepts incoming TLS/HTTPS connections
with `kmipkit::Listener` or swaps roles on an existing client connection with
`client.serve(handler)`.

## Configuring a `Handler`

Set the callback functions on `kmipkit::Handler`. Return normally to accept, or
throw `kmipkit::Refusal(reason, message)` to send a KMIP refusal back to the
server (`reason()` and `refusal_message()` read them back):

```cpp
kmipkit::Handler handler{};
handler.on_put = [](const kmipkit::PutRequest& req) {
    if (req.unique_identifier.empty()) {
        throw kmipkit::Refusal(
            kmipkit::spec::ResultReason::InvalidField,
            "unique_identifier is required");
    }
    // Store req.object under req.unique_identifier
};
handler.on_notify = [](const kmipkit::NotifyRequest& req) {
    // React to updated attributes on req.unique_identifier
    (void)req;
};
```

The library answers *Query*, *Discover Versions* and *Set Endpoint Role* by itself. `on_query`, if
set, receives that answer and changes what it wants of it. `on_message` is told
the KMIP version of each message before the other functions are called:

```cpp
handler.on_query = [](const kmipkit::QueryRequest&,
                      kmipkit::Version,
                      kmipkit::QueryResponse& answer) {
    answer.vendor_identification = "example-cpp-client";
};
handler.on_message = [](kmipkit::Version version) {
    std::cout << "KMIP " << kmipkit::version_name(version) << '\n';
};
```

What a function throws, other than a `Refusal`, refuses the request with
*General Failure* and a fixed message, `the client failed to handle the
request`: the text of the exception may say what only this side should know. It
goes to [the logs](diagnostics.md#the-librarys-logs) instead, if they are on: a
line at `LogLevel::Error`, with the target `kmipkit`, that says `a handler
failed; the request is refused` and the exception's `what()`, from 1.6.0 on with
a line break or another control character in it as an escape (`\n`). `on_message` has
nothing to refuse: what it throws is only logged.

Serving uses the functions the `Handler` has when it starts: a change of them is
for the next time.

A batch of the server stops at the first request that fails, as KMIP says,
unless it asks to continue (*Batch Error Continuation Option*); one that asks
to undo is refused whole (*Feature Not Supported*), because what a handler
did cannot be undone.

A server may put a *Message Extension*, what a vendor adds to KMIP, in a
request. Unless the program reads them, the library ignores them, or, if one
is marked critical, refuses the whole message with *Unknown Message
Extension*, as KMIP asks, and nothing of it is performed.

To read them (from 1.5.0 on), set `on_message_extensions` of the `Handler`. It
is called once for each request that has any, before any request of the message
is performed, with the operation, the vector of its extensions (each a
`types::MessageExtension`: *Vendor Identification*,
*Criticality Indicator* and *Vendor Extension*) and the KMIP version. It
returns the extensions to put in the response, or `{}` for none. If it does not
understand one that is critical, it throws `Refusal` with
`ResultReason::UnknownMessageExtension`, and the whole message is refused; the
same refusal when none is critical means that they are ignored. Any other
refusal refuses the whole message.

```cpp
handler.on_message_extensions =
    [&](kmipkit::spec::Operation,
        const std::vector<kmipkit::types::MessageExtension>& extensions,
        kmipkit::Version) -> std::vector<kmipkit::types::MessageExtension> {
    for (const auto& extension : extensions) {
        if (extension.vendor_identification == "acme") {
            std::cout << extension.vendor_extension.size() << " things from acme\n";
        } else if (extension.criticality_indicator == true) {
            throw kmipkit::Refusal(kmipkit::spec::ResultReason::UnknownMessageExtension);
        }
    }
    return {}; // no extension in the response
};
```

A program that carries the messages on its own calls
`kmipkit::respond(handler, request)`: it returns the `response` and the `role`
this side has after it (`Client` once the server gives the roles back). A third
argument, a `kmipkit::RespondOptions`, has `time_stamp`, the *Time Stamp* of the
response (none: now), and `max_message_size` and `max_depth`, the limits the
request is read with (0: 16 MiB and 64 levels). A request over them is answered
with *Invalid Message*.
The request may have 262,144 items, or one for each 64 bytes of
`max_message_size` if that is more. `max_message_items`, from 1.6.0 on, sets it. From 1.6.0 on the
answer has at most the bytes that the *Maximum Response Size* of
the request says, and at most `max_message_size`, or 64 KiB if that is more:
what does not fit is refused with *Response Too Large*.

On a connection of a listener, `receive()` and `reply(response)` do what `serve`
does, one message at a time: for a program that does something between two of
them. `receive()` returns none when the server closed the connection. The times
and the limits are those of the listener.

```cpp
void serve_by_hand(kmipkit::Connection& connection, const kmipkit::Handler& handler) {
    while (const auto request = connection.receive()) {
        connection.reply(kmipkit::respond(handler, *request).response);
    }
}
```

Over HTTPS each request chooses its encoding: `encoding()` says that of the
last one received, which its answer goes in, also in a function of the
handler. It is TTLV before the first.

A request over HTTPS whose JSON or XML cannot be read is answered `400 Bad
Request`, and the program does not hear of it. With
`ListenerOptions::hand_over_unreadable`, `receive()` throws an
`InvalidResponseError`, as it does without HTTPS, and the connection goes on:
answer with `reply`, and receive again. `serve` ends with that error,
unanswered; after `reply` it can be called again. The answer to give is that
of `respond` to what is not KMIP, *Invalid Message*.

A request whose HTTP head cannot be read is answered `400 Bad Request`, and
one over the largest size `413 Content Too Large`. Then `receive()` and
`serve` fail with the kind `ErrorKind::Http`, and the connection is over: the
next `receive()` gives none.

All of it is from 1.5.0 on.

*Application Namespace*, *Defaults Information*, *Protection Storage Masks* and
*Credential Information* are only in the answer of a server, as KMIP says. With one of
them in yours the server is told *General Failure*, from 2.0.0 on.

### Answering Discover Versions and Set Endpoint Role

From 2.0.0 on, `on_discover_versions` answers *Discover Versions* and `on_set_endpoint_role`
*Set Endpoint Role*, as `on_query` answers *Query*.

The first starts from the versions of the library that the server lists, or all if it
lists none, and may leave some out; with another, the server is told *General Failure*.

The second is asked to take a role, and the roles of the request and of the answer are
**of this program**, not of the server. The end that is the client sends the next
request. An example, while `client.serve` answers a server:

1. The server has no more to send, and asks this program to be the client
   (`EndpointRole::Client`).
2. If the answer is `EndpointRole::Client`, as the library's is, this program is the client
   again: `client.serve` ends with `ServeEnd::RolesRestored`, and the next request is this program's
   to send.
3. If the function refuses, or answers `EndpointRole::Server`, this program goes on as the
   server: `client.serve` does not end, and the next request is still the other end's.

A refusal leaves the role as it was, and what counts is the role at the end of the
message. If a server asks twice in one message, and this program takes the role of the
client in the first and refuses the second, it is the client.

This handler says only the newest version, and does not take the role back:

```cpp
handler.on_discover_versions = [](const kmipkit::DiscoverVersionsRequest&,
                                  kmipkit::Version,
                                  kmipkit::DiscoverVersionsResponse& answer) {
    if (answer.protocol_versions.size() > 1) {
        answer.protocol_versions.resize(1, answer.protocol_versions.front()); // the newest of them alone
    }
};
handler.on_set_endpoint_role = [](const kmipkit::SetEndpointRoleRequest&,
                                  kmipkit::Version,
                                  kmipkit::SetEndpointRoleResponse&) {
    throw kmipkit::Refusal(kmipkit::spec::ResultReason::PermissionDenied, "not now");
};
```

## Listening for server connections

`kmipkit::Listener::bind` opens a TLS/HTTPS listening socket. Call `accept()` to
receive a `kmipkit::Connection`, then `connection.serve(handler)`:

```cpp
kmipkit::ListenerOptions lopts{};
lopts.address = "127.0.0.1:0";
lopts.certificate_file = "/etc/kms/listener.pem";
lopts.key_file = "/etc/kms/listener.key";
lopts.ca_file = "/etc/kms/ca.pem";          // who signed the servers to accept
lopts.server_names = {"kms.example.com"};   // and which of its certificates they have

auto listener = kmipkit::Listener::bind(lopts);
std::cout << "Listening on port " << listener.port() << '\n';

auto conn = listener.accept();
auto end = conn.serve(handler);
```

`serve` returns how it ended, a `ServeEnd`: `Closed` (the server closed the
connection) or `RolesRestored` (it gave the roles back). Every field of
`ListenerOptions`, with its default, is in
[the settings](settings.md#listeneroptions).

`accept()` waits `lopts.accept_timeout` for a server to connect, 5 minutes
unless set (negative: for ever), and then throws `kmipkit::TimeoutError`. With zero
it does not wait: it takes a server that has already connected, or throws
`TimeoutError` at once. A server that is not accepted, or does not finish its
handshake in time, is a `kmipkit::TlsError`, which anybody who reaches the port can
cause. **After either the listener is still usable**: a loop that serves calls
`accept()` again, and ends with `kmipkit::ListenerClosedError`. What fails in
`serve()` is that connection, not the listener:

```cpp
void serve_until_closed(const kmipkit::Listener& from, const kmipkit::Handler& with) {
    for (;;) {
        try {
            auto connection = from.accept();
            try {
                (void)connection.serve(with);
            } catch (const kmipkit::Error& error) {
                std::cerr << "a connection failed: " << error.what() << '\n';
            }
        } catch (const kmipkit::TimeoutError&) {
            // Nobody connected in 5 minutes: accept again.
        } catch (const kmipkit::TlsError& error) {
            std::cerr << "not accepted: " << error.what() << '\n'; // the listener goes on
        } catch (const kmipkit::ListenerClosedError&) {
            return; // another thread closed it: the end
        }
    }
}
```

### What the listener accepts

A listener is a TLS server. It must be given a certificate to present and
the authority that signed the certificates of the servers it accepts;
without either, `bind` throws a `kmipkit::ConfigurationError`. Whoever has no
certificate of that authority does not get in: what arrives here is key material to
trust.

> [!WARNING]
> **Every certificate of that authority gets in**, not only the one of the KMS. If the
> authority also signs the certificates of the clients of the KMS, each of them can push
> keys to this program. Say which servers are expected with `server_names` (from
> 1.6.0 on), or give an authority that signs nothing else.

```cpp
void only_the_kms(kmipkit::ListenerOptions& options) {
    options.ca_file = "kms-ca.pem";
    options.server_names = {"kms-1.example.com", "kms-2.example.com"};
    options.crl_file = "kms-ca.crl";
}
```

`server_names` takes host names and IP addresses, and a certificate for any of them is
enough. They are looked for as a client looks for the name of its server: in the
*Subject Alternative Name* of the certificate or, with `allow_common_name`, in its *Common Name*
if it has no host name there.

`crl_file`, or `crl_pem` in memory, has the revocation lists of the authorities
of the chain, as [for a client](../tls-recipes.md#revoked-certificates): whose
certificate is in one does not get in. The file is read again for each connection.
Replace it before its *Next Update*: **with a list that has ended, or a file that
cannot be used, nobody gets in**. Without them nothing looks at whether a
certificate was revoked. From 1.6.0 on.

At most 64 servers may be in their TLS handshake at once (`max_handshakes`), and
16 from one address (`max_handshakes_per_address`): who connects past that is
closed, and the listener goes on. Behind a balancer or a NAT, where every server comes from the same
address, raise the second. Many addresses can still take them all: keep the port
behind a firewall where others than the servers can reach it. From 1.6.0 on.

### Who connected, and how long it may take

`listener.address()` is the whole address it listens at (`"127.0.0.1:5697"`, from
1.4.0 on). `conn.peer()` is the address of the server that connected, as text, and
`conn.peer_certificate()` its certificate in DER (empty if it gave none). From
1.3.0 on both answer in any thread, inside a function of the handler too, and once
the connection is closed.

`accept()` makes the TLS handshake too. The handshakes of several servers go on
beside each other: one that connects and says nothing holds no other.
`lopts.handshake_timeout` is how long the whole handshake may take, however its
reads and writes are spread: past it, the handshake fails and the connection is
closed, so that whoever sends a byte now and then cannot hold it. Unset, it is
`lopts.timeout`, and 30 seconds at most; negative, there is no bound beyond `timeout`
for each read and write, and `accept()` makes one handshake after another: a server
that says nothing holds the rest; zero is refused.

From 1.5.1 on, every connection makes a whole handshake: the listener keeps no
TLS session and gives no ticket for one. Unless it accepts anyone
(`insecure_accept_anyone`), the certificate, its dates and its authority are
looked at each time. This is in the C library: the `kmipkit_c` the program
runs with has to be 1.5.1 or newer. An older one of the same ABI loads too, and
does not do it.

From 1.4.0 on `listener.incoming()` only waits for a server to connect, and
gives an `Incoming`, for a program that looks at who connected first: its `peer()`
is the address of the server, and its `handshake()`, in a thread of its own, gives
the `Connection`. It fails as `accept()` does, but for the handshake.
Destroying an `Incoming` whose handshake was not made closes its connection,
and so does its `close()`; `is_open()` says whether the handshake can still be made:

```cpp
std::thread serving([&, incoming = listener.incoming()]() mutable {
    try {
        auto apart = incoming.handshake();
        (void)apart.serve(handler);
    } catch (const kmipkit::Error& error) {
        std::cerr << incoming.peer() << ": " << error.what() << '\n';
    }
});
// ...accept the next ones meanwhile...
serving.join();
```

`lopts.message_timeout` does the same for each whole message after it, received
or sent: unless set, 120 seconds, or `lopts.timeout` if that is longer, and no
limit if that is off. Past it `serve()` throws `kmipkit::TimeoutError` and the
connection is closed. The wait for the next message is not in it: that is
`lopts.timeout`.

`incoming.socket()`, from 1.6.0 on, is the number of its socket (a file
descriptor or, on Windows, a `SOCKET`), for `setsockopt` of what the listener
has no setting for. The socket stays the library's: do not close it, read from it or write to it,
nor use it after the handshake.

### Behind a balancer

A balancer that passes the TLS on can say who connected, in a header that it
sends before the TLS handshake (the PROXY protocol). The library does not read
that header. From 1.5.0 on, `incoming.read_exactly(length)` gives the program the next bytes of the
connection, as many as it asks for and none beyond.

**Ask for no byte that is not of the header: one too many, and the handshake
fails.** Version 2 of the protocol takes two reads. The first is of 16 bytes:
12 that are always the same, 2 that say what follows, and the length of the rest
in the last 2. The second is of the rest. That length comes from outside, so the
program puts a bound on it before it asks for that many:

```cpp
#include <algorithm>
#include <optional>
#include <string_view>

using namespace std::string_view_literals;

/// The next server, or nothing if it did not come through the balancer.
std::optional<kmipkit::Connection> balanced(const kmipkit::Listener& from) {
    auto came = from.incoming();
    const auto start = came.read_exactly(16);
    const std::size_t length = start[14] * 256U + start[15];
    if (!std::ranges::equal("\r\n\r\n\0\r\nQUIT\n"sv, std::span(start).first(12)) ||
        length > 512) {
        return std::nullopt;
    }
    const auto rest = came.read_exactly(length); // the addresses are here
    return came.handshake();
}
```

The first of these reads starts the time of the handshake (`lopts.handshake_timeout`),
which is for all of them and the handshake together. Past it, the read fails
with `kmipkit::TimeoutError`; if the other end closes the connection before, with
`kmipkit::ConnectionError`. After either the connection is of no use: let it go.

Believe that header only if nobody but the balancer can reach the port: whoever
can reach it writes there the address they want.

## Answering on the client's connection

When a KMIP server expects to initiate operations on an already-open client
connection, call `client.serve(handler)`: it sends *Set Endpoint Role*
(`Server`) itself, so do not send it before, and answers the server's requests
until the server returns the role or closes the connection. It needs a persistent
connection straight over TLS: over HTTPS, or with a connection per request, it
fails before anything is sent. Waiting for each request is subject to the client's
timeout (30 seconds): connect with a negative `timeout` to wait for as long as it
takes.

## Stopping

Call `listener.close()` from another thread to interrupt a blocked `accept()` or
`incoming()` (which throws `kmipkit::ListenerClosedError`) and release the listening socket;
`listener.is_open()` is false from then on.
The connections already accepted go on. `connection.close()`, from another
thread, ends a `serve()` in progress: it throws `kmipkit::ConnectionError` at
once, or when the handler's function it is in returns, and `close()` waits for
that. A handler's function may call it for its own connection: it returns at
once, and `serve()` throws when that function has returned. `closed_here()` of
the error is true in both cases: the program closed the connection, it was not
lost.
