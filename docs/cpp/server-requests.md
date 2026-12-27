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

The library answers *Query* and *Discover Versions* by itself. `on_query`, if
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
failed; the request is refused` and the exception's `what()`. `on_message` has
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

To read them (from 1.4.0 on), set `on_message_extension` of the `Handler`. It
is called for each extension, before any request of the message is performed,
with the operation of its request, the extension (a
`types::MessageExtension`: *Vendor Identification*,
*Criticality Indicator* and *Vendor Extension*) and the KMIP version. If it
understands it, it returns the extension to put in the response, or
`std::nullopt`. If not, it throws `Refusal` with
`ResultReason::UnknownMessageExtension`: that extension is ignored, or the
message refused if it is critical. Any other refusal refuses the whole
message.

```cpp
handler.on_message_extension =
    [&](kmipkit::spec::Operation, const kmipkit::types::MessageExtension& extension,
        kmipkit::Version) -> std::optional<kmipkit::types::MessageExtension> {
    if (extension.vendor_identification != "acme") {
        throw kmipkit::Refusal(kmipkit::spec::ResultReason::UnknownMessageExtension);
    }
    std::cout << extension.vendor_extension.size() << " things from acme\n";
    return std::nullopt; // no extension in the response
};
```

A program that carries the messages on its own calls
`kmipkit::respond(handler, request)`: it returns the `response` and the `role`
this side has after it (`Client` once the server gives the roles back).

## Listening for server connections

`kmipkit::Listener::bind` opens a TLS/HTTPS listening socket. Call `accept()` to
receive a `kmipkit::Connection`, then `connection.serve(handler)`:

```cpp
kmipkit::ListenerOptions lopts{};
lopts.address = "127.0.0.1:0";
lopts.certificate_file = "/etc/kms/listener.pem";
lopts.key_file = "/etc/kms/listener.key";
lopts.ca_file = "/etc/kms/ca.pem";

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
unless set (negative: for ever), and then throws `kmipkit::TimeoutError`. The
listener is still usable: a loop that serves calls `accept()` again.

`listener.address()` is the whole address it listens at (`"127.0.0.1:5697"`, from
1.4.0 on). `conn.peer()` is the address of the server that connected, as text, and
`conn.peer_certificate()` its certificate in DER (empty if it gave none). From
1.3.0 on both answer in any thread, inside a function of the handler too, and once
the connection is closed.

`accept()` makes the TLS handshake too, so a server that connects holds it.
`lopts.handshake_timeout` is how long the whole handshake may take, however its
reads and writes are spread: past it, the handshake fails and the connection is
closed, so that whoever sends a byte now and then cannot hold it. Unset, it is
`lopts.timeout`; negative, there is no bound beyond `timeout` for each read and
write; zero is refused.

From 1.4.0 on `listener.incoming()` only waits for a server to connect, and
gives an `Incoming`: its `peer()` is the address of the server, and its
`handshake()`, in a thread of its own, gives the `Connection`, so that a slow
server holds no other. It fails as `accept()` does, but for the handshake.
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
that. With a `kmipkit_c` older than 1.2.0, or linked statically, it waits for the
server to close the connection, or for `timeout`.
