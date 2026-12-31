# Set Endpoint Role, sent by the server (C++)

<!-- generated: about -->

Part of the [C++ guide](../../../cpp.md): [every operation](../../operations.md).

On a connection where the roles were exchanged, the server ends its turn
with this operation. The library answers it, stops serving and tells the
program, which can send requests again. From 2.0.0 on a handler can refuse,
and then the role is the one it was: if this is the only request of the
message, the library goes on serving.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `SetEndpointRoleRequest` |
| Response | `SetEndpointRoleResponse` |

<!-- /generated -->

## Basic example

When the server asks this program to be the client again (*Set Endpoint Role* with `Client`) and the answer is that it is, as the library's is, `serve()` ends and returns `ServeEnd::RolesRestored`. If it is the only request of the message, a handler that refuses, or answers `Server`, goes on serving ([how](../../server-requests.md#answering-discover-versions-and-set-endpoint-role)):

```cpp
kmipkit::Handler handler{};
handler.on_notify = [](const kmipkit::NotifyRequest& req) {
    std::cout << "Received notify for " << req.unique_identifier.text << '\n';
};

auto end = client.serve(handler);
if (end == kmipkit::ServeEnd::RolesRestored) {
    std::cout << "Server returned client role\n";
}
```

## Advanced example

A program that must always be ready for the server handles both endings. If the
server gave the role back, it does its own work and serves again on the same
connection. If the connection was closed or failed, it connects again after a
pause.

```cpp
opts.timeout = std::chrono::milliseconds(-1); // wait for a request as long as it takes
opts.exchange_timeout = std::chrono::milliseconds(-1);
for (;;) {
    try {
        auto connected = kmipkit::Client::connect(opts);
        while (connected.serve(handler) == kmipkit::ServeEnd::RolesRestored) {
            connected.ping(kmipkit::PingRequest{}); // this end is the client: its own work
        }
        std::cout << "the server closed the connection\n";
    } catch (const kmipkit::Error& error) {
        std::cerr << "the connection failed: " << error.message() << '\n';
    }
    std::this_thread::sleep_for(std::chrono::seconds(10));
}
```

With no `timeout`, a server that disappears without closing the connection is not
noticed. Give a limit that is longer than the silences you expect, if that
matters: `serve` then throws `TimeoutError`.

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `endpoint_role` | `spec::EndpointRole` | **Required.** *Endpoint Role* the receiver should take. Values of `EndpointRole`. |

## What the client answers

| Field | Type | What it is |
|---|---|---|
| `endpoint_role` | `spec::EndpointRole` | *Endpoint Role* the receiver took. Values of `EndpointRole`. |

## What can go wrong

- **The server closes the connection instead**: the program is told that too, and it is another ending. Connect again.
- **On a connection the server opened** there is no role to give back: the client only answers there.

## Related

[Put](../server/put.md), [Notify](../server/notify.md).

<!-- /generated -->
