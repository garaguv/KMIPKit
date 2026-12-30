# Set Endpoint Role (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

After it, the server sends requests on the same connection and the
client answers them, which lets a server reach a client that nobody can
connect to. The library sends it when a program asks to serve on its
connection, and goes on to answer: a program hardly ever sends it itself.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.set_endpoint_role` |
| Request | `SetEndpointRoleRequest` |
| Response | `SetEndpointRoleResponse` |

<!-- /generated -->

## Basic example

Swap roles and answer what the server sends, with `client.serve(handler)`. It
sends *Set Endpoint Role* itself:

```cpp
kmipkit::Handler handler{};
handler.on_notify = [](const kmipkit::NotifyRequest& note) {
    std::cout << "Notified for " << note.unique_identifier.text << '\n';
};

auto end = client.serve(handler);
(void)end;
```

## Advanced example

The request alone is for a program that then reads and answers the messages of
the server by itself. After it, nothing in `client` answers them, and
`client.serve` must not follow:

```cpp
kmipkit::SetEndpointRoleRequest req{};
req.endpoint_role = kmipkit::spec::EndpointRole::Server;
auto res = client.set_endpoint_role(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `endpoint_role` | `spec::EndpointRole` | **Required.** *Endpoint Role* the receiver should take. Values of `EndpointRole`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `endpoint_role` | `spec::EndpointRole` | *Endpoint Role* the receiver took. Values of `EndpointRole`. |

## What can go wrong

- **The connection has to stay open**: with one connection for each request there is nobody to ask.
- **Nothing else can be sent meanwhile**: until the roles are exchanged back, this end only answers.
- **Not every server has it**: of the servers tested, PQCToday KMIP 0.17.0 and keytend-kmip-server 0.10.0-rc.1 do; Eviden KMS (formerly Cosmian KMS) 5.30.0 and Utimaco ESKM 8.54.9 refuse it, and PyKMIP 0.11.0 cannot read it.

## Related

[Put](server/put.md), [Notify](server/notify.md), [Query](query.md).

<!-- /generated -->
