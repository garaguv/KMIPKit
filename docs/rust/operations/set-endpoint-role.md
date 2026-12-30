# Set Endpoint Role (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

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

The usual way is `serve`: it sends this operation and then answers the requests
of the server with your handler ([Answering the
server](../server-requests.md)).

```rust
use kmipkit::s2c::End;

match client.serve(&mut handler)? {
    End::RolesRestored => println!("the client can send requests again"),
    End::Closed => println!("the server closed the connection"),
    _ => {}
}
```

## Advanced example

This uses a client of its own for the server's requests, which waits for them
with no time limit, and asks first whether the server has the operation. After
each turn it does its own work, if the server gave the role back.

```rust
use kmipkit::Client;
use kmipkit::s2c::End;
use kmipkit::spec::{Operation, QueryFunction};

let mut receiver = Client::builder(host)
    .tls(tls)
    .timeout(None)             // wait for a request as long as it takes
    .exchange_timeout(None)
    .connect()?;

let operations = receiver.query([QueryFunction::QueryOperations]).send()?.operations;
if !operations.contains(&Operation::SetEndpointRole.into()) {
    return Err("this server does not exchange the roles".into());
}

loop {
    match receiver.serve(&mut handler)? {
        // This end is the client again, on the same connection.
        End::RolesRestored => {
            let found = receiver.locate().name("backups").send()?;
            println!("{} keys after this turn", found.unique_identifiers.len());
        }
        End::Closed => {
            println!("the server closed the connection");
            break;
        }
        _ => break,
    }
}
```

`client.set_endpoint_role(EndpointRole::Server)` sends only the request. After
it the connection waits for requests from the server, and `Client` has no call
to answer them: use `serve`.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `endpoint_role` | `Enumerated<EndpointRole>` | **Required.** *Endpoint Role* the receiver should take. |

## The response

| Field | Type | What it is |
|---|---|---|
| `endpoint_role` | `Enumerated<EndpointRole>` | *Endpoint Role* the receiver took. |

## What can go wrong

- **The connection has to stay open**: with one connection for each request there is nobody to ask.
- **Nothing else can be sent meanwhile**: until the roles are exchanged back, this end only answers.
- **Not every server has it**: of the servers tested, PQCToday KMIP 0.17.0 and keytend-kmip-server 0.10.0-rc.1 do; Eviden KMS (formerly Cosmian KMS) 5.30.0 and Utimaco ESKM 8.54.9 refuse it, and PyKMIP 0.11.0 cannot read it.

## Related

[Put](server/put.md), [Notify](server/notify.md), [Query](query.md).

<!-- /generated -->
