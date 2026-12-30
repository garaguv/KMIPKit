# Set Endpoint Role, sent by the server (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../../rust.md): [every operation](../../operations.md).

On a connection where the roles were exchanged, the server ends its turn
with this operation. The library answers it, stops serving and tells the
program, which can send requests again. From 1.7.0 on a handler can refuse,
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

`serve` returns when the server asks this program to be the client again and the answer
is that it is, as the library's is. The same client then sends requests again, on the
same connection. If it is the only request of the message, a handler that refuses, or
answers `EndpointRole::Server`, goes on serving ([how](../../server-requests.md#answering-discover-versions-and-set-endpoint-role)).

```rust
use kmipkit::s2c::End;

if client.serve(&mut handler)? == End::RolesRestored {
    let found = client.locate().name("backups").send()?;
    println!("{} keys", found.unique_identifiers.len());
}
```

## Advanced example

A program that must always be ready for the server handles both endings. If the
server gave the role back, it serves again on the same connection. If the
connection was closed or failed, it connects again after a pause.

```rust
use std::time::Duration;

use kmipkit::Client;
use kmipkit::s2c::End;

let builder = Client::builder(host)
    .tls(tls)
    .timeout(None)             // wait for a request as long as it takes
    .exchange_timeout(None);
loop {
    let mut client = match builder.clone().connect() {
        Ok(client) => client,
        Err(error) => {
            eprintln!("not connected: {error}");
            std::thread::sleep(Duration::from_secs(10));
            continue;
        }
    };
    loop {
        match client.serve(&mut handler) {
            // This end is the client: do its own work, then serve again.
            Ok(End::RolesRestored) => {
                if let Err(error) = client.discover_versions().send() {
                    eprintln!("the connection failed: {error}");
                    break;
                }
            }
            Ok(_) => {
                println!("the server closed the connection");
                break;
            }
            Err(error) => {
                eprintln!("the connection failed: {error}");
                break;
            }
        }
    }
    std::thread::sleep(Duration::from_secs(10));
}
```

With `.timeout(None)`, a server that disappears without closing the connection
is not noticed. Give a limit that is longer than the silences you expect, if
that matters: `serve` then returns the error.

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `endpoint_role` | `Enumerated<EndpointRole>` | **Required.** *Endpoint Role* the receiver should take. |

## What the client answers

| Field | Type | What it is |
|---|---|---|
| `endpoint_role` | `Enumerated<EndpointRole>` | *Endpoint Role* the receiver took. |

## What can go wrong

- **The server closes the connection instead**: the program is told that too, and it is another ending. Connect again.
- **On a connection the server opened** there is no role to give back: the client only answers there.

## Related

[Put](../server/put.md), [Notify](../server/notify.md).

<!-- /generated -->
