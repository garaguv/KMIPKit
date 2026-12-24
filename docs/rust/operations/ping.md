# Ping (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

It does nothing else, and a server may leave it out of its log. It is
new in KMIP 2.1; in 2.0, *Query* or *Discover Versions* do as well.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.ping` |
| Request | `PingRequest` |
| Response | `PingResponse` |

<!-- /generated -->

## Basic example

This checks that the server answers.

```rust
client.ping().send()?;
println!("the server answers");
```

## Advanced example

A health check must end soon, and must tell a server that does not answer from
one that answers with an error. `timeout` limits this call alone; the client
keeps its own limit for the others.

```rust
use std::time::Duration;

let health = client.ping().timeout(Some(Duration::from_secs(2))).send();
match health {
    Ok(_) => println!("healthy"),
    Err(error) if error.is_server() => println!("it answers, with an error: {error}"),
    Err(error) if error.is_connection_failure() => println!("no answer: {error}"),
    Err(error) => println!("something else is wrong: {error}"),
}
```

*Ping* is not among the operations the client sends again after a lost
connection; `Retry::also([Operation::Ping])` adds it, and then each attempt has
the limit. Over a transport of the program's own the call fails before it is
sent, unless the transport implements `limit_next_exchange`.

<!-- generated: reference -->

## The request

No fields.

## The response

No fields.

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **It proves little**: that the server answers says nothing of what this client may do with a key.

## Related

[Query](query.md), [Discover Versions](discover-versions.md).

<!-- /generated -->
