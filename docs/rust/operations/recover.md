# Recover (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

Once the server answers, the object is at hand again and can be read and
used as before. It may take long if the archive is slow: a server may
answer later, to a request sent asynchronously.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.recover` |
| Request | `RecoverRequest` |
| Response | `RecoverResponse` |

<!-- /generated -->

## Basic example

This brings a key back from the archive and then reads it.

```rust
client.recover(&key).send()?;
let got = client.get(&key).send()?;
println!("{:?} {} is available", got.object_type, got.unique_identifier);
```

## Advanced example

An archive can be slow, for example when it is on tape. This lets the server
answer later, and asks with *Poll* every ten seconds until the key is back.

```rust
use std::time::Duration;

use kmipkit::Error;
use kmipkit::spec::AsynchronousIndicator;

let asked = client
    .recover(&key)
    .asynchronous(AsynchronousIndicator::Optional)
    .send();
match asked {
    Ok(_) => println!("recovered at once"),
    Err(Error::Pending(correlation_value)) => loop {
        std::thread::sleep(Duration::from_secs(10));
        match client.poll(correlation_value.clone()).send() {
            Err(Error::Pending(_)) => println!("still in the archive"),
            Err(error) => return Err(error.into()),
            Ok(_) => break,
        }
    },
    Err(error) => return Err(error.into()),
}
let got = client.get(&key).send()?;
println!("{} is available", got.unique_identifier);
```

If the server has no asynchronous operations, give this call a longer time
limit: `.timeout(Some(Duration::from_secs(600)))` before `send`
([Connecting](../connecting.md#timeouts-retries-and-reconnection)).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the object to recover. `None`, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the object. |

## What can go wrong

- **It takes longer than the client waits**: raise the limit of this exchange and the timeout of the connection, which bounds each read, or send it asynchronously and *Poll*.

## Related

[Archive](archive.md), [Get](get.md), [Poll](poll.md).

<!-- /generated -->
