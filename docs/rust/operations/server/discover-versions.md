# Discover Versions, sent by the server (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../../rust.md): [every operation](../../operations.md).

The library answers by itself with 3.0, 2.1 and 2.0, or with those of
the server's list that it has. There is nothing to write in the program,
unless it wants to say fewer: from 2.0.0 on a handler can answer.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `DiscoverVersionsRequest` |
| Response | `DiscoverVersionsResponse` |

<!-- /generated -->

## Basic example

There is nothing to write. While the client serves, the library answers this
operation, unless the handler has
[`on_discover_versions`](../../server-requests.md#answering-discover-versions-and-set-endpoint-role).

```rust
client.serve(&mut handler)?;    // answers Discover Versions by itself
```

## Advanced example

A handler can learn in which version of KMIP the server writes each message:
the library calls `on_message` before the requests of the message. Use it to
write the version in a log, or to read vendor data that depends on it.

```rust
use kmipkit::Version;
use kmipkit::protocol::operations::{NotifyRequest, PutRequest};
use kmipkit::s2c::{Handler, Refusal};

#[derive(Default)]
struct Receiver {
    version: Option<Version>,
}

impl Handler for Receiver {
    fn on_message(&mut self, version: Version) {
        if self.version != Some(version) {
            println!("the server writes KMIP {version}");
            self.version = Some(version);
        }
    }

    fn on_put(&mut self, put: PutRequest) -> Result<(), Refusal> {
        println!("received {}", put.unique_identifier);
        Ok(())
    }

    fn on_notify(&mut self, notification: NotifyRequest) -> Result<(), Refusal> {
        println!("changed {}", notification.unique_identifier);
        Ok(())
    }
}

client.serve(&mut Receiver::default())?;
```

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `protocol_versions` | `Vec<ProtocolVersion>` | *Protocol Version*: the versions the sender supports, the preferred one first. If empty, the receiver answers with all of its own. |

## What the client answers

| Field | Type | What it is |
|---|---|---|
| `protocol_versions` | `Vec<ProtocolVersion>` | *Protocol Version*: the versions the receiver supports among those asked for, its preferred one first. |

## What can go wrong

- **No version in common**: the answer is an empty list, and the server has nothing to go on with.
- **A handler that answers another version**, which the library does not speak or the server did not list: the server is told *General Failure*.

## Related

[Query](../query.md), [Put](../server/put.md).

<!-- /generated -->
