# Obliterate (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

Where *Destroy* leaves the attributes as a record, this removes them
too: the server then answers *Object Not Found* to that identifier, and
another object may use it. It is new in KMIP 3.0.

> [!WARNING]
> **It cannot be undone, and leaves no record** of the object: what only that
> key could decrypt is lost.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.obliterate` |
| Request | `ObliterateRequest` |
| Response | `ObliterateResponse` |

<!-- /generated -->

## Basic example

This removes an object from the server with its attributes. Nothing remains to
be found.

```rust
client.obliterate(&key).send()?;
```

## Advanced example

This destroys a key, removes what the server still has of it, and checks that
it is not there any more. Use it when a rule says that even the name and the
dates of a key must go.

```rust
use kmipkit::Error;
use kmipkit::protocol::Enumerated;
use kmipkit::spec::ResultReason;

client.destroy(&key).send()?;
client.obliterate(&key).send()?;

match client.get_attributes(&key).send() {
    Err(Error::Server {
        reason: Some(Enumerated::Known(
            ResultReason::ObjectNotFound | ResultReason::ItemNotFound,
        )),
        ..
    }) => println!("{key} is gone"),
    Ok(_) => return Err(format!("{key} is still on the server").into()),
    Err(error) => return Err(error.into()),
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | **Required.** *Unique Identifier* of the object to obliterate. |

## The response

No fields.

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The server refuses**: KMIP asks for a special permission, and Utimaco ESKM 8.54.9 denies the operation.

## Related

[Destroy](destroy.md), [Deactivate](deactivate.md).

<!-- /generated -->
