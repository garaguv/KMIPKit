# Destroy (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The server destroys the key, or makes it impossible to reach. What it
knows about the object (its name, its dates, its state) stays, as a
record that it existed.

Only an object that is not Active is destroyed: a new one, or one that
was deactivated or revoked before.

> [!WARNING]
> **It cannot be undone**: what only that key could decrypt is lost.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.destroy` |
| Request | `DestroyRequest` |
| Response | `DestroyResponse` |

<!-- /generated -->

## Basic example

This destroys a key that is already *Deactivated*. Its value cannot be
recovered, and data encrypted with it can no longer be read.

```rust
client.destroy(&key).send()?;
```

The server refuses to destroy an *Active* key.

## Advanced example

`retire` destroys a key whatever its state. It reads the *State*, takes the key
out of use if it is *Active*, and sends *Destroy*: up to three requests.

```rust
use kmipkit::Error;
use kmipkit::protocol::Enumerated;
use kmipkit::protocol::attributes::RevocationReason;
use kmipkit::spec::{ResultReason, RevocationReasonCode};

let reason = RevocationReason::new(RevocationReasonCode::CessationOfOperation)
    .message("customer 1042 left");
match client.retire(&key, reason).send() {
    Ok(destroyed) => println!("destroyed {}", destroyed.unique_identifier),
    // Another program destroyed it first, which is what this one wanted.
    Err(Error::Server {
        reason: Some(Enumerated::Known(
            ResultReason::ItemNotFound | ResultReason::ObjectDestroyed,
        )),
        ..
    }) => println!("{key} was already destroyed"),
    Err(error) => return Err(error.into()),
}
```

If one of the requests fails, the ones before it are not undone: call `retire`
again. More about it in [the life of a key](../keys.md#the-life-of-a-key).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the object to destroy. `None`, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the object. |

## What can go wrong

- **It is still Active**: revoke it first (*Revoke*, or *Deactivate* in 3.0).
- **A pair is two objects**: each key is destroyed with a request of its own.
- **The name may stay taken** by the record of the destroyed object.

## Related

[Revoke](revoke.md), [Deactivate](deactivate.md), [Obliterate](obliterate.md), [Archive](archive.md).

<!-- /generated -->
