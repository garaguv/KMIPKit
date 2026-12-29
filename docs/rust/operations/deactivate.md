# Deactivate (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

Makes the object Deactivated, with its *Deactivation Date* now. It may
have a *Deactivation Reason*. It is new in KMIP 3.0: in 2.0 and 2.1 the
same is done with *Revoke* and a reason that is not a compromise.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.deactivate` |
| Request | `DeactivateRequest` |
| Response | `DeactivateResponse` |

<!-- /generated -->

## Basic example

A deactivated key no longer protects data, and can still decrypt or verify what
it protected before, if the server allows it.

```rust
client.deactivate(&key).send()?;
```

## Advanced example

This says why the key is deactivated, which an audit can read later, and then
checks the *State* of the key.

```rust
use kmipkit::protocol::attributes::{Attribute, DeactivationReason};
use kmipkit::spec::{DeactivationReasonCode, State, Tag};

client
    .deactivate(&key)
    .with(|request| {
        request.deactivation_reason = Some(DeactivationReason {
            code: DeactivationReasonCode::Unspecified.into(),
            message: Some("replaced by the key of 2027".into()),
        });
    })
    .send()?;

let attributes = client.get_attributes(&key).attribute(Tag::State).send()?.attributes;
match attributes.first() {
    Some(Attribute::State(state)) if *state == State::Deactivated => {
        println!("{key} no longer protects data");
    }
    other => println!("unexpected state: {other:?}"),
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | **Required.** *Unique Identifier* of the object to deactivate. |
| `deactivation_reason` | `Option<DeactivationReason>` | *Deactivation Reason*. |
| `deactivation_date` | `Option<i64>` | *Deactivation Date*: when the deactivation happened, in seconds since the Unix epoch. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything. Use *Revoke*.
- **There is no way back**: a deactivated object is not activated again.

## Related

[Revoke](revoke.md), [Destroy](destroy.md), [Activate](activate.md).

<!-- /generated -->
