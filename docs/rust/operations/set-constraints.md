# Set Constraints (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

From then on the server refuses what does not keep to them: a key of a
length that is not allowed, for example. The request has all of them,
not only the ones that change; without any, there are no constraints.
It is new in KMIP 2.1.

> [!WARNING]
> **It is for the whole server**, not for this client, and it replaces them all:
> those not in the request are gone. Read the current ones first with
> *Get Constraints*.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.set_constraints` |
| Request | `SetConstraintsRequest` |
| Response | `SetConstraintsResponse` |

<!-- /generated -->

## Basic example

This demands 256 bits for AES keys.

```rust
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::operations::{Constraint, Constraints, ObjectTypes};
use kmipkit::spec::{CryptographicAlgorithm, ObjectType};

let aes_256 = Constraint::default().with(|made| {
    made.object_types = Some(ObjectTypes::default().with(|made| made.object_types = vec![ObjectType::SymmetricKey.into()]));
    made.attributes = Some(vec![
        Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
        Attribute::CryptographicLength(256),
    ]);
});
client.set_constraints(Some(Constraints::default().with(|made| made.constraints = vec![aes_256]))).send()?;
```

This replaces all the constraints that the server had. It is for an
administrator: it changes what every client can create.

## Advanced example

To change one constraint and keep the others, read them all, change the one,
and write them all back. Here RSA private keys go to 3072 bits.

```rust
use kmipkit::protocol::attributes::Attribute;
use kmipkit::spec::CryptographicAlgorithm;

let before = client.get_constraints().send()?.constraints.unwrap_or_default();
let mut after = before.clone();
for constraint in &mut after.constraints {
    let Some(attributes) = &mut constraint.attributes else { continue };
    let rsa = Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Rsa.into());
    if !attributes.contains(&rsa) {
        continue;
    }
    for attribute in attributes {
        if let Attribute::CryptographicLength(bits) = attribute {
            *bits = 3072;
        }
    }
}
if after == before {
    println!("nothing to change");
} else {
    client.set_constraints(Some(after)).send()?;
}

let remove_all = std::env::args().any(|argument| argument == "--remove-all");
if remove_all {
    client.set_constraints(None).send()?;
}
```

If another administrator writes between the read and the write, that change is
lost: KMIP has no lock for it.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `constraints` | `Option<Constraints>` | *Constraints* to apply from now on. |

## The response

No fields.

## What can go wrong

- **The server refuses**: expect to need an administrator's permission.
- **The connection is in 2.0**: the library refuses it before sending anything.

## Related

[Get Constraints](get-constraints.md), [Set Defaults](set-defaults.md).

<!-- /generated -->
