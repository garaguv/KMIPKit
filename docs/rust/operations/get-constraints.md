# Get Constraints (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The answer has the *Constraints*: for some object types or groups, the
attributes a new object has to have, such as a length. KMIP does not say
if a length is the minimum or the only one allowed: ask the maker of the
server. It is new in KMIP 2.1.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.get_constraints` |
| Request | `GetConstraintsRequest` |
| Response | `GetConstraintsResponse` |

<!-- /generated -->

## Basic example

This prints what the server demands of new objects.

```rust
let answer = client.get_constraints().send()?;
let constraints = answer.constraints.unwrap_or_default().constraints;
println!("{} constraints", constraints.len());
for constraint in &constraints {
    if let Some(types) = &constraint.object_types {
        println!("for {:?}", types.object_types);
    }
    for attribute in constraint.attributes.iter().flatten() {
        println!("  {attribute:?}");
    }
}
```

## Advanced example

This looks for a *Cryptographic Length* for AES keys before it creates one, and
uses it if the planned length is shorter. The user then gets a key instead of
an error.

```rust
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{CryptographicAlgorithm, ObjectType};

let constraints = client.get_constraints().send()?.constraints.unwrap_or_default();
let mut bits = 128;    // what the program planned
for constraint in &constraints.constraints {
    let for_keys = constraint
        .object_types
        .as_ref()
        .is_none_or(|types| types.object_types.contains(&ObjectType::SymmetricKey.into()));
    let attributes = constraint.attributes.as_deref().unwrap_or_default();
    let for_aes = attributes.iter().all(|attribute| match attribute {
        Attribute::CryptographicAlgorithm(algorithm) => {
            *algorithm == CryptographicAlgorithm::Aes
        }
        _ => true,
    });
    if !for_keys || !for_aes {
        continue;
    }
    for attribute in attributes {
        if let Attribute::CryptographicLength(required) = attribute {
            bits = bits.max(*required);
        }
    }
}
let created = client.create_aes_key(bits, KeyPurpose::Encrypt)?.send()?;
println!("created {} with {bits} bits", created.unique_identifier);
```

A constraint with no object types is for all of them.

<!-- generated: reference -->

## The request

No fields.

## The response

| Field | Type | What it is |
|---|---|---|
| `constraints` | `Option<Constraints>` | *Constraints* the server applies. |

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **An empty answer**: there are none.

## Related

[Set Constraints](set-constraints.md), [Set Defaults](set-defaults.md).

<!-- /generated -->
