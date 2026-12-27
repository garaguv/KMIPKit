# Set Defaults (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

For example, a length of 256 for every AES key that is made without one.
The request has all of them, by object type; without any, there are no
defaults. *Query* reads them (*Query Defaults Information*). It is new
in KMIP 2.1.

> [!WARNING]
> **It is for the whole server**, not for this client, and it replaces them all:
> those not in the request are gone. Read the current ones first with *Query*.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.set_defaults` |
| Request | `SetDefaultsRequest` |
| Response | `SetDefaultsResponse` |

<!-- /generated -->

## Basic example

This gives 256 bits to the AES keys that are made without a length.

```rust
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::operations::{DefaultsInformation, ObjectDefaults};
use kmipkit::spec::{CryptographicAlgorithm, ObjectType};

let symmetric_keys = ObjectDefaults {
    object_type: Some(ObjectType::SymmetricKey.into()),
    object_types: None,
    attributes: vec![
        Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
        Attribute::CryptographicLength(256),
    ],
    object_groups: None,
};
client
    .set_defaults(Some(DefaultsInformation { object_defaults: vec![symmetric_keys] }))
    .send()?;
```

This replaces all the defaults that the server had.

## Advanced example

To add one default and keep the others, read the current ones with *Query*, add
it, and write them all back. Here private keys cannot be read unless the
request that creates them says so.

```rust
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::operations::ObjectDefaults;
use kmipkit::spec::{ObjectType, QueryFunction};

let mut defaults = client
    .query([QueryFunction::QueryDefaultsInformation])
    .send()?
    .defaults_information
    .unwrap_or_default();

let wanted = Attribute::Extractable(false);
let private_keys = defaults
    .object_defaults
    .iter_mut()
    .find(|entry| entry.object_type == Some(ObjectType::PrivateKey.into()));
match private_keys {
    Some(entry) => {
        entry.attributes.retain(|attribute| !matches!(attribute, Attribute::Extractable(_)));
        entry.attributes.push(wanted);
    }
    None => defaults.object_defaults.push(ObjectDefaults {
        object_type: Some(ObjectType::PrivateKey.into()),
        object_types: None,
        attributes: vec![wanted],
        object_groups: None,
    }),
}
client.set_defaults(Some(defaults)).send()?;
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `defaults_information` | `Option<DefaultsInformation>` | *Defaults Information*: the new defaults. If absent, the server removes every default it had. |

## The response

No fields.

## What can go wrong

- **The server refuses**: expect to need an administrator's permission.
- **The connection is in 2.0**: the library refuses it before sending anything.

## Related

[Set Constraints](set-constraints.md), [Query](query.md).

<!-- /generated -->
