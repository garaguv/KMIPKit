# Import (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The other half of *Export*. The object is stored under the *Unique
Identifier* the request gives, and every attribute has the value given,
also those only a server sets in any other case (dates, state).

With *Replace Existing* an object with the same identifier is replaced;
without it, the server refuses if there is one.

> [!WARNING]
> **With *Replace Existing* the object that was there is lost**, its key with it.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.import` |
| Request | `ImportRequest` |
| Response | `ImportResponse` |

<!-- /generated -->

## Basic example

This copies a key from one server to another and keeps its identifier.
*Export* gives the object with its attributes, and *Import* stores both.

```rust
use kmipkit::Client;

let mut source = Client::builder("old-kms.example.com").tls(tls.clone()).connect()?;
let mut target = Client::builder("new-kms.example.com").tls(tls).connect()?;

let exported = source.export(&key).send()?;
let imported = target
    .import(&key, exported.object)
    .with(|request| request.attributes = exported.attributes)
    .send()?;
println!("imported as {}", imported.unique_identifier);
```

The key travels in clear inside TLS. To send it wrapped, see
[Export](export.md#advanced-example).

## Advanced example

If the server already has an object with that identifier, it refuses the
import. This program tries without replacing first, and replaces the object
only when the operator allowed it.

```rust
use kmipkit::Error;
use kmipkit::protocol::Enumerated;
use kmipkit::spec::ResultReason;

let replace = std::env::args().any(|argument| argument == "--replace");

match client.import(&key, object.clone()).send() {
    Ok(imported) => println!("imported {}", imported.unique_identifier),
    Err(Error::Server {
        reason: Some(Enumerated::Known(ResultReason::ObjectAlreadyExists)),
        ..
    }) if replace => {
        client.import(&key, object).replace_existing().send()?;
        println!("replaced {key}");
    }
    Err(error) => return Err(error.into()),
}
```

The object that is replaced is lost: export it before, if you may need it.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | **Required.** *Unique Identifier* the object must have. |
| `object_type` | `Enumerated<ObjectType>` | **Required.** *Object Type* of the object. |
| `replace_existing` | `Option<bool>` | *Replace Existing*: replace an object with the same identifier, if there is one, instead of failing. |
| `key_wrap_type` | `Option<Enumerated<KeyWrapType>>` | *Key Wrap Type*: if the key is wrapped, whether the server stores it as it is or unwraps it first. Required then, and refused with any other object, before anything is sent. |
| `attributes` | `Vec<Attribute>` | *Attributes* of the object: all of them, as exported. |
| `object` | `ManagedObject` | **Required.** The object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the object imported. |

## What can go wrong

- **The object already exists**: *Replace Existing* was not given, or the server does not allow it.
- **The state comes with it**: an object exported Active is Active here at once. One exported Destroyed has no key.

## Related

[Export](export.md), [Register](register.md), [Get](get.md).

<!-- /generated -->
