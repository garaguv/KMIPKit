# Add Attribute (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

For an attribute that may have several values (a *Name*, a *Link*), it
adds another and leaves the others. For one that has a single value, it
sets it, if the object has none. It never changes an existing value.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.add_attribute` |
| Request | `AddAttributeRequest` |
| Response | `AddAttributeResponse` |

<!-- /generated -->

## Basic example

This gives a key a second name.

```rust
use kmipkit::protocol::attributes::{Attribute, Name};

let name = Attribute::Name(Name::new("backups-2026"));
client.add_attribute(&key, name).send()?;
```

The key keeps its first name: *Name* may have several values.

## Advanced example

A vendor attribute keeps a value of your own with the key. It has the
identification of who defines it, a name and a value. This adds one and reads
it back.

```rust
use kmipkit::protocol::attributes::VendorAttribute;

let cost_center = ("example", "Cost Center");
client.add_attribute(&key, VendorAttribute::new(cost_center, "4711")).send()?;

let answer = client.get_attributes(&key).attribute(cost_center).send()?;
println!("{:?}", VendorAttribute::find(&answer.attributes, cost_center));
```

Use the same identification in all your programs, for example the name of your
company. Do not put secrets in an attribute.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the object to add the attribute to. `None`, only in KMIP 2.x, means the ID Placeholder. |
| `new_attribute` | `Attribute` | **Required.** *New Attribute*: the attribute to add. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the object. |

## What can go wrong

- **The object already has it**: use *Set Attribute* or *Modify Attribute*.
- **The attribute is read-only**: the server sets it (dates, *State*, *Digest*...).

## Related

[Set Attribute](set-attribute.md), [Modify Attribute](modify-attribute.md), [Delete Attribute](delete-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
