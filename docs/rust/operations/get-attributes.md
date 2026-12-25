# Get Attributes (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

With a list of attributes, it returns those the object has; without it,
all of them. An attribute the object does not have is missing from the
answer, and that is not an error.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.get_attributes` |
| Request | `GetAttributesRequest` |
| Response | `GetAttributesResponse` |

<!-- /generated -->

## Basic example

This reads three attributes of a key.

```rust
use kmipkit::protocol::attributes::Attribute;
use kmipkit::spec::Tag;

let answer = client
    .get_attributes(&key)
    .attribute(Tag::State)
    .attribute(Tag::CryptographicLength)
    .attribute(Tag::ActivationDate)
    .send()?;
for attribute in &answer.attributes {
    match attribute {
        Attribute::State(state) => println!("state: {state}"),
        Attribute::CryptographicLength(bits) => println!("length: {bits} bits"),
        Attribute::ActivationDate(date) => println!("active since {date}"),
        _ => {}
    }
}
```

An attribute that the key does not have is missing from the answer. Dates are
seconds since 1970.

## Advanced example

With no `.attribute(...)`, the server returns all the attributes. This walks
them, and then reads one vendor attribute by its name.

```rust
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::operations::AttributeReference;

let all = client.get_attributes(&key).send()?.attributes;
for attribute in &all {
    match attribute {
        Attribute::Name(name) => println!("name: {}", name.value),
        Attribute::Vendor(vendor) => println!(
            "{} / {}: {:?}",
            vendor.vendor_identification, vendor.attribute_name, vendor.attribute_value,
        ),
        // Any other attribute, with its name and its value.
        other => println!("{other:?}"),
    }
}

let cost_center = AttributeReference::Vendor {
    vendor_identification: "example".into(),
    attribute_name: "Cost Center".into(),
};
let answer = client.get_attributes(&key).attribute(cost_center).send()?;
if let Some(Attribute::Vendor(vendor)) = answer.attributes.first() {
    println!("cost center: {:?}", vendor.attribute_value);
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the object whose attributes are wanted. `None`, only in KMIP 2.x, means the ID Placeholder. |
| `attribute_references` | `Vec<AttributeReference>` | *Attribute Reference*: the attributes wanted; all of them if empty. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the object. |
| `attributes` | `Vec<Attribute>` | *Attributes*: those of the requested attributes that the object has. |

## What can go wrong

- **An attribute is missing**: the object does not have it, or the server does not support it. The answer is the same.
- **The server sends one that cannot be read**: Cosmian KMS 5.30.0 and Utimaco ESKM 8.54.9 write some attributes otherwise than KMIP defines them. The library can keep them apart instead of failing (the setting *unreadable attributes*).

## Related

[Get Attribute List](get-attribute-list.md), [Locate](locate.md), [Set Attribute](set-attribute.md), [Get](get.md).

<!-- /generated -->
