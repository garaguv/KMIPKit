# Adjust Attribute (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The server does the sum, so two programs that count on the same object
do not overwrite each other, as they would reading and then setting.
Numbers, intervals and dates are incremented and decremented; a number
or a Boolean is negated. One the object does not have counts as zero, or
false.

The amount is of the type of the attribute: *Integer*, *Long Integer*, *Big
Integer*, *Interval*, *Date Time* or *Date Time Extended*. A Date Time is
moved by seconds, and a Date Time Extended by microseconds; a server may
want an Interval to move a date.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.adjust_attribute` |
| Request | `AdjustAttributeRequest` |
| Response | `AdjustAttributeResponse` |

<!-- /generated -->

## Basic example

This makes the *Protection Period* of a key one day longer. The server does the
sum, so two programs that do it at the same time both count.

```rust
use kmipkit::protocol::operations::AdjustmentValue;
use kmipkit::spec::{AdjustmentType, Tag};

const ONE_DAY: u32 = 24 * 60 * 60;
client
    .adjust_attribute(&key, Tag::ProtectionPeriod, AdjustmentType::Increment)
    .by(AdjustmentValue::Interval(ONE_DAY))
    .send()?;
```

Without `.by(...)` the change is of 1.

## Advanced example

The answer does not have the new value. This makes the *Protection Period* 30
days shorter, reads the result, and warns when little is left.

```rust
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::operations::AdjustmentValue;
use kmipkit::spec::{AdjustmentType, Tag};

const ONE_DAY: u32 = 24 * 60 * 60;
client
    .adjust_attribute(&key, Tag::ProtectionPeriod, AdjustmentType::Decrement)
    .by(AdjustmentValue::Interval(30 * ONE_DAY))
    .send()?;

let answer = client.get_attributes(&key).attribute(Tag::ProtectionPeriod).send()?;
match answer.attributes.first() {
    Some(Attribute::ProtectionPeriod(seconds)) => {
        let days = seconds / ONE_DAY;
        println!("{days} days");
        if days < 90 {
            println!("plan a new key for this data");
        }
    }
    _ => println!("{key} has no Protection Period"),
}
```

A Boolean attribute takes `AdjustmentType::Negate` and no amount.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the object to adjust. `None`, only in KMIP 2.x, means the ID Placeholder. |
| `attribute_reference` | `AttributeReference` | **Required.** *Attribute Reference*: the attribute to adjust. |
| `adjustment_type` | `Enumerated<AdjustmentType>` | **Required.** *Adjustment Type*: what to do to the value. |
| `adjustment_value` | `Option<AdjustmentValue>` | *Adjustment Value*: by how much (one, if absent). |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the object. |

## What can go wrong

- **The attribute has several values**: the server refuses.
- **The attribute is not a number, an interval, a date or a Boolean**, or is read-only.
- **None of the servers tested carried it out**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9, PQCToday KMIP 0.17.0 and keytend-kmip-server 0.10.0-rc.1 refused it, and PyKMIP 0.11.0 cannot read it.

## Related

[Set Attribute](set-attribute.md), [Modify Attribute](modify-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
