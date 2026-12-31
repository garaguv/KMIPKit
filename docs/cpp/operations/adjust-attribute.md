# Adjust Attribute (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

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

Make the *Protection Period* of a key one day longer, without reading it first:

```cpp
kmipkit::AdjustAttributeRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
req.attribute_reference = kmipkit::Structures::attribute_reference(
    kmipkit::spec::Tag::ProtectionPeriod);
req.adjustment_type = kmipkit::spec::AdjustmentType::Increment;
req.adjustment_value = kmipkit::Item::interval(
    kmipkit::spec::Tag::AdjustmentValue, 24 * 60 * 60); // in seconds
auto res = client.adjust_attribute(req);
```

## Advanced example

Make it 30 days shorter, with an option of the call, and read what is left, which
the answer does not have:

```cpp
kmipkit::AdjustAttributeRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
req.attribute_reference = kmipkit::Structures::attribute_reference(
    kmipkit::spec::Tag::ProtectionPeriod);
req.adjustment_type = kmipkit::spec::AdjustmentType::Decrement;
req.adjustment_value = kmipkit::Item::interval(
    kmipkit::spec::Tag::AdjustmentValue, 30 * 24 * 60 * 60);

kmipkit::CallOptions call{};
call.exchange_timeout = std::chrono::milliseconds(5000);
(void)client.send(req, call);

auto left = client.get_attributes(key).attribute(kmipkit::spec::Tag::ProtectionPeriod).send();
if (const auto* period = left.attributes.get(kmipkit::spec::Tag::ProtectionPeriod)) {
    std::cout << period->as_interval().value_or(0) / (24 * 60 * 60) << " days\n";
}
```

Without an amount the change is of 1. A Boolean attribute takes
`AdjustmentType::Negate` and no amount.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the object to adjust. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `attribute_reference` | `Item` | **Required.** *Attribute Reference*: the attribute to adjust. An item with tag `Tag::AttributeReference`. |
| `adjustment_type` | `spec::AdjustmentType` | **Required.** *Adjustment Type*: what to do to the value. Values of `AdjustmentType`. |
| `adjustment_value` | `std::optional<Item>` | *Adjustment Value*: by how much (one, if absent). An item with tag `Tag::AdjustmentValue`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the object. |

## What can go wrong

- **The attribute has several values**: the server refuses.
- **The attribute is not a number, an interval, a date or a Boolean**, or is read-only.
- **None of the servers tested carried it out**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9, PQCToday KMIP 0.17.0 and keytend-kmip-server 0.10.0-rc.1 refused it, and PyKMIP 0.11.0 cannot read it.

## Related

[Set Attribute](set-attribute.md), [Modify Attribute](modify-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
