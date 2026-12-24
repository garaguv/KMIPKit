# Adjust Attribute (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

The server does the sum, so two programs that count on the same object
do not overwrite each other, as they would reading and then setting.
Numbers and intervals are incremented and decremented; a Boolean is
negated. One the object does not have counts as zero, or false.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.adjust_attribute` |
| Request | `AdjustAttributeRequest` |
| Response | `AdjustAttributeResponse` |

<!-- /generated -->

## Basic example

Increment a numeric counter attribute on an object without reading it first:

```cpp
kmipkit::AdjustAttributeRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
req.attribute_reference = kmipkit::Structures::attribute_reference(
    kmipkit::spec::Tag::RotateGeneration);
req.adjustment_type = kmipkit::spec::AdjustmentType::Increment;
auto res = client.adjust_attribute(req);
```

## Advanced example

Adjust an attribute by an explicit delta value and supply per-call options:

```cpp
kmipkit::AdjustAttributeRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
req.attribute_reference = kmipkit::Structures::attribute_reference(
    kmipkit::spec::Tag::RotateGeneration);
req.adjustment_type = kmipkit::spec::AdjustmentType::Increment;
req.adjustment_value = kmipkit::Item::integer(kmipkit::spec::Tag::AdjustmentValue, 5);

kmipkit::CallOptions call{};
call.exchange_timeout = std::chrono::milliseconds(5000);
auto res = client.send(req, call);
```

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
- **The attribute is not a number or a Boolean**, or is read-only.
- **Few servers have it.** *Query* says so.

## Related

[Set Attribute](set-attribute.md), [Modify Attribute](modify-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
