# Delete Attribute (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

An attribute is named by its value, which removes that value alone, or
by its reference, which removes it whole.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.delete_attribute` |
| Request | `DeleteAttributeRequest` |
| Response | `DeleteAttributeResponse` |

<!-- /generated -->

## Basic example

Remove an attribute from an object by tag using the shortcut:

```cpp
auto res = client.delete_attribute(key, kmipkit::spec::Tag::Comment).send();
```

## Advanced example

Remove one value of an attribute, the one given in `current_attribute` of `DeleteAttributeRequest`, which an attribute with several values needs:

```cpp
kmipkit::DeleteAttributeRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
req.current_attribute = kmipkit::Item::text(kmipkit::spec::Tag::Comment, "deprecated-note");
auto res = client.delete_attribute(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the object to delete the attribute from. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `current_attribute` | `std::optional<Item>` | *Current Attribute*: the attribute and value to delete. The item of one attribute. |
| `attribute_reference` | `std::optional<Item>` | *Attribute Reference*: the attribute to delete, with all its values. An item with tag `Tag::AttributeReference`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the object. |

## What can go wrong

- **The object does not have it**: it is an error, not a success.
- **Every object needs it**: what KMIP requires of an object (its *State*, its *Object Type*...) is not removed.

## Related

[Add Attribute](add-attribute.md), [Modify Attribute](modify-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
