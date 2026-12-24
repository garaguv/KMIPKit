# Set Attribute (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

If the object does not have the attribute, it is added; if it has it, it
is replaced. It is the simplest way for an attribute with a single value.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.set_attribute` |
| Request | `SetAttributeRequest` |
| Response | `SetAttributeResponse` |

<!-- /generated -->

## Basic example

Set a single-valued attribute on an object using the shortcut:

```cpp
auto res = client.set_attribute(
    key, kmipkit::Item::text(kmipkit::spec::Tag::Comment, "primary-kek")).send();
```

## Advanced example

Say with `SetAttributeRequest` that the server may no longer give the key out (*Extractable*):

```cpp
kmipkit::SetAttributeRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
req.new_attribute = kmipkit::Item::boolean(kmipkit::spec::Tag::Extractable, false);
auto res = client.set_attribute(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the object to set the attribute of. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `new_attribute` | `Item` | **Required.** *New Attribute*: the attribute and its new value. The item of one attribute. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the object. |

## What can go wrong

- **The attribute has several values**: the server cannot know which to replace. Use *Modify Attribute* with the current one.
- **The attribute is read-only**: the server sets it.

## Related

[Add Attribute](add-attribute.md), [Modify Attribute](modify-attribute.md), [Adjust Attribute](adjust-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
