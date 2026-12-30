# Get Attributes (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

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

Read all attributes of an object using the shortcut:

```cpp
auto res = client.get_attributes(key).send();
if (auto state = res.attributes.state()) {
    std::cout << "State: " << kmipkit::spec::to_string(*state) << '\n';
}
```

## Advanced example

Request only specific attributes (*State* and *Cryptographic Length*) and preserve any unreadable server attributes:

```cpp
kmipkit::GetAttributesRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
req.attribute_references = {
    kmipkit::Structures::attribute_reference(kmipkit::spec::Tag::State),
    kmipkit::Structures::attribute_reference(kmipkit::spec::Tag::CryptographicLength),
};

kmipkit::CallOptions call{};
call.unreadable_attributes = kmipkit::UnreadableAttributes::Keep;
auto res = client.send(req, call);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the object whose attributes are wanted. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `attribute_references` | `std::vector<Item>` | *Attribute Reference*: the attributes wanted; all of them if empty. Items with tag `Tag::AttributeReference`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the object. |
| `attributes` | `Attributes` | *Attributes*: those of the requested attributes that the object has. |

## What can go wrong

- **An attribute is missing**: the object does not have it, or the server does not support it. The answer is the same.
- **The server sends one that cannot be read**: Eviden KMS (formerly Cosmian KMS) 5.30.0 and Utimaco ESKM 8.54.9 write some attributes otherwise than KMIP defines them. The library can keep them apart instead of failing (the setting *unreadable attributes*).

## Related

[Get Attribute List](get-attribute-list.md), [Locate](locate.md), [Set Attribute](set-attribute.md), [Get](get.md).

<!-- /generated -->
