# Get Attribute List (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

The names alone. To know the values too, *Get Attributes* without a list
does both in one request.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.get_attribute_list` |
| Request | `GetAttributeListRequest` |
| Response | `GetAttributeListResponse` |

<!-- /generated -->

## Basic example

List which attribute references exist on an object without fetching their values:

```cpp
kmipkit::GetAttributeListRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
auto res = client.get_attribute_list(req);
std::cout << "Attribute count: " << res.attribute_references.size() << '\n';
```

## Advanced example

Use the attribute list returned by *Get Attribute List* to fetch a filtered subset with *Get Attributes*:

```cpp
kmipkit::GetAttributeListRequest list_req{};
list_req.unique_identifier = kmipkit::Id::of(key);
auto list_res = client.get_attribute_list(list_req);

kmipkit::GetAttributesRequest get_req{};
get_req.unique_identifier = list_res.unique_identifier;
get_req.attribute_references = list_res.attribute_references;
auto fetched_attrs = client.get_attributes(get_req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the object whose attributes are listed. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the object. |
| `attribute_references` | `std::vector<Item>` | *Attribute Reference*: the attributes the object has. Items with tag `Tag::AttributeReference`. |

## What can go wrong

- **An attribute of a vendor** comes as a reference with the vendor's name, not as one of KMIP's.

## Related

[Get Attributes](get-attributes.md).

<!-- /generated -->
