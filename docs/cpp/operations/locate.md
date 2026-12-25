# Locate (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

The server answers with the identifiers of the objects that have every
attribute given, the newest first. With no attributes, it answers with
every object this client may see.

Two values of the same date attribute are a range. A *Cryptographic
Usage Mask* matches the objects that have at least those uses.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.locate` |
| Request | `LocateRequest` |
| Response | `LocateResponse` |

<!-- /generated -->

## Basic example

Find objects by name using the shortcut:

```cpp
auto res = client.locate()
    .name("backups")
    .maximum_items(10)
    .send();
for (const auto& id : res.unique_identifiers) {
    std::cout << id.text << '\n';
}
```

## Advanced example

Paginate through all online active AES-256 keys using `LocateRequest`:

```cpp
std::int32_t offset = 0;
constexpr std::int32_t page_size = 50;
while (true) {
    kmipkit::LocateRequest req{};
    req.maximum_items = page_size;
    req.offset_items = offset;
    req.storage_status_mask = kmipkit::spec::StorageStatusMask::OnLineStorage;
    req.attributes = kmipkit::Attributes{}
        .object_type(kmipkit::spec::ObjectType::SymmetricKey)
        .cryptographic_algorithm(kmipkit::spec::CryptographicAlgorithm::AES)
        .cryptographic_length(256)
        .state(kmipkit::spec::State::Active);

    auto page = client.locate(req);
    // Only an empty page is the end: a server may give fewer than it was asked for.
    if (page.unique_identifiers.empty()) {
        break;
    }
    for (const auto& id : page.unique_identifiers) {
        std::cout << id.text << '\n';
    }
    offset += static_cast<std::int32_t>(page.unique_identifiers.size());
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `maximum_items` | `std::optional<std::int32_t>` | *Maximum Items*: return at most this many identifiers. |
| `offset_items` | `std::optional<std::int32_t>` | *Offset Items*: skip this many matches first. |
| `storage_status_mask` | `std::optional<spec::StorageStatusMask>` | *Storage Status Mask*: search online objects, archived ones, destroyed ones or any combination (online only, if absent). |
| `object_group_member` | `std::optional<spec::ObjectGroupMember>` | *Object Group Member*: which members of an object group to return. KMIP 2.x. Values of `ObjectGroupMember`. |
| `object_class_mask` | `std::optional<spec::ObjectClassMask>` | *Object Class Mask*: which classes of object to search (user objects only, if absent). KMIP 3.0. |
| `attributes` | `Attributes` | *Attributes* an object must have to match; all objects match if empty. |

## The response

| Field | Type | What it is |
|---|---|---|
| `located_items` | `std::optional<std::int32_t>` | *Located Items*: how many objects match in total, which may be more than those returned. |
| `unique_identifiers` | `std::vector<Id>` | *Unique Identifier* of each object found. |

## What can go wrong

- **Nothing found is not an error**: the answer is an empty list.
- **Not all of them**: the server may limit how many it returns. Ask for pages, with *Maximum Items* and *Offset Items*.
- **Destroyed and archived objects do not appear** unless the *Storage Status Mask* asks for them.
- **An attribute the server ignores** finds more objects than it should: check what is found before destroying it.

## Related

[Get Attributes](get-attributes.md), [Get](get.md), [Destroy](destroy.md).

<!-- /generated -->
