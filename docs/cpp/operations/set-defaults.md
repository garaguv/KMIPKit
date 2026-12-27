# Set Defaults (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

For example, a length of 256 for every AES key that is made without one.
The request has all of them, by object type; without any, there are no
defaults. *Query* reads them (*Query Defaults Information*). It is new
in KMIP 2.1.

> [!WARNING]
> **It is for the whole server**, not for this client, and it replaces them all:
> those not in the request are gone. Read the current ones first with *Query*.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.set_defaults` |
| Request | `SetDefaultsRequest` |
| Response | `SetDefaultsResponse` |

<!-- /generated -->

## Basic example

From now on, a symmetric key asked for without a length has 256 bits. This is
for an administrator: it is for all the clients of a KMIP 2.1+ server.

```cpp
using namespace kmipkit;

const Item defaults = Item::structure(Tag::ObjectDefaults, {
    Item::enumeration(Tag::ObjectType, spec::ObjectType::SymmetricKey),
    Item::structure(Tag::Attributes, {Item::integer(Tag::CryptographicLength, 256)}),
});
SetDefaultsRequest req{};
req.defaults_information = Item::structure(Tag::DefaultsInformation, {defaults});
(void)client.set_defaults(req);
```

It replaces all the defaults there were. Without `defaults_information`, or
with an empty one, it removes them.

## Advanced example

Sets the defaults of one type of object and keeps those of the others, read
with *Query*:

```cpp
using namespace kmipkit;

QueryRequest q{};
q.query_functions = {spec::QueryFunction::QueryDefaultsInformation};
const auto current = client.query(q).defaults_information;

constexpr auto type = spec::ObjectType::SymmetricKey;
Item all = Item::structure(Tag::DefaultsInformation, {Item::structure(Tag::ObjectDefaults, {
    Item::enumeration(Tag::ObjectType, type),
    Item::structure(Tag::Attributes, {
        Item::enumeration(Tag::CryptographicAlgorithm, spec::CryptographicAlgorithm::AES),
        Item::integer(Tag::CryptographicLength, 256)}),
})});
if (current) {
    for (const Item* kept : current->children_with(Tag::ObjectDefaults)) {
        const Item* of = kept->child(Tag::ObjectType);
        if (of == nullptr || of->as_enumeration() != spec::to_raw(type)) {
            all.add(*kept);
        }
    }
}
SetDefaultsRequest req{};
req.defaults_information = all;
(void)client.set_defaults(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `defaults_information` | `std::optional<Item>` | *Defaults Information*: the new defaults. If absent, the server removes every default it had. An item with tag `Tag::DefaultsInformation`. |

## The response

No fields.

## What can go wrong

- **The server refuses**: expect to need an administrator's permission.
- **The connection is in 2.0**: the library refuses it before sending anything.

## Related

[Set Constraints](set-constraints.md), [Query](query.md).

<!-- /generated -->
