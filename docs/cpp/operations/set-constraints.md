# Set Constraints (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

From then on the server refuses what does not keep to them: a key of a
length that is not allowed, for example. The request has all of them,
not only the ones that change; without any, there are no constraints.
It is new in KMIP 2.1.

> [!WARNING]
> **It is for the whole server**, not for this client, and it replaces them all:
> those not in the request are gone. Read the current ones first with
> *Get Constraints*.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.set_constraints` |
| Request | `SetConstraintsRequest` |
| Response | `SetConstraintsResponse` |

<!-- /generated -->

## Basic example

Asks for 256 bits in every new symmetric key. This is for an administrator:
the rules are for all the clients of the server.

```cpp
using namespace kmipkit;

const Item rule = Item::structure(Tag::Constraint, {
    Item::structure(Tag::ObjectTypes, {
        Item::enumeration(Tag::ObjectType, spec::ObjectType::SymmetricKey)}),
    Item::structure(Tag::Attributes, {Item::integer(Tag::CryptographicLength, 256)}),
});
SetConstraintsRequest req{};
req.constraints = Item::structure(Tag::Constraints, {rule});
(void)client.set_constraints(req);
```

The rules in the request replace all the ones the server had.

## Advanced example

Adds a rule and keeps the ones there are, read with *Get Constraints*:

```cpp
using namespace kmipkit;

const Item added = Item::structure(Tag::Constraint, {
    Item::structure(Tag::ObjectTypes, {
        Item::enumeration(Tag::ObjectType, spec::ObjectType::PrivateKey)}),
    Item::structure(Tag::Attributes, {Item::integer(Tag::CryptographicLength, 3072)}),
});
auto current = client.get_constraints(GetConstraintsRequest{});
SetConstraintsRequest update{};
update.constraints = current.constraints.value_or(Item::structure(Tag::Constraints));
update.constraints->add(added);
(void)client.set_constraints(update);
```

A request with an empty `Constraints` removes every rule of the server.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `constraints` | `std::optional<Item>` | *Constraints* to apply from now on. An item with tag `Tag::Constraints`. |

## The response

No fields.

## What can go wrong

- **The server refuses**: expect to need an administrator's permission.
- **The connection is in 2.0**: the library refuses it before sending anything.

## Related

[Get Constraints](get-constraints.md), [Set Defaults](set-defaults.md).

<!-- /generated -->
