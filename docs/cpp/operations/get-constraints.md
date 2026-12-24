# Get Constraints (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

The answer has the *Constraints*: for some object types or groups, the
attributes a new object has to have, such as a length. KMIP does not say
if a length is the minimum or the only one allowed: ask the maker of the
server. It is new in KMIP 2.1.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.get_constraints` |
| Request | `GetConstraintsRequest` |
| Response | `GetConstraintsResponse` |

<!-- /generated -->

## Basic example

Query the attribute constraints enforced by a KMIP 2.1+ server:

```cpp
kmipkit::GetConstraintsRequest req{};
auto res = client.get_constraints(req);
if (res.constraints) {
    std::cout << "Constraints received\n";
}
```

## Advanced example

Inspect raw wire bytes of the *Get Constraints* response for auditing or profile diagnostics:

```cpp
kmipkit::GetConstraintsRequest req{};
auto res = client.get_constraints(req);
std::cout << "TTLV bytes: " << res.info.raw_ttlv.size() << '\n';
```

<!-- generated: reference -->

## The request

No fields.

## The response

| Field | Type | What it is |
|---|---|---|
| `constraints` | `std::optional<Item>` | *Constraints* the server applies. An item with tag `Tag::Constraints`. |

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **An empty answer**: there are none.

## Related

[Set Constraints](set-constraints.md), [Set Defaults](set-defaults.md).

<!-- /generated -->
