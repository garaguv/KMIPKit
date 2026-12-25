# Get Usage Allocation (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

A key with *Usage Limits* may protect only so many bytes or operations.
A program that uses its own copy of the key asks here for a part of what
is left, and the server takes it off the total.

It is not needed when the server does the work: *Encrypt* and *Sign*
take from the limit themselves.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.get_usage_allocation` |
| Request | `GetUsageAllocationRequest` |
| Response | `GetUsageAllocationResponse` |

<!-- /generated -->

## Basic example

Reserve 1,000 units of a key's *Usage Limits*: bytes or objects, as its *Usage Limits Unit* says:

```cpp
kmipkit::GetUsageAllocationRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
req.usage_limits_count = 1000;
auto res = client.get_usage_allocation(req);
```

## Advanced example

Check whether the requested allocation is available before claiming it:

```cpp
kmipkit::CheckRequest check{};
check.unique_identifier = kmipkit::Id::of(key);
check.usage_limits_count = 500;
auto checked = client.check(check);
if (checked.unique_identifier && !checked.usage_limits_count) {
    kmipkit::GetUsageAllocationRequest alloc{};
    alloc.unique_identifier = kmipkit::Id::of(key);
    alloc.usage_limits_count = 500;
    (void)client.get_usage_allocation(alloc);
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the object whose usage is reserved. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `usage_limits_count` | `std::int64_t` | **Required.** *Usage Limits Count*: the amount to reserve, in the units of the object's *Usage Limits*. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the object. |

## What can go wrong

- **The key has no *Usage Limits***: there is nothing to reserve.
- **Not enough is left**: the server refuses, and gives nothing.
- **What is not used is lost**: the server counts all of it as used.

## Related

[Check](check.md), [Encrypt](encrypt.md), [Obtain Lease](obtain-lease.md).

<!-- /generated -->
