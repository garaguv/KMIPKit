# Check (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

The request says what the client wants to do: some uses
(*Cryptographic Usage Mask*), an amount (*Usage Limits Count*) or a time
(*Lease Time*). If it is allowed, the server answers with the object's
identifier. If not, it answers with the values that are not.

KMIP means it for a batch, between a *Locate* and a *Get*: if the check
fails, the rest has no object to work on.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.check` |
| Request | `CheckRequest` |
| Response | `CheckResponse` |

<!-- /generated -->

## Basic example

Check whether a key permits encryption and decryption without performing an operation:

```cpp
kmipkit::CheckRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
req.cryptographic_usage_mask =
    kmipkit::spec::CryptographicUsageMask::Encrypt
    | kmipkit::spec::CryptographicUsageMask::Decrypt;
auto res = client.check(req);
// What it denies, it says; an answer that does not name the key allows nothing.
const bool allowed = res.unique_identifier.has_value() && !res.cryptographic_usage_mask;
std::cout << (allowed ? "may encrypt and decrypt\n" : "may not\n");
```

## Advanced example

Verify usage mask, remaining usage count, and lease time together, and inspect which constraints failed:

```cpp
kmipkit::CheckRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
req.usage_limits_count = 100;
req.cryptographic_usage_mask = kmipkit::spec::CryptographicUsageMask::Sign;
req.lease_time = 3600;

auto res = client.check(req);
const bool ok = res.unique_identifier.has_value()
    && !res.usage_limits_count && !res.cryptographic_usage_mask && !res.lease_time;
std::cout << (ok ? "all of it is allowed\n" : "something is denied\n");
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the object to check. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `usage_limits_count` | `std::optional<std::int64_t>` | *Usage Limits Count*: the amount of usage the client intends. |
| `cryptographic_usage_mask` | `std::optional<spec::CryptographicUsageMask>` | *Cryptographic Usage Mask*: the uses the client intends. |
| `lease_time` | `std::optional<std::uint32_t>` | *Lease Time* the client wants, in seconds. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the object, if the use is allowed. Absent if it is not: the other fields then say what was denied. |
| `usage_limits_count` | `std::optional<std::int64_t>` | *Usage Limits Count*: returned if the amount asked for is not available. |
| `cryptographic_usage_mask` | `std::optional<spec::CryptographicUsageMask>` | *Cryptographic Usage Mask*: returned if the uses asked for are not all allowed. |
| `lease_time` | `std::optional<std::uint32_t>` | *Lease Time*: returned if the lease asked for is too long. |

## What can go wrong

- **A denial may come without an error**: look at the fields of the answer. One that repeats a value of the request is saying no to it.
- **A refusal instead**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 refuse the operation (*Incompatible Cryptographic Usage Mask*) instead of answering with the values.
- **It reserves nothing**: what was allowed may not be a moment later. *Get Usage Allocation* reserves.

## Related

[Get Usage Allocation](get-usage-allocation.md), [Obtain Lease](obtain-lease.md), [Locate](locate.md), [Get](get.md).

<!-- /generated -->
