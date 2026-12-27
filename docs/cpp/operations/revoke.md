# Revoke (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

In KMIP 2.0 and 2.1, the *Revocation Reason* decides what happens:
*Key Compromise* or *CA Compromise* makes the object Compromised; any
other reason makes it Deactivated. In KMIP 3.0 it always makes it
Compromised, and *Deactivate* is the operation for a key that is
no longer needed.

A key that is Deactivated or Compromised protects nothing new. Whether
it still decrypts or verifies what it protected is the server's policy.

> [!WARNING]
> **There is no way back**: a revoked object is not activated again, and what it
> encrypted may stop being readable. Check the server's policy, and encrypt
> again with the new key before revoking the old one.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.revoke` |
| Request | `RevokeRequest` |
| Response | `RevokeResponse` |

<!-- /generated -->

## Basic example

Revoke an active key with *Cessation of Operation* using the shortcut:

```cpp
auto reason = kmipkit::Structures::revocation_reason(
    kmipkit::spec::RevocationReasonCode::CessationOfOperation);
auto res = client.revoke(key, reason).send();
```

## Advanced example

Revoke a compromised key with an explicit compromise occurrence timestamp via `RevokeRequest`:

```cpp
kmipkit::RevokeRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
req.revocation_reason = kmipkit::Structures::revocation_reason(
    kmipkit::spec::RevocationReasonCode::KeyCompromise, "exposed on retired host");
req.compromise_occurrence_date = 1767225600;
auto res = client.revoke(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the object to revoke. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `revocation_reason` | `std::optional<Item>` | *Revocation Reason*. Required in KMIP 2.x. An item with tag `Tag::RevocationReason`. |
| `compromise_occurrence_date` | `std::optional<std::int64_t>` | *Compromise Occurrence Date*: when the key was compromised, if that is the reason and it is known; in seconds since the Unix epoch. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the object. |

## What can go wrong

- **The reason is required in 2.x** and optional in 3.0.

## Related

[Deactivate](deactivate.md), [Destroy](destroy.md), [Re-key](re-key.md), [Activate](activate.md).

<!-- /generated -->
