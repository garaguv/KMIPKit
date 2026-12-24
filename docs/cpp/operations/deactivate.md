# Deactivate (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

Makes the object Deactivated, with its *Deactivation Date* now. It may
have a *Deactivation Reason*. It is new in KMIP 3.0: in 2.0 and 2.1 the
same is done with *Revoke* and a reason that is not a compromise.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.deactivate` |
| Request | `DeactivateRequest` |
| Response | `DeactivateResponse` |

<!-- /generated -->

## Basic example

Deactivate a key on a KMIP 3.0 server without marking it compromised:

```cpp
kmipkit::DeactivateRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
auto res = client.deactivate(req);
```

## Advanced example

Deactivate a key with an explicit reason and effective timestamp:

```cpp
kmipkit::DeactivateRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
req.deactivation_reason = kmipkit::Item::structure(kmipkit::Tag::DeactivationReason, {
    kmipkit::Item::enumeration(
        kmipkit::Tag::DeactivationReasonCode, kmipkit::spec::DeactivationReasonCode::Unspecified),
    kmipkit::Item::text(kmipkit::Tag::DeactivationMessage, "replaced by rotated key"),
});
req.deactivation_date = 1767225600;
auto res = client.deactivate(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | **Required.** *Unique Identifier* of the object to deactivate. |
| `deactivation_reason` | `std::optional<Item>` | *Deactivation Reason*. An item with tag `Tag::DeactivationReason`. |
| `deactivation_date` | `std::optional<std::int64_t>` | *Deactivation Date*: when the deactivation happened, in seconds since the Unix epoch. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything. Use *Revoke*.
- **There is no way back**: a deactivated object is not activated again.

## Related

[Revoke](revoke.md), [Destroy](destroy.md), [Activate](activate.md).

<!-- /generated -->
