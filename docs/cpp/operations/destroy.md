# Destroy (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

The server destroys the key, or makes it impossible to reach. What it
knows about the object (its name, its dates, its state) stays, as a
record that it existed.

Only an object that is not Active is destroyed: a new one, or one that
was deactivated or revoked before.

> [!WARNING]
> **It cannot be undone**: what only that key could decrypt is lost.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.destroy` |
| Request | `DestroyRequest` |
| Response | `DestroyResponse` |

<!-- /generated -->

## Basic example

Destroy the key material of a key that is *Pre-Active* or *Deactivated* using the shortcut:

```cpp
auto res = client.destroy(key).send();
```

## Advanced example

Safely retire an object regardless of its current state (revokes if active, or deactivates in KMIP 3.0 when the reason is not a compromise, then destroys):

```cpp
auto res = client.retire(
    key,
    kmipkit::Structures::revocation_reason(
        kmipkit::spec::RevocationReasonCode::CessationOfOperation));
std::cout << "Destroyed " << res.unique_identifier.text << '\n';
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the object to destroy. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the object. |

## What can go wrong

- **It is still Active**: revoke it first (*Revoke*, or *Deactivate* in 3.0).
- **A pair is two objects**: each key is destroyed with a request of its own.
- **The name may stay taken** by the record of the destroyed object.

## Related

[Revoke](revoke.md), [Deactivate](deactivate.md), [Obliterate](obliterate.md), [Archive](archive.md).

<!-- /generated -->
