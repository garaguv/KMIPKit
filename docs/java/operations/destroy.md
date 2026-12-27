# Destroy (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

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

Destroys a key that is already *Deactivated*. What it encrypted can never be
read again.

```java
DestroyResponse destroyed = client.destroy(key).send();
System.out.println("destroyed " + destroyed.uniqueIdentifier().text());
```

## Advanced example

Takes a key out of use and destroys it, whatever its state. An *Active* key
cannot be destroyed, so a program that cleans up would have to read the
state first; `retire` does it.

```java
Item reason = Structures.revocationReason(
    RevocationReasonCode.CESSATION_OF_OPERATION, "the customer left");
try {
    client.retire(key, reason).send();
    System.out.println("destroyed");
} catch (KmipServerException refused) {
    // What was done before the refusal stays done.
    System.out.println("not destroyed: " + refused.getMessage());
}
```

`retire` is not an operation of KMIP. It sends up to three, each in its own
message:

1. [Get Attributes](get-attributes.md), to read the *State*.
2. Only if the key is *Active*: [Revoke](revoke.md) with the reason, or, in
   KMIP 3.0 and when the reason is not a compromise,
   [Deactivate](deactivate.md).
3. *Destroy*.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object to destroy. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object. |

## What can go wrong

- **It is still Active**: revoke it first (*Revoke*, or *Deactivate* in 3.0).
- **A pair is two objects**: each key is destroyed with a request of its own.
- **The name may stay taken** by the record of the destroyed object.

## Related

[Revoke](revoke.md), [Deactivate](deactivate.md), [Obliterate](obliterate.md), [Archive](archive.md).

<!-- /generated -->
