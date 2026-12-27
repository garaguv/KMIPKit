# Revoke (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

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

Takes out of use a key that is no longer needed, with the reason and a
message for whoever looks at it later.

```java
client.revoke(key, Structures.revocationReason(
    RevocationReasonCode.CESSATION_OF_OPERATION, "the 2025 backups were deleted")).send();
int state = client.getAttributes(key)
    .attribute(Tag.STATE)
    .send().attributes().first(Tag.STATE).enumerationValue();
System.out.println(Kmip.valueName(Tag.STATE, state));
```

In KMIP 2.x the key is now *Deactivated*. In KMIP 3.0 *Revoke* always makes
it *Compromised*: for a key that is only no longer needed, use
[Deactivate](deactivate.md).

## Advanced example

Somebody may have copied the key. The reason is *Key Compromise*, and the
*Compromise Occurrence Date* says since when: what was protected before that
date can still be trusted.

```java
static void compromised(Client client, String key, java.time.Instant since) {
    client.revoke(key, Structures.revocationReason(
            RevocationReasonCode.KEY_COMPROMISE, "found in a public repository"))
        .compromisedAt(since)
        .send();

    Attributes now = client.getAttributes(key)
        .attribute(Tag.STATE)
        .attribute(Tag.COMPROMISE_DATE)
        .attribute(Tag.COMPROMISE_OCCURRENCE_DATE)
        .send().attributes();
    if (now.first(Tag.STATE).enumerationValue() != State.COMPROMISED) {
        throw new IllegalStateException("the key is not marked as compromised");
    }
    for (Item attribute : now) {
        System.out.print(attribute.describe());
    }
}
```

The server does not replace the key: make a new one with
[Create](create.md) or [Re-key](re-key.md), and encrypt the data again.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object to revoke. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `revocationReason` | `Item` | *Revocation Reason*. Required in KMIP 2.x. An item with tag `Tag.REVOCATION_REASON`. |
| `compromiseOccurrenceDate` | `Long` | *Compromise Occurrence Date*: when the key was compromised, if that is the reason and it is known; in seconds since the Unix epoch. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object. |

## What can go wrong

- **The reason is required in 2.x** and optional in 3.0.

## Related

[Deactivate](deactivate.md), [Destroy](destroy.md), [Re-key](re-key.md), [Activate](activate.md).

<!-- /generated -->
