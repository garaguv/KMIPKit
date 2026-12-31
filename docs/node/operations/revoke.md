# Revoke (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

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

Takes out of use a key that is no longer needed, and says why.

```ts
import { revocationReason, RevocationReasonCode } from 'kmipkit';

const reason = revocationReason(
  RevocationReasonCode.CESSATION_OF_OPERATION,
  'the contract ended',
);
await client.revoke(key, reason);
```

In KMIP 3.0 use [*Deactivate*](deactivate.md) for this: there, *Revoke* says
that the key is compromised, whatever the reason.

## Advanced example

A laptop with a copy of the key was stolen. The request says since when the
key is not to be trusted (*Compromise Occurrence Date*), so that what was
protected after that moment can be looked at again.

```ts
import { revocationReason, RevocationReasonCode, Tag, valueName } from 'kmipkit';

const stolen = new Date('2026-11-28T18:30:00Z');
const reason = revocationReason(
  RevocationReasonCode.KEY_COMPROMISE,
  'laptop stolen, incident 4711',
);
await client.revoke(key, reason, {
  compromiseOccurrenceDate: Math.floor(stolen.getTime() / 1000),
});

const { attributes } = await client.getAttributes(key, {
  attributeReferences: [Tag.STATE, Tag.COMPROMISE_DATE],
});
const state = attributes.get(Tag.STATE)?.getEnumeration();
if (state != null) console.log('state:', valueName(Tag.STATE, state)); // Compromised
const reported = attributes.get(Tag.COMPROMISE_DATE)?.getDateTime();
if (reported != null) console.log('reported:', new Date(Number(reported) * 1000));
```

The *Compromise Occurrence Date* goes only with a reason that is a
compromise.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object to revoke. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `revocationReason` | `Item \| Given<types.RevocationReason>` | *Revocation Reason*. Required in KMIP 2.x. An item with tag `Tag.REVOCATION_REASON`. |
| `compromiseOccurrenceDate` | `number \| bigint` | *Compromise Occurrence Date*: when the key was compromised, if that is the reason and it is known; in seconds since the Unix epoch. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object. |

## What can go wrong

- **The reason is required in 2.x** and optional in 3.0.

## Related

[Deactivate](deactivate.md), [Destroy](destroy.md), [Re-key](re-key.md), [Activate](activate.md).

<!-- /generated -->
