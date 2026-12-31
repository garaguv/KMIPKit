# Get Usage Allocation (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

A key with *Usage Limits* may protect only so many bytes or operations.
A program that uses its own copy of the key asks here for a part of what
is left, and the server takes it off the total.

It is not needed when the server does the work: *Encrypt* and *Sign*
take from the limit themselves.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.getUsageAllocation` |
| Request | `GetUsageAllocationRequest` |
| Response | `GetUsageAllocationResponse` |

<!-- /generated -->

## Basic example

Reserves 1000 units of the use that the key has left.

```ts
await client.getUsageAllocation({ uniqueIdentifier: key, usageLimitsCount: 1000 });
console.log('1000 more operations are allowed');
```

The unit (objects or bytes) is the one in the *Usage Limits* of the key.

## Advanced example

A key that may protect 10 000 files, and a program that encrypts them
itself. It reserves the use in blocks, so that it does not ask the server for
each file, and it stops when nothing is left.

```ts
import {
  Attributes,
  CryptographicUsageMask,
  Item,
  KeyPurpose,
  ResultReason,
  ServerError,
  Tag,
  UsageLimitsUnit,
} from 'kmipkit';

const limits = Item.structure(
  Tag.USAGE_LIMITS,
  Item.longInteger(Tag.USAGE_LIMITS_TOTAL, 10_000),
  Item.enumeration(Tag.USAGE_LIMITS_UNIT, UsageLimitsUnit.OBJECT),
);
const limited = (
  await client.createAesKey(256, KeyPurpose.ENCRYPT, {
    usage: CryptographicUsageMask.ENCRYPT,
    attributes: new Attributes(limits),
  })
).uniqueIdentifier;
await client.activate(limited);

const BLOCK = 500;
let reserved = 0;

/** Takes one use from the block, and another block when it ends. */
async function mayEncryptOne(): Promise<boolean> {
  if (reserved === 0) {
    try {
      await client.getUsageAllocation({
        uniqueIdentifier: limited,
        usageLimitsCount: BLOCK,
      });
    } catch (error) {
      if (!(error instanceof ServerError)) throw error;
      if (error.resultReason !== ResultReason.USAGE_LIMIT_EXCEEDED) {
        throw error;
      }
      return false; // spent: it is time for a new key
    }
    reserved = BLOCK;
  }
  reserved -= 1;
  return true;
}

console.log((await mayEncryptOne()) ? 'go on' : 'replace the key');
```

What was reserved and not used is lost if the program stops. A smaller block
loses less and asks more often.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object whose usage is reserved. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `usageLimitsCount` | `number \| bigint` | **Required.** *Usage Limits Count*: the amount to reserve, in the units of the object's *Usage Limits*. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object. |

## What can go wrong

- **The key has no *Usage Limits***: there is nothing to reserve.
- **Not enough is left**: the server refuses, and gives nothing.
- **What is not used is lost**: the server counts all of it as used.

## Related

[Check](check.md), [Encrypt](encrypt.md), [Obtain Lease](obtain-lease.md).

<!-- /generated -->
