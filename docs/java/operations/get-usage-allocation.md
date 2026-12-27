# Get Usage Allocation (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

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

Reserves 1000 units of what a key may still protect. The unit, bytes or
objects, is in the *Usage Limits* of the key.

```java
client.getUsageAllocation(new GetUsageAllocationRequest()
    .uniqueIdentifier(key)
    .usageLimitsCount(1000));
System.out.println("1000 units reserved");
```

The answer has only the identifier. If the server has less left, it refuses
the request and reserves nothing.

## Advanced example

A key for at most 10000 messages, reserved in blocks of 1000. The program
encrypts on its own, so it asks the server once for each block and not once
for each message. When the limit is spent, it needs another key.

```java
static Id createLimitedKey(Client client) {
    return client.createAesKey(256)
        .usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
        .attribute(Item.structure(Tag.USAGE_LIMITS,
            Item.longInteger(Tag.USAGE_LIMITS_TOTAL, 10_000),
            Item.enumeration(Tag.USAGE_LIMITS_UNIT, UsageLimitsUnit.OBJECT)))
        .attribute(Item.dateTime(Tag.ACTIVATION_DATE, System.currentTimeMillis() / 1000))
        .send().uniqueIdentifier();
}

/** How many more messages the key may encrypt: a block, or 0 if it is spent. */
static long reserveBlock(Client client, Id key) {
    final long block = 1000;
    try {
        client.getUsageAllocation(new GetUsageAllocationRequest()
            .uniqueIdentifier(key).usageLimitsCount(block));
        return block;
    } catch (KmipServerException refused) {
        if (refused.resultReason() == ResultReason.USAGE_LIMIT_EXCEEDED) {
            return 0;                             // time to replace the key
        }
        throw refused;
    }
}
```

What was reserved and not used is lost: the server counts it as used.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object whose usage is reserved. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `usageLimitsCount` | `long` | **Required.** *Usage Limits Count*: the amount to reserve, in the units of the object's *Usage Limits*. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object. |

## What can go wrong

- **The key has no *Usage Limits***: there is nothing to reserve.
- **Not enough is left**: the server refuses, and gives nothing.
- **What is not used is lost**: the server counts all of it as used.

## Related

[Check](check.md), [Encrypt](encrypt.md), [Obtain Lease](obtain-lease.md).

<!-- /generated -->
