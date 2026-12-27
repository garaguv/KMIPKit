# Get Usage Allocation (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

A key with *Usage Limits* may protect only so many bytes or operations.
A program that uses its own copy of the key asks here for a part of what
is left, and the server takes it off the total.

It is not needed when the server does the work: *Encrypt* and *Sign*
take from the limit themselves.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.GetUsageAllocation` |
| Request | `GetUsageAllocationRequest` |
| Response | `GetUsageAllocationResponse` |

<!-- /generated -->

## Basic example

Reserves 1000 units of what a key may still protect. The unit, bytes or
objects, is in the *Usage Limits* of the key.

```csharp
client.GetUsageAllocation(new GetUsageAllocationRequest()
    .WithUniqueIdentifier(key)
    .WithUsageLimitsCount(1000));
Console.WriteLine("1000 units reserved");
```

The answer has only the identifier. If the server has less left, it refuses
the request and reserves nothing.

## Advanced example

A key for at most 10000 messages, reserved in blocks of 1000. The program
encrypts on its own, so it asks the server once for each block and not once
for each message. When the limit is spent, it needs another key.

```csharp
static Id CreateLimitedKey(Client client) =>
    client.CreateAesKey(256)
        .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
        .WithAttribute(Item.Structure(Tag.UsageLimits,
            Item.LongInteger(Tag.UsageLimitsTotal, 10_000),
            Item.Enumeration(Tag.UsageLimitsUnit, UsageLimitsUnit.Object)))
        .WithAttribute(Item.DateTime(Tag.ActivationDate, DateTimeOffset.UtcNow))
        .Send().UniqueIdentifier!;

// How many more messages the key may encrypt: a block, or 0 if it is spent.
static long ReserveBlock(Client client, Id key)
{
    const long block = 1000;
    try
    {
        client.GetUsageAllocation(new GetUsageAllocationRequest()
            .WithUniqueIdentifier(key).WithUsageLimitsCount(block));
        return block;
    }
    catch (KmipServerException refused) when (refused.ResultReason == ResultReason.UsageLimitExceeded)
    {
        return 0;                                 // time to replace the key
    }
}
```

What was reserved and not used is lost: the server counts it as used.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object whose usage is reserved. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `UsageLimitsCount` | `long` | **Required.** *Usage Limits Count*: the amount to reserve, in the units of the object's *Usage Limits*. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object. |

## What can go wrong

- **The key has no *Usage Limits***: there is nothing to reserve.
- **Not enough is left**: the server refuses, and gives nothing.
- **What is not used is lost**: the server counts all of it as used.

## Related

[Check](check.md), [Encrypt](encrypt.md), [Obtain Lease](obtain-lease.md).

<!-- /generated -->
