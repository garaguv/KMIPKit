# Obtain Lease (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

For a program that keeps a copy of a key: the answer says for how long
it may use it (*Lease Time*) and when the object last changed. When the
time is over, the copy is not used until another lease is obtained.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.ObtainLease` |
| Request | `ObtainLeaseRequest` |
| Response | `ObtainLeaseResponse` |

<!-- /generated -->

## Basic example

Asks for how long the program may use its copy of a key, and when the key
last changed.

```csharp
ObtainLeaseResponse lease = client.Send(new ObtainLeaseRequest().WithUniqueIdentifier(key));
Console.WriteLine($"the copy may be used for {lease.LeaseTime} seconds");
Console.WriteLine($"last change: {DateTimeOffset.FromUnixTimeSeconds(lease.LastChangeDate)}");
```

## Advanced example

A copy of a key in memory that follows the rules of the server. While the
lease lasts the copy is used as it is. When it ends, the program asks for
another, and reads the key again only if it changed.

```csharp
sealed class LeasedKey
{
    private readonly object _sync = new();
    private readonly string _id;
    private byte[]? _material;
    private long _changed;
    private long _endsAtMs;                         // of Environment.TickCount64

    public LeasedKey(string id) => _id = id;

    public byte[] Bytes(Client client)
    {
        lock (_sync)
        {
            if (_material is not null && Environment.TickCount64 < _endsAtMs)
            {
                return _material;
            }
            long askedAtMs = Environment.TickCount64;
            ObtainLeaseResponse lease = client.Send(
                new ObtainLeaseRequest().WithUniqueIdentifier(_id));
            if (_material is null || lease.LastChangeDate != _changed)
            {
                _material = client.KeyBytes(client.Get(_id).Send().Object!);
                _changed = lease.LastChangeDate;
            }
            // 0 is no limit: this still looks for changes once an hour.
            _endsAtMs = askedAtMs + (lease.LeaseTime == 0 ? 3600 : lease.LeaseTime) * 1000L;
            if (Environment.TickCount64 >= _endsAtMs)
            {
                throw new InvalidOperationException("the lease ended before the key arrived");
            }
            return _material;
        }
    }
}
```

If *Obtain Lease* fails, `Bytes` throws: without a lease the copy must not
be used.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object to lease. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object. |
| `LeaseTime` | `uint` | *Lease Time*: how long the client may use the object, in seconds. |
| `LastChangeDate` | `long` | *Last Change Date*: when the object or its attributes last changed, in seconds since the Unix epoch. |

## What can go wrong

- **A lease of zero is not a refusal**: it means there is no limit.
- **The object changed**: if the *Last Change Date* is later than the copy, read the object again.
- **Nobody enforces it**: keeping to the lease is up to the program.

## Related

[Get](get.md), [Check](check.md), [Get Usage Allocation](get-usage-allocation.md).

<!-- /generated -->
