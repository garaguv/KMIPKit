# RNG Retrieve (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

Random data from the server's generator. To make a key, use *Create*:
it does not leave the server.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.RngRetrieve` |
| Request | `RngRetrieveRequest` |
| Response | `RngRetrieveResponse` |

<!-- /generated -->

## Basic example

32 random bytes from the generator of the server, for example for a salt.

```csharp
byte[] random = client.RngRetrieve(new RngRetrieveRequest().WithDataLength(32)).Data!;
Console.WriteLine($"{random.Length} random bytes");
```

## Advanced example

Many random bytes, asked for in blocks: a server has a limit for each
request and may return fewer than it was asked for.

```csharp
static byte[] RandomBytes(Client client, int wanted)
{
    const int block = 4096;
    byte[] all = new byte[wanted];
    int have = 0;
    while (have < wanted)
    {
        byte[]? some = client.RngRetrieve(new RngRetrieveRequest()
            .WithDataLength(Math.Min(block, wanted - have))).Data;
        if (some is null || some.Length == 0)
        {
            throw new InvalidOperationException("the server gave no random bytes");
        }
        int take = Math.Min(some.Length, wanted - have);
        Array.Copy(some, 0, all, have, take);
        have += take;
    }
    return all;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `DataLength` | `int` | **Required.** *Data Length*: how many bytes. |

## The response

| Field | Type | What it is |
|---|---|---|
| `Data` | `byte[]?` | *Data*: the random bytes. |

## What can go wrong

- **The length is in bytes**, not in bits.

## Related

[RNG Seed](rng-seed.md), [Create](create.md).

<!-- /generated -->
