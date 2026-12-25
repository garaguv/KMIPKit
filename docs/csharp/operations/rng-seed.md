# RNG Seed (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The answer says how many bytes were used. A server may ignore the seed
and answer zero, which is not an error.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.RngSeed` |
| Request | `RngSeedRequest` |
| Response | `RngSeedResponse` |

<!-- /generated -->

## Basic example

Gives the generator of the server some bytes from a source of this machine,
and reads how many it used.

```csharp
byte[] seed = RandomNumberGenerator.GetBytes(32);
int used = client.RngSeed(new RngSeedRequest().WithData(seed)).DataLength;
Console.WriteLine($"the server used {used} of {seed.Length} bytes");
```

## Advanced example

Mixes in the bytes of a hardware generator before asking for random bytes,
where a rule of the organization asks for it. A server may use only part of
the seed, or none, and that is not an error: its own generator is enough.

```csharp
static byte[] SeedAndRetrieve(Client client, byte[] fromHardware, int length)
{
    byte[] left = fromHardware;
    while (left.Length > 0)
    {
        int used = client.RngSeed(new RngSeedRequest().WithData(left)).DataLength;
        if (used <= 0)
        {
            Console.WriteLine("the server does not take more seed");
            break;
        }
        left = left[Math.Min(used, left.Length)..];
    }
    return client.RngRetrieve(new RngRetrieveRequest().WithDataLength(length)).Data!;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `Data` | `byte[]?` | **Required.** *Data*: the seed material. |

## The response

| Field | Type | What it is |
|---|---|---|
| `DataLength` | `int` | *Data Length*: how many bytes of it the server used. |

## What can go wrong

- **Zero bytes used**: the server does not take seeds from clients.

## Related

[RNG Retrieve](rng-retrieve.md).

<!-- /generated -->
