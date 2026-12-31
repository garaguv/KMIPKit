# Hash (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

It needs no key: the request has the data and the *Hashing Algorithm*,
in the *Cryptographic Parameters*. The same digest can be computed in
the program; this is for when it has to be made by the server's
cryptographic module.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Hash` |
| Request | `HashRequest` |
| Response | `HashResponse` |

<!-- /generated -->

## Basic example

The SHA-256 of some data, computed by the server. The algorithm goes in the
*Cryptographic Parameters*; there is no key.

```csharp
Item sha256 = new CryptographicParameters().WithHashingAlgorithm(HashingAlgorithm.Sha256).ToItem();
byte[] digest = client.Hash(new HashRequest()
    .WithCryptographicParameters(sha256)
    .WithData(data)).Data!;
Console.WriteLine(Convert.ToHexString(digest));
```

## Advanced example

The digest of a file, sent in parts. Useful when the digest has to come from
the server, for example because its cryptographic module is certified. If
not, `System.Security.Cryptography.SHA256` does it without sending the file.

```csharp
static byte[] HashFile(Client client, string file)
{
    Item sha256 = new CryptographicParameters().WithHashingAlgorithm(HashingAlgorithm.Sha256).ToItem();
    byte[]? correlation = null;
    using FileStream input = File.OpenRead(file);
    byte[] part = ReadChunk(input, 1 << 20);
    while (true)
    {
        byte[] next = ReadChunk(input, 1 << 20);
        bool last = next.Length == 0;
        HashResponse answer = client.Hash(new HashRequest()
            .WithCryptographicParameters(sha256)
            .WithData(part)
            .WithInitIndicator(correlation is null ? true : null)
            .WithCorrelationValue(correlation)
            .WithFinalIndicator(last ? true : null));
        if (last)
        {
            return answer.Data!;
        }
        correlation = answer.CorrelationValue
            ?? throw new InvalidDataException("the server does not take data in parts");
        part = next;
    }
}

static byte[] ReadChunk(Stream stream, int size)
{
    byte[] buffer = new byte[size];
    int read = stream.ReadAtLeast(buffer, size, throwOnEndOfStream: false);
    return read == size ? buffer : buffer[..read];
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `CryptographicParameters` | `Item?` | **Required.** *Cryptographic Parameters*: the hashing algorithm. An item with tag `Tag.CryptographicParameters`. |
| `Data` | `OperationData?` | *Data* to hash. |
| `CorrelationValue` | `byte[]?` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `InitIndicator` | `bool?` | *Init Indicator*: this is the first request of a multi-part operation. |
| `FinalIndicator` | `bool?` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `Data` | `byte[]?` | *Data*: the digest. |
| `CorrelationValue` | `byte[]?` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The algorithm is missing**: here it is required.
- **The data crosses the network** to be hashed: for much data, hash it in the program.

## Related

[Sign](sign.md), [MAC](mac.md).

<!-- /generated -->
