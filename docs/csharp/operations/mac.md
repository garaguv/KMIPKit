# MAC (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

It proves that who made the code had the key, and that the data has not
changed. The algorithm (HMAC-SHA256...) is in the *Cryptographic
Parameters* or is that of the key.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Mac` |
| Request | `MacRequest` |
| Response | `MacResponse` |

<!-- /generated -->

## Basic example

Computes an HMAC with SHA-256 over the data. Whoever may use the key can
check that the data did not change.

```csharp
var hmac = new CryptographicParameters()
    .WithCryptographicAlgorithm(CryptographicAlgorithm.HmacSha256);
byte[] code = client.Mac(key, data).WithParameters(hmac).Send().MacData!;
Console.WriteLine($"{code.Length} bytes");          // 32
```

The key needs *MAC Generate* in its *Cryptographic Usage Mask*.

## Advanced example

The same for data that arrives little by little, as a stream from the
network. The program never has it all in memory, and the code is in the
answer to the last part.

```csharp
static byte[] MacOf(Client client, string key, Stream stream)
{
    Item hmac = new CryptographicParameters()
        .WithCryptographicAlgorithm(CryptographicAlgorithm.HmacSha256)
        .ToItem();
    byte[]? correlation = null;
    byte[] part = ReadChunk(stream, 1 << 20);
    while (true)
    {
        byte[] next = ReadChunk(stream, 1 << 20);
        bool last = next.Length == 0;
        MacResponse answer = client.Send(new MacRequest()
            .WithUniqueIdentifier(key)
            .WithCryptographicParameters(hmac)
            .WithData(part)
            .WithInitIndicator(correlation is null ? true : null)
            .WithCorrelationValue(correlation)
            .WithFinalIndicator(last ? true : null));
        if (last)
        {
            return answer.MacData!;
        }
        correlation = answer.CorrelationValue
            ?? throw new InvalidDataException("the server does not take data in parts");
        part = next;
    }
}

static byte[] ReadChunk(Stream stream, int maxBytes)
{
    byte[] buffer = new byte[maxBytes];
    int read = stream.ReadAtLeast(buffer, maxBytes, throwOnEndOfStream: false);
    return read == maxBytes ? buffer : buffer[..read];
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `CryptographicParameters` | `Item?` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CryptographicParameters`. |
| `Data` | `OperationData?` | *Data* to authenticate. |
| `CorrelationValue` | `byte[]?` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `InitIndicator` | `bool?` | *Init Indicator*: this is the first request of a multi-part operation. |
| `FinalIndicator` | `bool?` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `MacData` | `byte[]?` | *MAC Data*: the code. |
| `CorrelationValue` | `byte[]?` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The key is not Active**, or its *Cryptographic Usage Mask* does not have *MAC Generate*.
- **No algorithm**: neither the request nor the key says which one.

## Related

[MAC Verify](mac-verify.md), [Hash](hash.md), [Sign](sign.md).

<!-- /generated -->
