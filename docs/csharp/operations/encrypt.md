# Encrypt (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The program sends the data and gets the ciphertext. How it is encrypted
(the mode, the padding, whether the server makes the IV) is in the
*Cryptographic Parameters* of the request or, if it has none, in those
of the key.

What has to be kept with the ciphertext is what *Decrypt* will need: the
IV and, with GCM or another authenticated mode, the tag.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Encrypt` |
| Request | `EncryptRequest` |
| Response | `EncryptResponse` |

<!-- /generated -->

## Basic example

Encrypts with AES in GCM mode. The server makes the IV, and the answer has
the three things needed to decrypt. Store them together; none of them is
secret.

```csharp
Item gcm = new CryptographicParameters()
    .WithBlockCipherMode(BlockCipherMode.Gcm)
    .WithCryptographicAlgorithm(CryptographicAlgorithm.Aes)
    .WithRandomIv(true)
    .WithIvLength(96)
    .WithTagLength(16)
    .ToItem();
EncryptResponse encrypted = client.Encrypt(key, data).WithParameters(gcm).Send();

byte[] ciphertext = encrypted.Data!;
byte[] iv = encrypted.IvCounterNonce!;
byte[] tag = encrypted.AuthenticatedEncryptionTag!;
```

## Advanced example

Encrypts a file that is too large for one message. Each part goes in a
request of its own. The answer to the first one has a *Correlation Value*
that joins the others to it.

```csharp
static Sealed EncryptFile(Client client, string key, string from, string to)
{
    Item gcm = new CryptographicParameters()
        .WithBlockCipherMode(BlockCipherMode.Gcm)
        .WithCryptographicAlgorithm(CryptographicAlgorithm.Aes)
        .WithRandomIv(true).WithIvLength(96).WithTagLength(16)
        .ToItem();
    byte[]? correlation = null;
    byte[]? iv = null;
    using FileStream input = File.OpenRead(from);
    using FileStream output = File.Create(to);
    byte[] part = ReadChunk(input, 1 << 20);
    while (true)
    {
        byte[] next = ReadChunk(input, 1 << 20);
        bool last = next.Length == 0;
        EncryptResponse answer = client.Encrypt(new EncryptRequest()
            .WithUniqueIdentifier(key)
            .WithCryptographicParameters(gcm)
            .WithData(part)
            .WithInitIndicator(correlation is null ? true : null)
            .WithCorrelationValue(correlation)
            .WithFinalIndicator(last ? true : null));
        if (answer.Data is not null)
        {
            output.Write(answer.Data);
        }
        iv ??= answer.IvCounterNonce;
        if (last)
        {
            if (iv is null || answer.AuthenticatedEncryptionTag is not { } tag)
            {
                throw new InvalidDataException("the server did not return the IV and the tag");
            }
            return new Sealed(iv, tag);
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

record Sealed(byte[] Iv, byte[] Tag);
```

Not every server takes data in parts. If it fails halfway, throw away what was
written: without the IV and the tag it cannot be decrypted. Another way for large data is to
encrypt it in the program with a key made for it, and store that key
[wrapped](get.md#advanced-example).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `CryptographicParameters` | `Item?` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CryptographicParameters`. |
| `Data` | `OperationData?` | *Data* to encrypt. |
| `IvCounterNonce` | `byte[]?` | *IV/Counter/Nonce*, if the mode needs one and the server is not asked to generate it. |
| `CorrelationValue` | `byte[]?` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `InitIndicator` | `bool?` | *Init Indicator*: this is the first request of a multi-part operation. |
| `FinalIndicator` | `bool?` | *Final Indicator*: this is the last request of a multi-part operation. |
| `AuthenticatedEncryptionAdditionalData` | `byte[]?` | *Authenticated Encryption Additional Data*: authenticated but not encrypted (AEAD modes). |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `Data` | `byte[]?` | *Data*: the ciphertext. |
| `IvCounterNonce` | `byte[]?` | *IV/Counter/Nonce* the server generated, if it was asked to. |
| `CorrelationValue` | `byte[]?` | *Correlation Value*: to give in the next request of a multi-part operation. |
| `AuthenticatedEncryptionTag` | `byte[]?` | *Authenticated Encryption Tag*, needed to decrypt (AEAD modes). |

## What can go wrong

- **The key is not Active**, or its *Cryptographic Usage Mask* does not have *Encrypt*.
- **The IV or the tag was not kept**: without them the data cannot be decrypted.
- **An IV used twice** with the same key breaks GCM and CTR. Let the server make it (*Random IV*).
- **The data is too large for one message**: send it in parts, or encrypt it with a key of its own and only that key here.
- **The *Usage Limits* of the key are spent**: the server refuses.

## Related

[Decrypt](decrypt.md), [Create](create.md), [Activate](activate.md), [MAC](mac.md).

<!-- /generated -->
