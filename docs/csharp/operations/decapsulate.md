# Decapsulate (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

With the private key and what *Encapsulate* gave to send, the server
recovers the shared secret and keeps it as an object, whose identifier
it answers with. It is new in KMIP 3.0.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.Decapsulate` |
| Request | `DecapsulateRequest` |
| Response | `DecapsulateResponse` |

<!-- /generated -->

## Basic example

Recovers the secret from the data that came from the other side. The secret
stays in the server: the answer has its identifier.

```csharp
DecapsulateResponse recovered = client.Decapsulate(new DecapsulateRequest()
    .WithUniqueIdentifier(privateKey)
    .WithCryptographicParameters(new CryptographicParameters().WithKemAlgorithm(KemAlgorithm.Mlkem).ToItem())
    .WithData(data));                             // what Encapsulate returned
Console.WriteLine($"secret {recovered.UniqueIdentifier!.Text}");
```

## Advanced example

Decrypts a message that came with the encapsulated data: recovers the
secret, derives an AES key from it and uses it. The attributes of the
request say that the secret may be used to derive keys.

```csharp
static byte[] OpenMessage(Client client, string privateKey, byte[] encapsulated,
    byte[] ciphertext, byte[] iv, byte[] tag)
{
    DateTimeOffset now = DateTimeOffset.UtcNow;
    Id secret = client.Decapsulate(new DecapsulateRequest()
        .WithUniqueIdentifier(privateKey)
        .WithCryptographicParameters(new CryptographicParameters().WithKemAlgorithm(KemAlgorithm.Mlkem).ToItem())
        .WithData(encapsulated)
        .WithAttributes(new Attributes()
            .AddMask(Tag.CryptographicUsageMask, CryptographicUsageMask.DeriveKey)
            .AddDateTime(Tag.ActivationDate, now))).UniqueIdentifier!;

    Id messageKey = client.DeriveKey(new DeriveKeyRequest()
        .WithObjectType(ObjectType.SymmetricKey)
        .WithUniqueIdentifiers([secret])
        .WithDerivationMethod(DerivationMethod.Hkdf)
        .WithDerivationParameters(Item.Structure(Tag.DerivationParameters,
            new CryptographicParameters().WithHashingAlgorithm(HashingAlgorithm.Sha256).ToItem(),
            // The sender derives with the same data.
            Item.Bytes(Tag.DerivationData, System.Text.Encoding.UTF8.GetBytes("message"))))
        .WithAttributes(new Attributes()
            .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
            .AddInteger(Tag.CryptographicLength, 256)
            .AddMask(Tag.CryptographicUsageMask, CryptographicUsageMask.Decrypt)
            .AddDateTime(Tag.ActivationDate, now))).UniqueIdentifier!;

    return client.Decrypt(messageKey, ciphertext)
        .WithParameters(new CryptographicParameters()
            .WithBlockCipherMode(BlockCipherMode.Gcm)
            .WithCryptographicAlgorithm(CryptographicAlgorithm.Aes)
            .WithIvLength(96).WithTagLength(16).ToItem())
        .WithIv(iv).WithTag(tag)
        .Send().Data!;
}
```

With ML-KEM, data for another key is not refused: it gives a different
secret, and it is the decryption that fails.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | **Required.** *Unique Identifier* of the private key. |
| `CryptographicParameters` | `Item?` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CryptographicParameters`. |
| `Data` | `byte[]?` | **Required.** *Data*: the encapsulated secret received from the peer. |
| `Attributes` | `Attributes?` | *Attributes* of the new secret. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the new secret data. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **An encapsulation for another key may give no error**: ML-KEM answers with a secret that is not the same. Confirm it with the other end, with a *MAC* for example.

## Related

[Encapsulate](encapsulate.md), [Create Key Pair](create-key-pair.md), [Derive Key](derive-key.md).

<!-- /generated -->
