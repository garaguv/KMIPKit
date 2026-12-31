# Decrypt (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

It takes the ciphertext and what *Encrypt* gave with it: the same
*Cryptographic Parameters*, the IV and, with an authenticated mode, the
tag and the additional data.

> [!WARNING]
> **Plaintext that comes before the end is not verified.** With the data in
> several requests, a server may give plaintext before it looks at the tag.
> Keep it apart: do not show it, run it or act on it until the last answer
> ends well, and delete all of it if that one is refused. Without a tag (CBC,
> CTR) nothing ever says that the plaintext is right: have the data
> authenticated in another way.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Decrypt` |
| Request | `DecryptRequest` |
| Response | `DecryptResponse` |

<!-- /generated -->

## Basic example

Decrypts what the [basic example of Encrypt](encrypt.md#basic-example) gave:
the ciphertext, the IV and the tag.

```csharp
static byte[] Decrypt(Client client, string key, byte[] ciphertext, byte[] iv, byte[] tag)
{
    Item gcm = new CryptographicParameters()
        .WithBlockCipherMode(BlockCipherMode.Gcm)
        .WithCryptographicAlgorithm(CryptographicAlgorithm.Aes)
        .WithIvLength(96)
        .WithTagLength(16)
        .ToItem();
    return client.Decrypt(key, ciphertext)
        .WithParameters(gcm)
        .WithIv(iv)
        .WithTag(tag)
        .Send().Data!;
}
```

## Advanced example

Data that belongs to somebody: the number of the customer was given as
additional data when encrypting, so the ciphertext of one customer cannot be
passed as that of another. If the ciphertext, the tag or the customer is not
the right one, the server refuses, and there is no plaintext at all.

```csharp
static byte[]? Open(Client client, string key, string customer,
    byte[] ciphertext, byte[] iv, byte[] tag)
{
    Item gcm = new CryptographicParameters()
        .WithBlockCipherMode(BlockCipherMode.Gcm)
        .WithCryptographicAlgorithm(CryptographicAlgorithm.Aes)
        .WithIvLength(96)
        .WithTagLength(16)
        .ToItem();
    try
    {
        return client.Decrypt(key, ciphertext)
            .WithParameters(gcm)
            .WithIv(iv)
            .WithTag(tag)
            .WithAdditionalData(System.Text.Encoding.UTF8.GetBytes(customer))
            .Send().Data!;
    }
    catch (KmipServerException refused) when (refused.ResultReason == ResultReason.CryptographicFailure)
    {
        return null;                              // changed, or of another customer
    }
}
```

KMIP does not say which *Result Reason* a wrong tag gets, of those it gives
*Decrypt* (*Cryptographic Failure* is one). See which one your server gives
before relying on it. To encrypt with additional data, use
`.WithAdditionalData(...)` there too.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `CryptographicParameters` | `Item?` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CryptographicParameters`. |
| `Data` | `OperationData?` | *Data* to decrypt. |
| `IvCounterNonce` | `byte[]?` | *IV/Counter/Nonce* used to encrypt. |
| `CorrelationValue` | `byte[]?` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `InitIndicator` | `bool?` | *Init Indicator*: this is the first request of a multi-part operation. |
| `FinalIndicator` | `bool?` | *Final Indicator*: this is the last request of a multi-part operation. |
| `AuthenticatedEncryptionAdditionalData` | `byte[]?` | *Authenticated Encryption Additional Data* given when encrypting (AEAD modes). |
| `AuthenticatedEncryptionTag` | `byte[]?` | *Authenticated Encryption Tag* returned when encrypting (AEAD modes). |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `Data` | `byte[]?` | *Data*: the plaintext. |
| `CorrelationValue` | `byte[]?` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The parameters are not those it was encrypted with**: with an authenticated mode the server refuses; with another, the result may be nonsense without an error.
- **The *Cryptographic Usage Mask* does not have *Decrypt***.
- **The key was replaced by *Re-key***: the data is still under the old one.

## Related

[Encrypt](encrypt.md), [Get](get.md), [Re-key](re-key.md).

<!-- /generated -->
