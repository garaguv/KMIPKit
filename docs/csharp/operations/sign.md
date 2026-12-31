# Sign (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The program sends the data, or its digest, and gets the signature. The
algorithm is in the *Cryptographic Parameters*: the *Digital Signature
Algorithm*, or the padding and the hash.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Sign` |
| Request | `SignRequest` |
| Response | `SignResponse` |

<!-- /generated -->

## Basic example

Signs with an RSA key, SHA-256 and the padding of PKCS#1 v1.5. The server
computes the digest of the data.

```csharp
var rsa = new CryptographicParameters()
    .WithCryptographicAlgorithm(CryptographicAlgorithm.Rsa)
    .WithPaddingMethod(PaddingMethod.Pkcs1V1_5)
    .WithHashingAlgorithm(HashingAlgorithm.Sha256);
byte[] signed = client.Sign(privateKey, data).WithParameters(rsa).Send().SignatureData!;
Console.WriteLine($"{signed.Length} bytes of signature");
```

## Advanced example

Signs a large file without sending it: the program computes the digest and
the server signs it, with RSA-PSS. The *Digested Data* goes in place of the
data, and the parameters say how it was made.

```csharp
static byte[] SignFile(Client client, string privateKey, string file)
{
    byte[] digest;
    using (FileStream stream = File.OpenRead(file))
    {
        digest = SHA256.HashData(stream);
    }
    Item pss = new CryptographicParameters()
        .WithCryptographicAlgorithm(CryptographicAlgorithm.Rsa)
        .WithPaddingMethod(PaddingMethod.Pss)
        .WithHashingAlgorithm(HashingAlgorithm.Sha256)
        .WithSaltLength(32) // that of the digest
        .WithMaskGenerator(MaskGenerator.Mgf1)
        .WithMaskGeneratorHashingAlgorithm(HashingAlgorithm.Sha256)
        .ToItem();
    return client.Sign(new SignRequest()
        .WithUniqueIdentifier(privateKey)
        .WithCryptographicParameters(pss)
        .WithDigestedData(digest)).SignatureData!;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `CryptographicParameters` | `Item?` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CryptographicParameters`. |
| `Data` | `OperationData?` | *Data* to sign. |
| `DigestedData` | `byte[]?` | *Digested Data*: the digest of the data, instead of the data. |
| `CorrelationValue` | `byte[]?` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `InitIndicator` | `bool?` | *Init Indicator*: this is the first request of a multi-part operation. |
| `FinalIndicator` | `bool?` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `SignatureData` | `byte[]?` | *Signature Data*: the signature. |
| `CorrelationValue` | `byte[]?` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The key is not Active**, or its *Cryptographic Usage Mask* does not have *Sign*.
- **Data and digest are different fields**: a digest given as data is hashed again, and the signature is valid for something else.
- **PSS with only its padding and its hash**: KMIP then has SHA-1 for the mask and a salt of 64 bytes, and most programs expect the hash of the data and a salt as long as its digest. Say the *Mask Generator*, the *Mask Generator Hashing Algorithm* and the *Salt Length* too.
- **The verifier uses other parameters**: PSS and PKCS#1 v1.5 do not verify each other. Say which one in the request.

## Related

[Signature Verify](signature-verify.md), [Create Key Pair](create-key-pair.md), [Hash](hash.md), [Certify](certify.md).

<!-- /generated -->
