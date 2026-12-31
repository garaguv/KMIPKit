# Signature Verify (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The answer has a *Validity Indicator*: valid, invalid or unknown. That
is the result. The operation succeeds also when the signature is not
valid.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.SignatureVerify` |
| Request | `SignatureVerifyRequest` |
| Response | `SignatureVerifyResponse` |

<!-- /generated -->

## Basic example

Checks a signature made as in the [basic example of
Sign](sign.md#basic-example), with the same parameters.

```csharp
var rsa = new CryptographicParameters()
    .WithCryptographicAlgorithm(CryptographicAlgorithm.Rsa)
    .WithPaddingMethod(PaddingMethod.Pkcs1V1_5)
    .WithHashingAlgorithm(HashingAlgorithm.Sha256);
SignatureVerifyResponse verified = client.SignatureVerify(publicKey, data, signature)
    .WithParameters(rsa)
    .Send();
bool valid = verified.ValidityIndicator == ValidityIndicator.Valid;
Console.WriteLine(valid ? "the signature is good" : "do not trust it");
```

A signature that does not match is not an exception: always read the
*Validity Indicator*.

## Advanced example

Checks the RSA-PSS signature of a large file from its digest, and tells
apart the three ways it can end: the signature is bad, the server cannot say,
or the request failed.

```csharp
static string VerifyDigest(Client client, string publicKey, byte[] sha256, byte[] signature)
{
    Item pss = new CryptographicParameters()
        .WithCryptographicAlgorithm(CryptographicAlgorithm.Rsa)
        .WithPaddingMethod(PaddingMethod.Pss)
        .WithHashingAlgorithm(HashingAlgorithm.Sha256)
        .WithSaltLength(32) // that of the digest
        .WithMaskGenerator(MaskGenerator.Mgf1)
        .WithMaskGeneratorHashingAlgorithm(HashingAlgorithm.Sha256)
        .ToItem();
    uint validity;
    try
    {
        validity = client.SignatureVerify(new SignatureVerifyRequest()
            .WithUniqueIdentifier(publicKey)
            .WithCryptographicParameters(pss)
            .WithDigestedData(sha256)
            .WithSignatureData(signature)).ValidityIndicator;
    }
    catch (KmipException failure)
    {
        // Nothing is known of the signature: a lost connection, a key that
        // may not verify, parameters the server does not have.
        return $"not checked: {failure.Message}";
    }
    return validity switch
    {
        ValidityIndicator.Valid => "good",
        ValidityIndicator.Invalid => "bad: the file or the signature was changed",
        _ => "the server cannot say",               // Unknown
    };
}
```

Only `good` means that the file may be trusted.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `CryptographicParameters` | `Item?` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CryptographicParameters`. |
| `Data` | `OperationData?` | *Data* that was signed. |
| `DigestedData` | `byte[]?` | *Digested Data*: the digest of the data, instead of the data. |
| `SignatureData` | `byte[]?` | *Signature Data*: the signature to verify. |
| `CorrelationValue` | `byte[]?` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `InitIndicator` | `bool?` | *Init Indicator*: this is the first request of a multi-part operation. |
| `FinalIndicator` | `bool?` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `ValidityIndicator` | `uint` | *Validity Indicator*: valid, invalid or unknown. Values of `ValidityIndicator`; 0 if absent. |
| `Data` | `byte[]?` | *Data* recovered from the signature, for signature schemes with recovery. |
| `CorrelationValue` | `byte[]?` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **Looking only at whether the call failed**: an invalid signature is a successful answer that says *Invalid*.
- **The parameters are not those it was signed with**: the answer is *Invalid*, with nothing that says why.
- **The key given is the private one**: it is verified with the public key.

## Related

[Sign](sign.md), [Create Key Pair](create-key-pair.md), [Validate](validate.md).

<!-- /generated -->
