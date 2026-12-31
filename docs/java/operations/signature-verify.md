# Signature Verify (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

The answer has a *Validity Indicator*: valid, invalid or unknown. That
is the result. The operation succeeds also when the signature is not
valid.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.signatureVerify` |
| Request | `SignatureVerifyRequest` |
| Response | `SignatureVerifyResponse` |

<!-- /generated -->

## Basic example

Checks a signature made as in the [basic example of
Sign](sign.md#basic-example), with the same parameters.

```java
Item rsa = new CryptographicParameters()
    .cryptographicAlgorithm(CryptographicAlgorithm.RSA)
    .paddingMethod(PaddingMethod.PKCS1_V1_5)
    .hashingAlgorithm(HashingAlgorithm.SHA_256)
    .item();
SignatureVerifyResponse verified = client.signatureVerify(publicKey, data, signature)
    .parameters(rsa)
    .send();
boolean valid = verified.validityIndicator() == ValidityIndicator.VALID;
System.out.println(valid ? "the signature is good" : "do not trust it");
```

A signature that does not match is not an exception: always read the
*Validity Indicator*.

## Advanced example

Checks the RSA-PSS signature of a large file from its digest, and tells
apart the three ways it can end: the signature is bad, the server cannot say,
or the request failed.

```java
static String verifyDigest(Client client, String publicKey, byte[] sha256, byte[] signature) {
    Item pss = new CryptographicParameters()
        .cryptographicAlgorithm(CryptographicAlgorithm.RSA)
        .paddingMethod(PaddingMethod.PSS)
        .hashingAlgorithm(HashingAlgorithm.SHA_256)
        .saltLength(32) // that of the digest
        .maskGenerator(MaskGenerator.MGF1)
        .maskGeneratorHashingAlgorithm(HashingAlgorithm.SHA_256)
        .item();
    int validity;
    try {
        validity = client.signatureVerify(new SignatureVerifyRequest()
            .uniqueIdentifier(publicKey)
            .cryptographicParameters(pss)
            .digestedData(sha256)
            .signatureData(signature)).validityIndicator();
    } catch (KmipException failure) {
        // Nothing is known of the signature: a lost connection, a key that
        // may not verify, parameters the server does not have.
        return "not checked: " + failure.getMessage();
    }
    return switch (validity) {
        case ValidityIndicator.VALID -> "good";
        case ValidityIndicator.INVALID -> "bad: the file or the signature was changed";
        default -> "the server cannot say";       // Unknown
    };
}
```

Only `good` means that the file may be trusted.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographicParameters` | `Item` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `OperationData` | *Data* that was signed. |
| `digestedData` | `byte[]` | *Digested Data*: the digest of the data, instead of the data. |
| `signatureData` | `byte[]` | *Signature Data*: the signature to verify. |
| `correlationValue` | `byte[]` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `initIndicator` | `Boolean` | *Init Indicator*: this is the first request of a multi-part operation. |
| `finalIndicator` | `Boolean` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `validityIndicator` | `int` | *Validity Indicator*: valid, invalid or unknown. Values of `ValidityIndicator`; 0 if absent. |
| `data` | `byte[]` | *Data* recovered from the signature, for signature schemes with recovery. |
| `correlationValue` | `byte[]` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **Looking only at whether the call failed**: an invalid signature is a successful answer that says *Invalid*.
- **The parameters are not those it was signed with**: the answer is *Invalid*, with nothing that says why.
- **The key given is the private one**: it is verified with the public key.

## Related

[Sign](sign.md), [Create Key Pair](create-key-pair.md), [Validate](validate.md).

<!-- /generated -->
