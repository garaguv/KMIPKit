# Sign (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

The program sends the data, or its digest, and gets the signature. The
algorithm is in the *Cryptographic Parameters*: the *Digital Signature
Algorithm*, or the padding and the hash.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.sign` |
| Request | `SignRequest` |
| Response | `SignResponse` |

<!-- /generated -->

## Basic example

Signs with an RSA key, SHA-256 and the padding of PKCS#1 v1.5. The server
computes the digest of the data.

```java
Item rsa = new CryptographicParameters()
    .cryptographicAlgorithm(CryptographicAlgorithm.RSA)
    .paddingMethod(PaddingMethod.PKCS1_V1_5)
    .hashingAlgorithm(HashingAlgorithm.SHA_256)
    .item();
byte[] signed = client.sign(privateKey, data).parameters(rsa).send().signatureData();
System.out.println(signed.length + " bytes of signature");
```

## Advanced example

Signs a large file without sending it: the program computes the digest and
the server signs it, with RSA-PSS. The *Digested Data* goes in place of the
data, and the parameters say how it was made.

```java
static byte[] signFile(Client client, String privateKey, Path file)
        throws java.io.IOException, java.security.GeneralSecurityException {
    var sha256 = java.security.MessageDigest.getInstance("SHA-256");
    try (var in = Files.newInputStream(file)) {
        byte[] part = new byte[64 * 1024];
        for (int read = in.read(part); read >= 0; read = in.read(part)) {
            sha256.update(part, 0, read);
        }
    }
    Item pss = new CryptographicParameters()
        .cryptographicAlgorithm(CryptographicAlgorithm.RSA)
        .paddingMethod(PaddingMethod.PSS)
        .hashingAlgorithm(HashingAlgorithm.SHA_256)
        .saltLength(32) // that of the digest
        .maskGenerator(MaskGenerator.MGF1)
        .maskGeneratorHashingAlgorithm(HashingAlgorithm.SHA_256)
        .item();
    return client.sign(new SignRequest()
        .uniqueIdentifier(privateKey)
        .cryptographicParameters(pss)
        .digestedData(sha256.digest())).signatureData();
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographicParameters` | `Item` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `OperationData` | *Data* to sign. |
| `digestedData` | `byte[]` | *Digested Data*: the digest of the data, instead of the data. |
| `correlationValue` | `byte[]` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `initIndicator` | `Boolean` | *Init Indicator*: this is the first request of a multi-part operation. |
| `finalIndicator` | `Boolean` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `signatureData` | `byte[]` | *Signature Data*: the signature. |
| `correlationValue` | `byte[]` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The key is not Active**, or its *Cryptographic Usage Mask* does not have *Sign*.
- **Data and digest are different fields**: a digest given as data is hashed again, and the signature is valid for something else.
- **PSS with only its padding and its hash**: KMIP then has SHA-1 for the mask and a salt of 64 bytes, and most programs expect the hash of the data and a salt as long as its digest. Say the *Mask Generator*, the *Mask Generator Hashing Algorithm* and the *Salt Length* too.
- **The verifier uses other parameters**: PSS and PKCS#1 v1.5 do not verify each other. Say which one in the request.

## Related

[Signature Verify](signature-verify.md), [Create Key Pair](create-key-pair.md), [Hash](hash.md), [Certify](certify.md).

<!-- /generated -->
