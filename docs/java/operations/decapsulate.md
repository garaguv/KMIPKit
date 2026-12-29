# Decapsulate (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

With the private key and what *Encapsulate* gave to send, the server
recovers the shared secret and keeps it as an object, whose identifier
it answers with. It is new in KMIP 3.0.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.decapsulate` |
| Request | `DecapsulateRequest` |
| Response | `DecapsulateResponse` |

<!-- /generated -->

## Basic example

Recovers the secret from the data that came from the other side. The secret
stays in the server: the answer has its identifier.

```java
DecapsulateResponse recovered = client.decapsulate(new DecapsulateRequest()
    .uniqueIdentifier(privateKey)
    .cryptographicParameters(new CryptographicParameters().kemAlgorithm(KemAlgorithm.MLKEM).item())
    .data(data));                                 // what Encapsulate returned
System.out.println("secret " + recovered.uniqueIdentifier().text());
```

## Advanced example

Decrypts a message that came with the encapsulated data: recovers the
secret, derives an AES key from it and uses it. The attributes of the
request say that the secret may be used to derive keys.

```java
static byte[] openMessage(Client client, String privateKey, byte[] encapsulated,
        byte[] ciphertext, byte[] iv, byte[] tag) {
    long now = System.currentTimeMillis() / 1000;
    Id secret = client.decapsulate(new DecapsulateRequest()
        .uniqueIdentifier(privateKey)
        .cryptographicParameters(new CryptographicParameters().kemAlgorithm(KemAlgorithm.MLKEM).item())
        .data(encapsulated)
        .attributes(new Attributes()
            .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.DERIVE_KEY)
            .addDateTime(Tag.ACTIVATION_DATE, now))).uniqueIdentifier();

    Id messageKey = client.deriveKey(new DeriveKeyRequest()
        .objectType(ObjectType.SYMMETRIC_KEY)
        .uniqueIdentifiers(List.of(secret))
        .derivationMethod(DerivationMethod.HKDF)
        .derivationParameters(Item.structure(Tag.DERIVATION_PARAMETERS,
            new CryptographicParameters().hashingAlgorithm(HashingAlgorithm.SHA_256).item(),
            // The sender derives with the same data.
            Item.bytes(Tag.DERIVATION_DATA, "message".getBytes(StandardCharsets.UTF_8))))
        .attributes(new Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
            .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.DECRYPT)
            .addDateTime(Tag.ACTIVATION_DATE, now))).uniqueIdentifier();

    return client.decrypt(messageKey, ciphertext)
        .parameters(new CryptographicParameters()
            .blockCipherMode(BlockCipherMode.GCM)
            .cryptographicAlgorithm(CryptographicAlgorithm.AES)
            .ivLength(96).tagLength(16).item())
        .iv(iv).tag(tag)
        .send().data();
}
```

With ML-KEM, data for another key is not refused: it gives a different
secret, and it is the decryption that fails.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | **Required.** *Unique Identifier* of the private key. |
| `cryptographicParameters` | `Item` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `byte[]` | **Required.** *Data*: the encapsulated secret received from the peer. |
| `attributes` | `Attributes` | *Attributes* of the new secret. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the new secret data. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **An encapsulation for another key may give no error**: ML-KEM answers with a secret that is not the same. Confirm it with the other end, with a *MAC* for example.

## Related

[Encapsulate](encapsulate.md), [Create Key Pair](create-key-pair.md), [Derive Key](derive-key.md).

<!-- /generated -->
