# Decrypt (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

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
| Call | `client.decrypt` |
| Request | `DecryptRequest` |
| Response | `DecryptResponse` |

<!-- /generated -->

## Basic example

Decrypts what the [basic example of Encrypt](encrypt.md#basic-example) gave:
the ciphertext, the IV and the tag.

```java
static byte[] decrypt(Client client, String key, byte[] ciphertext, byte[] iv, byte[] tag) {
    Item gcm = new CryptographicParameters()
        .blockCipherMode(BlockCipherMode.GCM)
        .cryptographicAlgorithm(CryptographicAlgorithm.AES)
        .ivLength(96)
        .tagLength(16)
        .item();
    return client.decrypt(key, ciphertext)
        .parameters(gcm)
        .iv(iv)
        .tag(tag)
        .send().data();
}
```

## Advanced example

Data that belongs to somebody: the number of the customer was given as
additional data when encrypting, so the ciphertext of one customer cannot be
passed as that of another. If the ciphertext, the tag or the customer is not
the right one, the server refuses, and there is no plaintext at all.

```java
static Optional<byte[]> open(Client client, String key, String customer,
        byte[] ciphertext, byte[] iv, byte[] tag) {
    Item gcm = new CryptographicParameters()
        .blockCipherMode(BlockCipherMode.GCM)
        .cryptographicAlgorithm(CryptographicAlgorithm.AES)
        .ivLength(96)
        .tagLength(16)
        .item();
    try {
        return Optional.of(client.decrypt(key, ciphertext)
            .parameters(gcm)
            .iv(iv)
            .tag(tag)
            .additionalData(customer.getBytes(StandardCharsets.UTF_8))
            .send().data());
    } catch (KmipServerException refused) {
        if (refused.resultReason() == ResultReason.CRYPTOGRAPHIC_FAILURE) {
            return Optional.empty();              // changed, or of another customer
        }
        throw refused;                            // the key, the permissions...
    }
}
```

KMIP does not say which *Result Reason* a wrong tag gets, of those it gives
*Decrypt* (*Cryptographic Failure* is one). See which one your server gives
before relying on it. To encrypt with additional data, use
`.additionalData(...)` there too.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographicParameters` | `Item` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `OperationData` | *Data* to decrypt. |
| `ivCounterNonce` | `byte[]` | *IV/Counter/Nonce* used to encrypt. |
| `correlationValue` | `byte[]` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `initIndicator` | `Boolean` | *Init Indicator*: this is the first request of a multi-part operation. |
| `finalIndicator` | `Boolean` | *Final Indicator*: this is the last request of a multi-part operation. |
| `authenticatedEncryptionAdditionalData` | `byte[]` | *Authenticated Encryption Additional Data* given when encrypting (AEAD modes). |
| `authenticatedEncryptionTag` | `byte[]` | *Authenticated Encryption Tag* returned when encrypting (AEAD modes). |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `data` | `byte[]` | *Data*: the plaintext. |
| `correlationValue` | `byte[]` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The parameters are not those it was encrypted with**: with an authenticated mode the server refuses; with another, the result may be nonsense without an error.
- **The *Cryptographic Usage Mask* does not have *Decrypt***.
- **The key was replaced by *Re-key***: the data is still under the old one.

## Related

[Encrypt](encrypt.md), [Get](get.md), [Re-key](re-key.md).

<!-- /generated -->
