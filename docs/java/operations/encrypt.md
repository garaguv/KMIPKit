# Encrypt (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

The program sends the data and gets the ciphertext. How it is encrypted
(the mode, the padding, whether the server makes the IV) is in the
*Cryptographic Parameters* of the request or, if it has none, in those
of the key.

What has to be kept with the ciphertext is what *Decrypt* will need: the
IV and, with GCM or another authenticated mode, the tag.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.encrypt` |
| Request | `EncryptRequest` |
| Response | `EncryptResponse` |

<!-- /generated -->

## Basic example

Encrypts with AES in GCM mode. The server makes the IV, and the answer has
the three things needed to decrypt. Store them together; none of them is
secret.

```java
Item gcm = new CryptographicParameters()
    .blockCipherMode(BlockCipherMode.GCM)
    .cryptographicAlgorithm(CryptographicAlgorithm.AES)
    .randomIv(true)
    .ivLength(96)
    .tagLength(16)
    .item();
EncryptResponse encrypted = client.encrypt(key, data).parameters(gcm).send();

byte[] ciphertext = encrypted.data();
byte[] iv = encrypted.ivCounterNonce();
byte[] tag = encrypted.authenticatedEncryptionTag();
```

## Advanced example

Encrypts a file that is too large for one message. Each part goes in a
request of its own. The answer to the first one has a *Correlation Value*
that joins the others to it.

```java
static Sealed encryptFile(Client client, String key, Path from, Path to) throws java.io.IOException {
    Item gcm = new CryptographicParameters()
        .blockCipherMode(BlockCipherMode.GCM)
        .cryptographicAlgorithm(CryptographicAlgorithm.AES)
        .randomIv(true).ivLength(96).tagLength(16)
        .item();
    byte[] correlation = null;
    byte[] iv = null;
    try (var in = Files.newInputStream(from); var out = Files.newOutputStream(to)) {
        byte[] part = in.readNBytes(1 << 20);
        while (true) {
            byte[] next = in.readNBytes(1 << 20);
            boolean last = next.length == 0;
            EncryptResponse answer = client.encrypt(new EncryptRequest()
                .uniqueIdentifier(key)
                .cryptographicParameters(gcm)
                .data(part)
                .initIndicator(correlation == null ? true : null)
                .correlationValue(correlation)
                .finalIndicator(last ? true : null));
            if (answer.data() != null) {
                out.write(answer.data());
            }
            if (iv == null) {
                iv = answer.ivCounterNonce();
            }
            if (last) {
                if (iv == null || answer.authenticatedEncryptionTag() == null) {
                    throw new java.io.IOException("the server did not return the IV and the tag");
                }
                return new Sealed(iv, answer.authenticatedEncryptionTag());
            }
            correlation = answer.correlationValue();
            if (correlation == null) {
                throw new java.io.IOException("the server does not take data in parts");
            }
            part = next;
        }
    }
}

record Sealed(byte[] iv, byte[] tag) {}
```

Not every server takes data in parts. If it fails halfway, throw away what was
written: without the IV and the tag it cannot be decrypted. Another way for large data is to
encrypt it in the program with a key made for it, and store that key
[wrapped](get.md#advanced-example).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographicParameters` | `Item` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `OperationData` | *Data* to encrypt. |
| `ivCounterNonce` | `byte[]` | *IV/Counter/Nonce*, if the mode needs one and the server is not asked to generate it. |
| `correlationValue` | `byte[]` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `initIndicator` | `Boolean` | *Init Indicator*: this is the first request of a multi-part operation. |
| `finalIndicator` | `Boolean` | *Final Indicator*: this is the last request of a multi-part operation. |
| `authenticatedEncryptionAdditionalData` | `byte[]` | *Authenticated Encryption Additional Data*: authenticated but not encrypted (AEAD modes). |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `data` | `byte[]` | *Data*: the ciphertext. |
| `ivCounterNonce` | `byte[]` | *IV/Counter/Nonce* the server generated, if it was asked to. |
| `correlationValue` | `byte[]` | *Correlation Value*: to give in the next request of a multi-part operation. |
| `authenticatedEncryptionTag` | `byte[]` | *Authenticated Encryption Tag*, needed to decrypt (AEAD modes). |

## What can go wrong

- **The key is not Active**, or its *Cryptographic Usage Mask* does not have *Encrypt*.
- **The IV or the tag was not kept**: without them the data cannot be decrypted.
- **An IV used twice** with the same key breaks GCM and CTR. Let the server make it (*Random IV*).
- **The data is too large for one message**: send it in parts, or encrypt it with a key of its own and only that key here.
- **The *Usage Limits* of the key are spent**: the server refuses.

## Related

[Decrypt](decrypt.md), [Create](create.md), [Activate](activate.md), [MAC](mac.md).

<!-- /generated -->
