# Re-key Key Pair (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

As *Re-key*, for a pair: the request names the private key, and the
answer has the identifiers of the two new keys. Names pass to the new
pair, and links join each key with the one that replaces it.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.reKeyKeyPair` |
| Request | `ReKeyKeyPairRequest` |
| Response | `ReKeyKeyPairResponse` |

<!-- /generated -->

## Basic example

Replaces a pair, given its private key. The answer has the identifiers of
both new keys.

```java
ReKeyKeyPairResponse renewed = client.reKeyKeyPair(privateKey).send();
System.out.println("private key " + renewed.privateKeyUniqueIdentifier().text());
System.out.println("public key  " + renewed.publicKeyUniqueIdentifier().text());
```

## Advanced example

Goes from a pair of RSA keys to a longer one, and asks for a certificate for
the new public key. The attributes in the request are the ones that change;
the others are those of the old pair.

```java
static Id renewIdentity(Client client, String privateKey) {
    ReKeyKeyPairResponse pair = client.send(new ReKeyKeyPairRequest()
        .privateKeyUniqueIdentifier(privateKey)
        .commonAttributes(new Attributes().addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 4096)));

    int length = client.getAttributes(pair.publicKeyUniqueIdentifier())
        .attribute(Tag.CRYPTOGRAPHIC_LENGTH)
        .send().attributes().first(Tag.CRYPTOGRAPHIC_LENGTH).integerValue();
    if (length != 4096) {
        throw new IllegalStateException("the new pair has " + length + " bits");
    }

    // The old certificate is for the old public key.
    return client.certify(pair.publicKeyUniqueIdentifier())
        .attribute(Item.enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509))
        .attribute(Item.text(Tag.CERTIFICATE_SUBJECT_CN, "invoices.example.com"))
        .send().uniqueIdentifier();
}
```

A server may refuse to change the length. Then create a new pair with
[Create Key Pair](create-key-pair.md).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `privateKeyUniqueIdentifier` | `Id` | The identifier of the private key of the pair to replace. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `offset` | `Integer` | *Offset*: seconds between the *Initial Date* and the *Activation Date* of the new key pair. |
| `commonAttributes` | `Attributes` | *Common Attributes*: for both keys. |
| `privateKeyAttributes` | `Attributes` | *Private Key Attributes*. |
| `publicKeyAttributes` | `Attributes` | *Public Key Attributes*. |
| `commonProtectionStorageMasks` | `List<Integer>` | *Common Protection Storage Masks*: acceptable storage protections for both keys. |
| `privateProtectionStorageMasks` | `List<Integer>` | *Private Protection Storage Masks*. |
| `publicProtectionStorageMasks` | `List<Integer>` | *Public Protection Storage Masks*. |

## The response

| Field | Type | What it is |
|---|---|---|
| `privateKeyUniqueIdentifier` | `Id` | *Private Key Unique Identifier* of the new private key. |
| `publicKeyUniqueIdentifier` | `Id` | *Public Key Unique Identifier* of the new public key. |

## What can go wrong

- **The certificate is of the old public key**: the new pair needs one of its own (*Certify*).
- **The old public key is still needed** to verify what the old private key signed.
- **The request names the private key**, not the public one.

## Related

[Create Key Pair](create-key-pair.md), [Certify](certify.md), [Re-key](re-key.md), [Re-certify](re-certify.md).

<!-- /generated -->
