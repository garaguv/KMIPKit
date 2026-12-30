# Register (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

For a key, a certificate, a secret or any other object made elsewhere:
the request has the object itself and its attributes, and the answer its
*Unique Identifier*. From then on it is an object of the server like one
made by *Create*.

The server gives the identifier. To keep the one the object had in
another server, with every attribute as it was, use *Import*.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.register` |
| Request | `RegisterRequest` |
| Response | `RegisterResponse` |

<!-- /generated -->

## Basic example

Stores an AES-256 key the program already has, in `material`. `register`
reads the type of the object from the object.

```java
static Id registerKey(Client client, byte[] material) {
    Item object = Structures.symmetricKey(Structures.keyBlock(
        KeyFormatType.RAW, material, CryptographicAlgorithm.AES, 256));
    return client.register(object)
        .name("partner-key")
        .usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
        .send().uniqueIdentifier();
}
```

The program still has its copy of the key. Fill the array with zeros when it
is no longer needed ([secrets](../safety.md#secrets)).

## Advanced example

A certificate and its private key, read from two DER files: what a program
does to move the identity of a service from the disk to the server. The key
is in PKCS#8, not encrypted.

```java
static void registerIdentity(Client client, Path certificateFile, Path keyFile) throws java.io.IOException {
    Id certificate = client.register(
            Structures.certificate(CertificateType.X_509, Files.readAllBytes(certificateFile)))
        .name("web-certificate")
        .send().uniqueIdentifier();

    byte[] pkcs8 = Files.readAllBytes(keyFile);
    try {
        Item object = Structures.privateKey(Structures.keyBlock(
            KeyFormatType.PKCS_8, pkcs8, CryptographicAlgorithm.RSA, 3072));
        Id privateKey = client.register(object)
            .name("web-key")
            .usage(CryptographicUsageMask.SIGN)
            .attribute(Item.bool(Tag.SENSITIVE, true))
            .send().uniqueIdentifier();
        System.out.println("certificate " + certificate.text() + ", key " + privateKey.text());
    } finally {
        Arrays.fill(pkcs8, (byte) 0);
    }
}
```

The algorithm and the length given with the key must be those of the key in
the file.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `objectType` | `int` | **Required.** *Object Type* of the object. Values of `ObjectType`. |
| `attributes` | `Attributes` | *Attributes* to give the object. |
| `object` | `Item` | **Required.** The object. An item whose tag is the type of the object. |
| `protectionStorageMasks` | `List<Integer>` | *Protection Storage Masks*: the acceptable ways of protecting the object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object registered. |

## What can go wrong

- **The object and its attributes disagree**: the algorithm and the length are in the object and in the attributes, and they have to be the same.
- **The key crosses the network**, protected by TLS alone. To protect it further, register it wrapped by a key both ends have.
- **The type is refused**: not every server stores every object type, or every *Key Format Type* (Eviden KMS 5.30.0, formerly Cosmian KMS, stores no *Certificate Request*). *Query* says which types it has.

## Related

[Import](import.md), [Get](get.md), [Create](create.md), [Activate](activate.md).

<!-- /generated -->
