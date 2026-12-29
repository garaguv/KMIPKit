# Encapsulate (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

The key agreement of ML-KEM and other key encapsulation mechanisms. With
a public key, the server makes a shared secret and an *encapsulation* of
it. The encapsulation is sent to the holder of the private key, who
recovers the same secret with *Decapsulate*.

It is new in KMIP 3.0.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.encapsulate` |
| Request | `EncapsulateRequest` |
| Response | `EncapsulateResponse` |

<!-- /generated -->

## Basic example

Makes a secret for the holder of an ML-KEM private key. The answer has two
things: the identifier of the secret, which stays in the server, and the
data to send.

```java
EncapsulateResponse made = client.encapsulate(new EncapsulateRequest()
    .uniqueIdentifier(publicKey)
    .cryptographicParameters(new CryptographicParameters().kemAlgorithm(KemAlgorithm.MLKEM).item()));

Id secret = made.uniqueIdentifier();              // keep: the secret of this side
byte[] encapsulated = made.data();                // send: only the private key opens it
System.out.println("secret " + secret.text() + ", " + encapsulated.length + " bytes to send");
```

## Advanced example

Two parties, each with its own server, agree on a secret. Ana encapsulates
with the public key of Luis and sends him the data. Both then compute a MAC
over the same text with a key derived from the secret: if the codes are
equal, they have the same secret.

```java
static boolean agree(Client ana, String publicKeyOfLuis, Client luis, String privateKeyOfLuis) {
    Item kem = new CryptographicParameters().kemAlgorithm(KemAlgorithm.MLKEM).item();
    // What each side may do with the secret: derive keys from it, at once.
    Attributes forDeriving = new Attributes()
        .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.DERIVE_KEY)
        .addDateTime(Tag.ACTIVATION_DATE, System.currentTimeMillis() / 1000);

    EncapsulateResponse made = ana.encapsulate(new EncapsulateRequest()
        .uniqueIdentifier(publicKeyOfLuis).cryptographicParameters(kem).attributes(forDeriving));
    // made.data() travels from Ana to Luis.
    Id received = luis.decapsulate(new DecapsulateRequest()
        .uniqueIdentifier(privateKeyOfLuis).cryptographicParameters(kem)
        .data(made.data()).attributes(forDeriving)).uniqueIdentifier();

    return java.security.MessageDigest.isEqual(
        confirmation(ana, made.uniqueIdentifier()), confirmation(luis, received));
}

static byte[] confirmation(Client client, Id secret) {
    Id macKey = client.deriveKey(new DeriveKeyRequest()
        .objectType(ObjectType.SYMMETRIC_KEY)
        .uniqueIdentifiers(List.of(secret))
        .derivationMethod(DerivationMethod.HKDF)
        .derivationParameters(Item.structure(Tag.DERIVATION_PARAMETERS,
            new CryptographicParameters().hashingAlgorithm(HashingAlgorithm.SHA_256).item(),
            Item.bytes(Tag.DERIVATION_DATA, "confirmation".getBytes(StandardCharsets.UTF_8))))
        .attributes(new Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.HMAC_SHA256)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
            .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.MAC_GENERATE)
            .addDateTime(Tag.ACTIVATION_DATE, System.currentTimeMillis() / 1000)))
        .uniqueIdentifier();
    Item hmac = new CryptographicParameters()
        .cryptographicAlgorithm(CryptographicAlgorithm.HMAC_SHA256).item();
    return client.mac(macKey, "ana and luis".getBytes(StandardCharsets.UTF_8))
        .parameters(hmac).send().macData();
}
```

In a real program each side runs in its own place, and what travels is the
encapsulated data and one of the codes.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | **Required.** *Unique Identifier* of the public key to encapsulate for. |
| `cryptographicParameters` | `Item` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `attributes` | `Attributes` | *Attributes* of the new secret. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the new secret data. |
| `data` | `byte[]` | *Data*: the encapsulated secret, to send to the peer. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The key is not one for encapsulation**: ML-KEM keys are. With RSA, the server has to support RSASVE.
- **The secret is not the encapsulation**: the first one is kept, the second one is sent.

## Related

[Decapsulate](decapsulate.md), [Create Key Pair](create-key-pair.md), [Derive Key](derive-key.md).

<!-- /generated -->
