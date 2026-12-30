# Create Key Pair (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

The server generates a key pair, stores both keys as two objects and
answers with both identifiers. Each key has a *Link* to the other.

Attributes are given for both at once (*Common Attributes*) or for each
one: the *Cryptographic Usage Mask* is usually different (*Sign* for the
private key, *Verify* for the public one), and what is given for one key
wins over what is common.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.createKeyPair` |
| Request | `CreateKeyPairRequest` |
| Response | `CreateKeyPairResponse` |

<!-- /generated -->

## Basic example

An RSA pair of 3072 bits to sign with: the private key signs and the public
key verifies. The answer has an identifier for each key.

```java
CreateKeyPairResponse pair = client.createKeyPair(CryptographicAlgorithm.RSA, 3072)
    .usage(CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY)  // private, public
    .send();
System.out.println("private key " + pair.privateKeyUniqueIdentifier().text());
System.out.println("public key  " + pair.publicKeyUniqueIdentifier().text());
```

`createEcKeyPair` and others like it say the usage by what the key is for, and
`.active()` makes it *Active* in the same request: [keys made for one
thing](../keys.md#keys-made-for-one-thing).

## Advanced example

An elliptic curve pair, which makes shorter signatures than RSA. The curve
goes in the *Cryptographic Domain Parameters*. Each key has a name of its
own, so that a program can find the one it needs with [Locate](locate.md).

```java
CreateKeyPairResponse ec = client.createKeyPair(CryptographicAlgorithm.EC, 256)
    .attribute(Structures.cryptographicDomainParameters(RecommendedCurve.P_256, 0))
    .name("invoices-signing", "invoices-verifying")
    .usage(CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY)
    .send();

// Both keys are Pre-Active, and each is activated apart.
client.activate(ec.privateKeyUniqueIdentifier()).send();
client.activate(ec.publicKeyUniqueIdentifier()).send();

// The public key is what the others need to verify.
Item verifying = client.get(ec.publicKeyUniqueIdentifier())
    .keyFormat(KeyFormatType.X_509)
    .send().object();
Files.write(Path.of("invoices-public.der"), client.keyBytes(verifying));
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `commonAttributes` | `Attributes` | *Common Attributes*: for both keys. |
| `privateKeyAttributes` | `Attributes` | *Private Key Attributes*. |
| `publicKeyAttributes` | `Attributes` | *Public Key Attributes*. |
| `commonProtectionStorageMasks` | `List<Integer>` | *Common Protection Storage Masks*: acceptable storage protections for both keys. |
| `privateProtectionStorageMasks` | `List<Integer>` | *Private Protection Storage Masks*. |
| `publicProtectionStorageMasks` | `List<Integer>` | *Public Protection Storage Masks*. |
| `seed` | `byte[]` | *Seed* to generate the keys from, for algorithms that allow it. KMIP 3.0. |

## The response

| Field | Type | What it is |
|---|---|---|
| `privateKeyUniqueIdentifier` | `Id` | *Private Key Unique Identifier* of the new private key. |
| `publicKeyUniqueIdentifier` | `Id` | *Public Key Unique Identifier* of the new public key. |

## What can go wrong

- **A mask that asks too much**: a private key that signs and a public key that verifies each have their own *Cryptographic Usage Mask*: one mask for both asks each key for what the other does.
- **An elliptic curve is missing**: with EC keys, give the *Recommended Curve* in the *Cryptographic Domain Parameters*. Eviden KMS (formerly Cosmian KMS) 5.30.0 gives an X25519 key for EC with the length 256 and no curve.
- **Neither key can be used yet**: both are made Pre-Active, and each is activated on its own.

## Related

[Activate](activate.md), [Sign](sign.md), [Signature Verify](signature-verify.md), [Certify](certify.md), [Re-key Key Pair](re-key-key-pair.md).

<!-- /generated -->
