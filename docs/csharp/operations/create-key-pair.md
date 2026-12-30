# Create Key Pair (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The server generates a key pair, stores both keys as two objects and
answers with both identifiers. Each key has a *Link* to the other.

Attributes are given for both at once (*Common Attributes*) or for each
one: the *Cryptographic Usage Mask* is usually different (*Sign* for the
private key, *Verify* for the public one), and what is given for one key
wins over what is common.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.CreateKeyPair` |
| Request | `CreateKeyPairRequest` |
| Response | `CreateKeyPairResponse` |

<!-- /generated -->

## Basic example

An RSA pair of 3072 bits to sign with: the private key signs and the public
key verifies. The answer has an identifier for each key.

```csharp
CreateKeyPairResponse pair = client.CreateKeyPair(CryptographicAlgorithm.Rsa, 3072)
    .WithUsage(CryptographicUsageMask.Sign, CryptographicUsageMask.Verify)  // private, public
    .Send();
Console.WriteLine($"private key {pair.PrivateKeyUniqueIdentifier!.Text}");
Console.WriteLine($"public key  {pair.PublicKeyUniqueIdentifier!.Text}");
```

`CreateEcKeyPair` and others like it say the usage by what the key is for, and
`.WithActive()` makes it *Active* in the same request: [keys made for one
thing](../keys.md#keys-made-for-one-thing).

## Advanced example

An elliptic curve pair, which makes shorter signatures than RSA. The curve
goes in the *Cryptographic Domain Parameters*. Each key has a name of its
own, so that a program can find the one it needs with [Locate](locate.md).

```csharp
CreateKeyPairResponse ec = client.CreateKeyPair(CryptographicAlgorithm.Ec, 256)
    .WithAttribute(Structures.CryptographicDomainParameters(RecommendedCurve.P256, 0))
    .WithName("invoices-signing", "invoices-verifying")
    .WithUsage(CryptographicUsageMask.Sign, CryptographicUsageMask.Verify)
    .Send();

// Both keys are Pre-Active, and each is activated apart.
client.Activate(ec.PrivateKeyUniqueIdentifier!).Send();
client.Activate(ec.PublicKeyUniqueIdentifier!).Send();

// The public key is what the others need to verify.
Item verifying = client.Get(ec.PublicKeyUniqueIdentifier!)
    .WithKeyFormat(KeyFormatType.X509)
    .Send().Object!;
File.WriteAllBytes("invoices-public.der", client.KeyBytes(verifying));
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `CommonAttributes` | `Attributes?` | *Common Attributes*: for both keys. |
| `PrivateKeyAttributes` | `Attributes?` | *Private Key Attributes*. |
| `PublicKeyAttributes` | `Attributes?` | *Public Key Attributes*. |
| `CommonProtectionStorageMasks` | `IReadOnlyList<uint>?` | *Common Protection Storage Masks*: acceptable storage protections for both keys. |
| `PrivateProtectionStorageMasks` | `IReadOnlyList<uint>?` | *Private Protection Storage Masks*. |
| `PublicProtectionStorageMasks` | `IReadOnlyList<uint>?` | *Public Protection Storage Masks*. |
| `Seed` | `byte[]?` | *Seed* to generate the keys from, for algorithms that allow it. KMIP 3.0. |

## The response

| Field | Type | What it is |
|---|---|---|
| `PrivateKeyUniqueIdentifier` | `Id?` | *Private Key Unique Identifier* of the new private key. |
| `PublicKeyUniqueIdentifier` | `Id?` | *Public Key Unique Identifier* of the new public key. |

## What can go wrong

- **A mask that asks too much**: a private key that signs and a public key that verifies each have their own *Cryptographic Usage Mask*: one mask for both asks each key for what the other does.
- **An elliptic curve is missing**: with EC keys, give the *Recommended Curve* in the *Cryptographic Domain Parameters*. Eviden KMS (formerly Cosmian KMS) 5.30.0 gives an X25519 key for EC with the length 256 and no curve.
- **Neither key can be used yet**: both are made Pre-Active, and each is activated on its own.

## Related

[Activate](activate.md), [Sign](sign.md), [Signature Verify](signature-verify.md), [Certify](certify.md), [Re-key Key Pair](re-key-key-pair.md).

<!-- /generated -->
