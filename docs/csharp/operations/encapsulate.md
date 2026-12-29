# Encapsulate (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The key agreement of ML-KEM and other key encapsulation mechanisms. With
a public key, the server makes a shared secret and an *encapsulation* of
it. The encapsulation is sent to the holder of the private key, who
recovers the same secret with *Decapsulate*.

It is new in KMIP 3.0.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.Encapsulate` |
| Request | `EncapsulateRequest` |
| Response | `EncapsulateResponse` |

<!-- /generated -->

## Basic example

Makes a secret for the holder of an ML-KEM private key. The answer has two
things: the identifier of the secret, which stays in the server, and the
data to send.

```csharp
EncapsulateResponse made = client.Encapsulate(new EncapsulateRequest()
    .WithUniqueIdentifier(publicKey)
    .WithCryptographicParameters(new CryptographicParameters().WithKemAlgorithm(KemAlgorithm.Mlkem).ToItem()));

Id secret = made.UniqueIdentifier!;               // keep: the secret of this side
byte[] encapsulated = made.Data!;                 // send: only the private key opens it
Console.WriteLine($"secret {secret.Text}, {encapsulated.Length} bytes to send");
```

## Advanced example

Two parties, each with its own server, agree on a secret. Ana encapsulates
with the public key of Luis and sends him the data. Both then compute a MAC
over the same text with a key derived from the secret: if the codes are
equal, they have the same secret.

```csharp
static bool Agree(Client ana, string publicKeyOfLuis, Client luis, string privateKeyOfLuis)
{
    Item kem = new CryptographicParameters().WithKemAlgorithm(KemAlgorithm.Mlkem).ToItem();
    // What each side may do with the secret: derive keys from it, at once.
    Attributes forDeriving = new Attributes()
        .AddMask(Tag.CryptographicUsageMask, CryptographicUsageMask.DeriveKey)
        .AddDateTime(Tag.ActivationDate, DateTimeOffset.UtcNow);

    EncapsulateResponse made = ana.Encapsulate(new EncapsulateRequest()
        .WithUniqueIdentifier(publicKeyOfLuis).WithCryptographicParameters(kem).WithAttributes(forDeriving));
    // made.Data travels from Ana to Luis.
    Id received = luis.Decapsulate(new DecapsulateRequest()
        .WithUniqueIdentifier(privateKeyOfLuis).WithCryptographicParameters(kem)
        .WithData(made.Data!).WithAttributes(forDeriving)).UniqueIdentifier!;

    return CryptographicOperations.FixedTimeEquals(
        Confirmation(ana, made.UniqueIdentifier!), Confirmation(luis, received));
}

static byte[] Confirmation(Client client, Id secret)
{
    Id macKey = client.DeriveKey(new DeriveKeyRequest()
        .WithObjectType(ObjectType.SymmetricKey)
        .WithUniqueIdentifiers([secret])
        .WithDerivationMethod(DerivationMethod.Hkdf)
        .WithDerivationParameters(Item.Structure(Tag.DerivationParameters,
            new CryptographicParameters().WithHashingAlgorithm(HashingAlgorithm.Sha256).ToItem(),
            Item.Bytes(Tag.DerivationData, System.Text.Encoding.UTF8.GetBytes("confirmation"))))
        .WithAttributes(new Attributes()
            .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.HmacSha256)
            .AddInteger(Tag.CryptographicLength, 256)
            .AddMask(Tag.CryptographicUsageMask, CryptographicUsageMask.MacGenerate)
            .AddDateTime(Tag.ActivationDate, DateTimeOffset.UtcNow)))
        .UniqueIdentifier!;
    Item hmac = new CryptographicParameters()
        .WithCryptographicAlgorithm(CryptographicAlgorithm.HmacSha256).ToItem();
    return client.Mac(macKey, System.Text.Encoding.UTF8.GetBytes("ana and luis"))
        .WithParameters(hmac).Send().MacData!;
}
```

In a real program each side runs in its own place, and what travels is the
encapsulated data and one of the codes.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | **Required.** *Unique Identifier* of the public key to encapsulate for. |
| `CryptographicParameters` | `Item?` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CryptographicParameters`. |
| `Attributes` | `Attributes?` | *Attributes* of the new secret. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the new secret data. |
| `Data` | `byte[]?` | *Data*: the encapsulated secret, to send to the peer. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The key is not one for encapsulation**: ML-KEM keys are. With RSA, the server has to support RSASVE.
- **The secret is not the encapsulation**: the first one is kept, the second one is sent.

## Related

[Decapsulate](decapsulate.md), [Create Key Pair](create-key-pair.md), [Derive Key](derive-key.md).

<!-- /generated -->
