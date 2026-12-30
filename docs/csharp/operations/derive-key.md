# Derive Key (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The server computes a new key from one or more objects it holds, with a
*Derivation Method* (PBKDF2, HKDF, HMAC, a hash, encryption...), stores
it and answers with its identifier. Neither the base nor the result
leaves the server.

The same base and the same parameters give the same key, so the
parameters (salt, iterations, derivation data) are what to keep if it
has to be derived again.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.DeriveKey` |
| Request | `DeriveKeyRequest` |
| Response | `DeriveKeyResponse` |

<!-- /generated -->

## Basic example

An AES-256 key from a password, with PBKDF2. The password is stored first as
a *Secret Data* that may be used to derive.

```csharp
static Id KeyFromPassword(Client client, byte[] password, byte[] salt)
{
    Id secret = client.Register(Structures.SecretData(SecretDataType.Password,
            Structures.KeyBlock(KeyFormatType.Opaque, password)))
        .WithUsage(CryptographicUsageMask.DeriveKey)
        .Send().UniqueIdentifier!;
    client.Activate(secret).Send();

    return client.DeriveKey(new DeriveKeyRequest()
        .WithObjectType(ObjectType.SymmetricKey)
        .WithUniqueIdentifiers([secret])
        .WithDerivationMethod(DerivationMethod.Pbkdf2)
        .WithDerivationParameters(Item.Structure(Tag.DerivationParameters,
            new CryptographicParameters().WithHashingAlgorithm(HashingAlgorithm.Sha256).ToItem(),
            Item.Bytes(Tag.Salt, salt),
            Item.Integer(Tag.IterationCount, 600_000)))
        .WithAttributes(new Attributes()
            .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
            .AddInteger(Tag.CryptographicLength, 256)
            .AddMask(Tag.CryptographicUsageMask,
                CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)))
        .UniqueIdentifier!;
}
```

The salt is random, 16 bytes or more, and different for each password. It is
not secret: store it, because the same key needs the same salt.

## Advanced example

One key for each customer from one master key, with HKDF. Nothing has to be
stored for each customer: the same master key and the same customer always
give the same key. The *Derivation Data* is what makes each key different.

```csharp
static Id CustomerKey(Client client, string masterKey, string customer)
{
    byte[] info = System.Text.Encoding.UTF8.GetBytes($"customer-key/v1/{customer}");
    return client.DeriveKey(new DeriveKeyRequest()
        .WithObjectType(ObjectType.SymmetricKey)
        .WithUniqueIdentifiers([Id.Of(masterKey)])
        .WithDerivationMethod(DerivationMethod.Hkdf)
        .WithDerivationParameters(Item.Structure(Tag.DerivationParameters,
            new CryptographicParameters().WithHashingAlgorithm(HashingAlgorithm.Sha256).ToItem(),
            Item.Bytes(Tag.DerivationData, info)))
        .WithAttributes(new Attributes()
            .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
            .AddInteger(Tag.CryptographicLength, 256)
            .AddMask(Tag.CryptographicUsageMask,
                CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
            .AddName($"customer-{customer}")
            .AddDateTime(Tag.ActivationDate, DateTimeOffset.UtcNow)))
        .UniqueIdentifier!;
}
```

The master key needs *Derive Key* in its *Cryptographic Usage Mask* and must
be active. The other keys cannot be used to find it.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `ObjectType` | `uint` | **Required.** *Object Type* to create: a symmetric key or secret data. Values of `ObjectType`. |
| `UniqueIdentifiers` | `IReadOnlyList<Id>?` | *Unique Identifier* of each object to derive from; at least one. |
| `DerivationMethod` | `uint` | **Required.** *Derivation Method*. Values of `DerivationMethod`. |
| `DerivationParameters` | `Item?` | **Required.** *Derivation Parameters*. An item with tag `Tag.DerivationParameters`. |
| `Attributes` | `Attributes?` | *Attributes* of the new object; its length must be among them. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the new object. |

## What can go wrong

- **The base object is refused**: its *Cryptographic Usage Mask* does not have *Derive Key*.
- **The length is missing**: the attributes of the new object have to give its *Cryptographic Length*, and its algorithm if it is a symmetric key.
- **The method is not supported**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 all have PBKDF2, HASH and HMAC; of the three, only Eviden KMS has HKDF.

## Related

[Create](create.md), [Encrypt](encrypt.md), [Hash](hash.md), [MAC](mac.md).

<!-- /generated -->
