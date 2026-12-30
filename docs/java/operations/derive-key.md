# Derive Key (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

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
| Call | `client.deriveKey` |
| Request | `DeriveKeyRequest` |
| Response | `DeriveKeyResponse` |

<!-- /generated -->

## Basic example

An AES-256 key from a password, with PBKDF2. The password is stored first as
a *Secret Data* that may be used to derive.

```java
static Id keyFromPassword(Client client, byte[] password, byte[] salt) {
    Id secret = client.register(Structures.secretData(SecretDataType.PASSWORD,
            Structures.keyBlock(KeyFormatType.OPAQUE, password)))
        .usage(CryptographicUsageMask.DERIVE_KEY)
        .send().uniqueIdentifier();
    client.activate(secret).send();

    return client.deriveKey(new DeriveKeyRequest()
        .objectType(ObjectType.SYMMETRIC_KEY)
        .uniqueIdentifiers(List.of(secret))
        .derivationMethod(DerivationMethod.PBKDF2)
        .derivationParameters(Item.structure(Tag.DERIVATION_PARAMETERS,
            new CryptographicParameters().hashingAlgorithm(HashingAlgorithm.SHA_256).item(),
            Item.bytes(Tag.SALT, salt),
            Item.integer(Tag.ITERATION_COUNT, 600_000)))
        .attributes(new Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
            .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK,
                CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)))
        .uniqueIdentifier();
}
```

The salt is random, 16 bytes or more, and different for each password. It is
not secret: store it, because the same key needs the same salt.

## Advanced example

One key for each customer from one master key, with HKDF. Nothing has to be
stored for each customer: the same master key and the same customer always
give the same key. The *Derivation Data* is what makes each key different.

```java
static Id customerKey(Client client, String masterKey, String customer) {
    byte[] info = ("customer-key/v1/" + customer).getBytes(StandardCharsets.UTF_8);
    return client.deriveKey(new DeriveKeyRequest()
        .objectType(ObjectType.SYMMETRIC_KEY)
        .uniqueIdentifiers(List.of(Id.of(masterKey)))
        .derivationMethod(DerivationMethod.HKDF)
        .derivationParameters(Item.structure(Tag.DERIVATION_PARAMETERS,
            new CryptographicParameters().hashingAlgorithm(HashingAlgorithm.SHA_256).item(),
            Item.bytes(Tag.DERIVATION_DATA, info)))
        .attributes(new Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
            .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK,
                CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
            .addName("customer-" + customer)
            .addDateTime(Tag.ACTIVATION_DATE, System.currentTimeMillis() / 1000)))
        .uniqueIdentifier();
}
```

The master key needs *Derive Key* in its *Cryptographic Usage Mask* and must
be active. The other keys cannot be used to find it.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `objectType` | `int` | **Required.** *Object Type* to create: a symmetric key or secret data. Values of `ObjectType`. |
| `uniqueIdentifiers` | `List<Id>` | *Unique Identifier* of each object to derive from; at least one. |
| `derivationMethod` | `int` | **Required.** *Derivation Method*. Values of `DerivationMethod`. |
| `derivationParameters` | `Item` | **Required.** *Derivation Parameters*. An item with tag `Tag.DERIVATION_PARAMETERS`. |
| `attributes` | `Attributes` | *Attributes* of the new object; its length must be among them. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the new object. |

## What can go wrong

- **The base object is refused**: its *Cryptographic Usage Mask* does not have *Derive Key*.
- **The length is missing**: the attributes of the new object have to give its *Cryptographic Length*, and its algorithm if it is a symmetric key.
- **The method is not supported**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 all have PBKDF2, HASH and HMAC; of the three, only Eviden KMS has HKDF.

## Related

[Create](create.md), [Encrypt](encrypt.md), [Hash](hash.md), [MAC](mac.md).

<!-- /generated -->
