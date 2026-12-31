# Derive Key (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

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
| Call | `client.derive_key` |
| Request | `DeriveKeyRequest` |
| Response | `DeriveKeyResponse` |

<!-- /generated -->

## Basic example

Derive a 256-bit AES key with PBKDF2 from a key or a secret that the server has, which must have
the usage *Derive Key*:

```cpp
kmipkit::DeriveKeyRequest req{};
req.object_type = kmipkit::spec::ObjectType::SymmetricKey;
req.unique_identifiers = {kmipkit::Id::of(key)};
req.derivation_method = kmipkit::spec::DerivationMethod::PBKDF2;
req.derivation_parameters = kmipkit::Item::structure(
    kmipkit::spec::Tag::DerivationParameters,
    {
        kmipkit::Item::bytes(kmipkit::spec::Tag::Salt, salt),
        kmipkit::Item::integer(kmipkit::spec::Tag::IterationCount, 600000),
    });
req.attributes = kmipkit::Attributes{}
    .cryptographic_algorithm(kmipkit::spec::CryptographicAlgorithm::AES)
    .cryptographic_length(256);

auto res = client.derive_key(req);
```

## Advanced example

Derive a key with HMAC-SHA256 specifying cryptographic parameters and usage mask on the derived key:

```cpp
kmipkit::DeriveKeyRequest req{};
req.object_type = kmipkit::spec::ObjectType::SymmetricKey;
req.unique_identifiers = {kmipkit::Id::of(key)};
req.derivation_method = kmipkit::spec::DerivationMethod::HMAC;
req.derivation_parameters = kmipkit::Item::structure(
    kmipkit::spec::Tag::DerivationParameters,
    {
        kmipkit::Structures::cryptographic_parameters(
            kmipkit::CryptographicParameters{.hashing_algorithm = kmipkit::spec::HashingAlgorithm::SHA256}),
        kmipkit::Item::bytes(kmipkit::spec::Tag::DerivationData, data),
    });
req.attributes = kmipkit::Attributes{}
    .name("derived-aes-256")
    .cryptographic_algorithm(kmipkit::spec::CryptographicAlgorithm::AES)
    .cryptographic_length(256)
    .usage(
        kmipkit::spec::CryptographicUsageMask::Encrypt
            | kmipkit::spec::CryptographicUsageMask::Decrypt);

auto res = client.derive_key(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `object_type` | `spec::ObjectType` | **Required.** *Object Type* to create: a symmetric key or secret data. Values of `ObjectType`. |
| `unique_identifiers` | `std::vector<Id>` | *Unique Identifier* of each object to derive from; at least one. |
| `derivation_method` | `spec::DerivationMethod` | **Required.** *Derivation Method*. Values of `DerivationMethod`. |
| `derivation_parameters` | `Item` | **Required.** *Derivation Parameters*. An item with tag `Tag::DerivationParameters`. |
| `attributes` | `Attributes` | *Attributes* of the new object; its length must be among them. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the new object. |

## What can go wrong

- **The base object is refused**: its *Cryptographic Usage Mask* does not have *Derive Key*.
- **The length is missing**: the attributes of the new object have to give its *Cryptographic Length*, and its algorithm if it is a symmetric key.
- **The method is not supported**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 all have PBKDF2, HASH and HMAC; of the three, only Eviden KMS has HKDF.

## Related

[Create](create.md), [Encrypt](encrypt.md), [Hash](hash.md), [MAC](mac.md).

<!-- /generated -->
