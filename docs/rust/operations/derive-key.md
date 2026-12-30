# Derive Key (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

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

This makes an AES-256 key from a password with PBKDF2. The password is first
stored as *Secret Data* that may derive keys.

```rust
use kmipkit::client::WithAttributes;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::objects::{KeyBlock, ManagedObject, SecretData};
use kmipkit::protocol::operations::DerivationParameters;
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, DerivationMethod, HashingAlgorithm,
    ObjectType, SecretDataType,
};

let password = std::env::var("BACKUP_PASSWORD")?.into_bytes();
let secret = SecretData::new(SecretDataType::Password, KeyBlock::opaque(password));
let password_id = client
    .register(ManagedObject::SecretData(secret))
    .usage(CryptographicUsageMask::DERIVE_KEY)
    .send()?
    .unique_identifier;
client.activate(&password_id).send()?;

let salt = client.rng_retrieve(16).send()?.data.to_vec();
let parameters = DerivationParameters {
    cryptographic_parameters: Some(
        CryptographicParameters::new().hashing_algorithm(HashingAlgorithm::Sha256),
    ),
    salt: Some(salt.clone()),
    iteration_count: Some(600_000),
    ..DerivationParameters::default()
};
let derived = client
    .derive_key(ObjectType::SymmetricKey, &password_id, DerivationMethod::Pbkdf2, parameters)
    .cryptographic_algorithm(CryptographicAlgorithm::Aes)
    .cryptographic_length(256)
    .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
    .send()?;
println!("derived {}", derived.unique_identifier);
```

Keep the salt: the same password, salt and number of iterations give the same
key again.

## Advanced example

With HKDF, one master key gives a different key for each customer. The
customer's name goes in the *Derivation Data*, so the same name gives the same
key again, and there is one secret to protect instead of one per customer.

```rust
use kmipkit::Secret;
use kmipkit::client::WithAttributes;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::operations::DerivationParameters;
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, DerivationMethod, HashingAlgorithm,
    ObjectType,
};

let master_key = key;    // its Cryptographic Usage Mask has Derive Key
for customer in ["acme", "globex"] {
    let parameters = DerivationParameters {
        cryptographic_parameters: Some(
            CryptographicParameters::new().hashing_algorithm(HashingAlgorithm::Sha256),
        ),
        derivation_data: vec![Secret::new(format!("customer:{customer}").into_bytes())],
        ..DerivationParameters::default()
    };
    let derived = client
        .derive_key(ObjectType::SymmetricKey, &master_key, DerivationMethod::Hkdf, parameters)
        .name(format!("customer-{customer}"))
        .cryptographic_algorithm(CryptographicAlgorithm::Aes)
        .cryptographic_length(256)
        .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
        .send()?;
    println!("{customer}: {}", derived.unique_identifier);
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `object_type` | `Enumerated<ObjectType>` | **Required.** *Object Type* to create: a symmetric key or secret data. |
| `unique_identifiers` | `Vec<Identifier>` | *Unique Identifier* of each object to derive from; at least one. |
| `derivation_method` | `Enumerated<DerivationMethod>` | **Required.** *Derivation Method*. |
| `derivation_parameters` | `DerivationParameters` | **Required.** *Derivation Parameters*. |
| `attributes` | `Vec<Attribute>` | *Attributes* of the new object; its length must be among them. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the new object. |

## What can go wrong

- **The base object is refused**: its *Cryptographic Usage Mask* does not have *Derive Key*.
- **The length is missing**: the attributes of the new object have to give its *Cryptographic Length*, and its algorithm if it is a symmetric key.
- **The method is not supported**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 all have PBKDF2, HASH and HMAC; of the three, only Eviden KMS has HKDF.

## Related

[Create](create.md), [Encrypt](encrypt.md), [Hash](hash.md), [MAC](mac.md).

<!-- /generated -->
