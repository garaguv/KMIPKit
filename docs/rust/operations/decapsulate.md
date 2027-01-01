# Decapsulate (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

With the private key and what *Encapsulate* gave to send, the server
recovers the shared secret and keeps it as an object, whose identifier
it answers with. It is new in KMIP 3.0.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.decapsulate` |
| Request | `DecapsulateRequest` |
| Response | `DecapsulateResponse` |

<!-- /generated -->

## Basic example

This gets the secret from the data that the other party sent. The secret stays
on the server, and the answer has its identifier.

```rust
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::KemAlgorithm;

let ml_kem = CryptographicParameters::new().kem_algorithm(KemAlgorithm::Mlkem);
let received = std::fs::read("from-the-other-party.bin")?;
let recovered = client.decapsulate(&private_key, received).parameters(ml_kem).send()?;
println!("the secret is {}", recovered.unique_identifier);
```

## Advanced example

The secret is usually not used as it is: an AES key is derived from it. The
request gives the secret what it needs for that, the use *Derive Key* and an
*Activation Date*, and then HKDF makes the AES key.

```rust
use std::time::{SystemTime, UNIX_EPOCH};

use kmipkit::Secret;
use kmipkit::client::WithAttributes;
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters};
use kmipkit::protocol::operations::DerivationParameters;
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, DerivationMethod, KemAlgorithm, ObjectType,
};

let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
let received = std::fs::read("from-the-other-party.bin")?;
let secret = client
    .decapsulate(&private_key, received)
    .parameters(CryptographicParameters::new().kem_algorithm(KemAlgorithm::Mlkem))
    .with(|request| {
        request.attributes = Some(vec![
            Attribute::CryptographicUsageMask(CryptographicUsageMask::DERIVE_KEY),
            Attribute::ActivationDate(now),
        ]);
    })
    .send()?
    .unique_identifier;

let parameters = DerivationParameters::default().with(|made| made.derivation_data = vec![Secret::new(b"file transfer v1".to_vec())]);
let aes_key = client
    .derive_key(ObjectType::SymmetricKey, &secret, DerivationMethod::Hkdf, parameters)
    .cryptographic_algorithm(CryptographicAlgorithm::Aes)
    .cryptographic_length(256)
    .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
    .activation_date(now)
    .send()?
    .unique_identifier;
println!("encrypt with {aes_key}");
```

The other party derives its key in the same way, with the same text in the
*Derivation Data*. HKDF uses SHA-256 when the request does not say another
hash.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | **Required.** *Unique Identifier* of the private key. |
| `cryptographic_parameters` | `Option<CryptographicParameters>` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. |
| `data` | `Secret<Vec<u8>>` | **Required.** *Data*: the encapsulated secret received from the peer. |
| `attributes` | `Option<Vec<Attribute>>` | *Attributes* of the new secret. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the new secret data. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **An encapsulation for another key may give no error**: ML-KEM answers with a secret that is not the same. Confirm it with the other end, with a *MAC* for example.

## Related

[Encapsulate](encapsulate.md), [Create Key Pair](create-key-pair.md), [Derive Key](derive-key.md).

<!-- /generated -->
