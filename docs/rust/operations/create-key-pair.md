# Create Key Pair (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The server generates a key pair, stores both keys as two objects and
answers with both identifiers. Each key has a *Link* to the other.

Attributes are given for both at once (*Common Attributes*) or for each
one: the *Cryptographic Usage Mask* is usually different (*Sign* for the
private key, *Verify* for the public one), and what is given for one key
wins over what is common.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.create_key_pair` |
| Request | `CreateKeyPairRequest` |
| Response | `CreateKeyPairResponse` |

<!-- /generated -->

## Basic example

This creates an RSA pair of 3072 bits. The private key signs and the public
key verifies.

```rust
use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask};

let pair = client
    .create_key_pair(CryptographicAlgorithm::Rsa, 3072)
    .usage(CryptographicUsageMask::SIGN, CryptographicUsageMask::VERIFY)
    .send()?;
println!("private key: {}", pair.private_key_unique_identifier);
println!("public key:  {}", pair.public_key_unique_identifier);
```

`create_ec_key_pair` and others like it say the usage by what the key is for,
and `.active()` makes it *Active* in the same request: [keys made for one
thing](../keys.md#keys-made-for-one-thing).

## Advanced example

An elliptic curve pair needs the curve, in the *Cryptographic Domain
Parameters*. Here each key also has a name of its own, so that a program can
find one or the other with *Locate*.

```rust
use kmipkit::client::WithAttributes;
use kmipkit::protocol::attributes::CryptographicDomainParameters;
use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask, RecommendedCurve};

let pair = client
    .create_key_pair(CryptographicAlgorithm::Ec, 256)
    .cryptographic_domain_parameters(CryptographicDomainParameters::curve(
        RecommendedCurve::P256,
    ))
    .name("orders-private", "orders-public")
    .usage(CryptographicUsageMask::SIGN, CryptographicUsageMask::VERIFY)
    .send()?;

// Both keys have to be Active before they are used.
client.activate(&pair.private_key_unique_identifier).send()?;
client.activate(&pair.public_key_unique_identifier).send()?;
```

An attribute given with `.attribute(...)`, or with a method such as
`.cryptographic_domain_parameters(...)`, is for both keys.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `common_attributes` | `Option<Vec<Attribute>>` | *Common Attributes*: for both keys. |
| `private_key_attributes` | `Option<Vec<Attribute>>` | *Private Key Attributes*. |
| `public_key_attributes` | `Option<Vec<Attribute>>` | *Public Key Attributes*. |
| `common_protection_storage_masks` | `Option<Vec<ProtectionStorageMask>>` | *Common Protection Storage Masks*: acceptable storage protections for both keys. |
| `private_protection_storage_masks` | `Option<Vec<ProtectionStorageMask>>` | *Private Protection Storage Masks*. |
| `public_protection_storage_masks` | `Option<Vec<ProtectionStorageMask>>` | *Public Protection Storage Masks*. |
| `seed` | `Option<Secret<Vec<u8>>>` | *Seed* to generate the keys from, for algorithms that allow it. KMIP 3.0. |

## The response

| Field | Type | What it is |
|---|---|---|
| `private_key_unique_identifier` | `Identifier` | *Private Key Unique Identifier* of the new private key. |
| `public_key_unique_identifier` | `Identifier` | *Public Key Unique Identifier* of the new public key. |

## What can go wrong

- **A mask that asks too much**: a private key that signs and a public key that verifies each have their own *Cryptographic Usage Mask*: one mask for both asks each key for what the other does.
- **An elliptic curve is missing**: with EC keys, give the *Recommended Curve* in the *Cryptographic Domain Parameters*. Eviden KMS (formerly Cosmian KMS) 5.30.0 gives an X25519 key for EC with the length 256 and no curve.
- **Neither key can be used yet**: both are made Pre-Active, and each is activated on its own.

## Related

[Activate](activate.md), [Sign](sign.md), [Signature Verify](signature-verify.md), [Certify](certify.md), [Re-key Key Pair](re-key-key-pair.md).

<!-- /generated -->
