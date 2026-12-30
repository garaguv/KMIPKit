# Register (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

For a key, a certificate, a secret or any other object made elsewhere:
the request has the object itself and its attributes, and the answer its
*Unique Identifier*. From then on it is an object of the server like one
made by *Create*.

The server gives the identifier. To keep the one the object had in
another server, with every attribute as it was, use *Import*.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.register` |
| Request | `RegisterRequest` |
| Response | `RegisterResponse` |

<!-- /generated -->

## Basic example

This stores an AES-256 key that the program already has, with a name and its
uses.

```rust
use kmipkit::protocol::objects::{KeyBlock, ManagedObject};
use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask};

let key_bytes = data;    // the 32 bytes of the key
let block = KeyBlock::raw(key_bytes, CryptographicAlgorithm::Aes, 256);
let registered = client
    .register(ManagedObject::SymmetricKey(block))
    .name("old-backups")
    .usage(CryptographicUsageMask::DECRYPT)
    .send()?;
println!("stored as {}", registered.unique_identifier);
```

## Advanced example

This stores a private key and its certificate, read from two DER files: the
key in PKCS#8 and the certificate in X.509. Use it to move to the server the
identity of a service that has had it in files.

```rust
use kmipkit::protocol::objects::{Certificate, KeyBlock, ManagedObject};
use kmipkit::spec::{
    CertificateType, CryptographicAlgorithm, CryptographicUsageMask, KeyFormatType,
};

let key_der = std::fs::read("service-key.der")?;
let block = KeyBlock::new(KeyFormatType::Pkcs8, key_der)
    .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
    .cryptographic_length(3072);
let private_key = client
    .register(ManagedObject::PrivateKey(block))
    .name("service-key")
    .usage(CryptographicUsageMask::SIGN)
    .send()?
    .unique_identifier;

let certificate_der = std::fs::read("service-certificate.der")?;
let certificate = client
    .register(ManagedObject::Certificate(Certificate::new(
        CertificateType::X509,
        certificate_der,
    )))
    .name("service-certificate")
    .usage(CryptographicUsageMask::VERIFY)
    .send()?
    .unique_identifier;
println!("key {private_key}, certificate {certificate}");
```

A PEM file has the same bytes in Base64: convert it to DER first.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `object_type` | `Enumerated<ObjectType>` | **Required.** *Object Type* of the object. |
| `attributes` | `Vec<Attribute>` | *Attributes* to give the object. |
| `object` | `ManagedObject` | **Required.** The object. |
| `protection_storage_masks` | `Option<Vec<ProtectionStorageMask>>` | *Protection Storage Masks*: the acceptable ways of protecting the object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the object registered. |

## What can go wrong

- **The object and its attributes disagree**: the algorithm and the length are in the object and in the attributes, and they have to be the same.
- **The key crosses the network**, protected by TLS alone. To protect it further, register it wrapped by a key both ends have.
- **The type is refused**: not every server stores every object type, or every *Key Format Type* (Eviden KMS 5.30.0, formerly Cosmian KMS, stores no *Certificate Request*). *Query* says which types it has.

## Related

[Import](import.md), [Get](get.md), [Create](create.md), [Activate](activate.md).

<!-- /generated -->
