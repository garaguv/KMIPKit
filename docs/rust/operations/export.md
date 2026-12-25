# Export (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

As *Get*, plus every attribute of the object. What it returns is what
*Import* needs to store the object in another server as it was, with the
same identifier.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.export` |
| Request | `ExportRequest` |
| Response | `ExportResponse` |

<!-- /generated -->

## Basic example

This reads an object with all its attributes, and prints some of them.

```rust
use kmipkit::protocol::attributes::Attribute;

let exported = client.export(&key).send()?;
println!("{:?}, {} attributes", exported.object_type, exported.attributes.len());
for attribute in &exported.attributes {
    match attribute {
        Attribute::Name(name) => println!("name: {}", name.value),
        Attribute::State(state) => println!("state: {state}"),
        Attribute::CryptographicLength(bits) => println!("length: {bits} bits"),
        _ => {}
    }
}
```

## Advanced example

This copies a key to another server without having it in clear in the program.
Both servers have the same wrapping key: the first wraps with it, and the
second unwraps with it when it stores the key.

```rust
use kmipkit::Client;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::objects::KeyInformation;
use kmipkit::protocol::operations::KeyWrappingSpecification;
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, EncodingOption, KeyWrapType, WrappingMethod,
};

let mut source = Client::builder("old-kms.example.com").tls(tls.clone()).connect()?;
let mut target = Client::builder("new-kms.example.com").tls(tls).connect()?;

let exported = source
    .export(&key)
    .wrapped_with(KeyWrappingSpecification {
        wrapping_method: WrappingMethod::Encrypt.into(),
        encryption_key_information: Some(KeyInformation {
            unique_identifier: wrapping_key,
            cryptographic_parameters: Some(
                CryptographicParameters::new()
                    .cryptographic_algorithm(CryptographicAlgorithm::Aes)
                    .block_cipher_mode(BlockCipherMode::NISTKeyWrap),
            ),
        }),
        mac_signature_key_information: None,
        attribute_names: Vec::new(),
        encoding_option: Some(EncodingOption::NoEncoding.into()),
    })
    .send()?;
let imported = target
    .import(&key, exported.object)
    .with(|request| {
        request.key_wrap_type = Some(KeyWrapType::NotWrapped.into());    // unwrap and store
        request.attributes = exported.attributes;
    })
    .send()?;
println!("copied as {}", imported.unique_identifier);
```

The wrapping key must have the same identifier on both servers, because the
wrapped key names it.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the object to export. `None`, only in KMIP 2.x, means the ID Placeholder. |
| `key_format_type` | `Option<Enumerated<KeyFormatType>>` | *Key Format Type*: the format to return the key in. |
| `key_wrap_type` | `Option<Enumerated<KeyWrapType>>` | *Key Wrap Type*: whether to return a wrapped key as it was registered or unwrapped. |
| `key_compression_type` | `Option<Enumerated<KeyCompressionType>>` | *Key Compression Type*, for elliptic curve public keys. |
| `key_wrapping_specification` | `Option<KeyWrappingSpecification>` | *Key Wrapping Specification*: wrap the key before returning it. |

## The response

| Field | Type | What it is |
|---|---|---|
| `object_type` | `Enumerated<ObjectType>` | *Object Type* of the object. |
| `unique_identifier` | `Identifier` | *Unique Identifier* of the object. |
| `attributes` | `Vec<Attribute>` | *Attributes*: all those of the object. |
| `object` | `ManagedObject` | The object. |

## What can go wrong

- **The server refuses**: a key that is not *Extractable* is never given.
- **The object is destroyed**: its attributes come back, its key does not.
- **Some attributes mean nothing elsewhere**: a *Link* names an object of the first server.

## Related

[Import](import.md), [Get](get.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
