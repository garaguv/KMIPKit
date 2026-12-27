# Get (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The server returns the object itself: for a key, its bytes. The request
can ask for another *Key Format Type* (PKCS#8 for a private key, X.509 for a
public one...), and for the key to be wrapped with another key of the server.

A program that uses the server's *Encrypt* or *Sign* does not need it.
Each *Get* is a copy of the key outside the server.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.get` |
| Request | `GetRequest` |
| Response | `GetResponse` |

<!-- /generated -->

## Basic example

This reads a symmetric key and takes its bytes.

```rust
let got = client.get(&key).send()?;
let bytes = got.object.key_bytes().ok_or("the key came wrapped or without its value")?;
println!("{:?}, {} bits", got.object_type, bytes.len() * 8);
```

`got` erases its copy of the key from memory when it is dropped. Do not print
or log `bytes`.

## Advanced example

This reads the key wrapped with another key of the server (AES key wrap, RFC
3394), so it is never in clear outside the server. Use it to give a key to a
program or a device that has the wrapping key.

```rust
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::objects::{KeyInformation, KeyValue};
use kmipkit::protocol::operations::KeyWrappingSpecification;
use kmipkit::spec::{BlockCipherMode, CryptographicAlgorithm, EncodingOption, WrappingMethod};

let specification = KeyWrappingSpecification {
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
    // Wrap the bytes of the key alone, without a KMIP structure around them.
    encoding_option: Some(EncodingOption::NoEncoding.into()),
};
let got = client.get(&key).wrapped_with(specification).send()?;
let block = got.object.key_block().ok_or("the object has no key block")?;
let Some(KeyValue::Wrapped(wrapped)) = &block.key_value else {
    return Err("the server did not wrap the key".into());
};
std::fs::write("key.wrapped", wrapped)?;
```

The wrapping key must be *Active* and have *Wrap Key* in its *Cryptographic
Usage Mask*.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the object to return. `None`, only in KMIP 2.x, means the ID Placeholder. |
| `key_format_type` | `Option<Enumerated<KeyFormatType>>` | *Key Format Type*: the format to return the key in. |
| `key_wrap_type` | `Option<Enumerated<KeyWrapType>>` | *Key Wrap Type*: whether to return a wrapped key as it was registered or unwrapped. |
| `key_compression_type` | `Option<Enumerated<KeyCompressionType>>` | *Key Compression Type*, for elliptic curve public keys. |
| `key_wrapping_specification` | `Option<KeyWrappingSpecification>` | *Key Wrapping Specification*: wrap the key before returning it. |

## The response

| Field | Type | What it is |
|---|---|---|
| `object_type` | `Enumerated<ObjectType>` | *Object Type* of the object. |
| `unique_identifier` | `Identifier` | *Unique Identifier* of the object. |
| `object` | `ManagedObject` | The object. |

## What can go wrong

- **The server refuses**: the key is *Sensitive* or not *Extractable*, and is only given wrapped, or never.
- **The format is not supported**: a server has to return the format the key was registered in; any other conversion is optional.
- **The object is archived**: send *Recover* first. If it is destroyed, its key is gone.
- **The key is now in the program's memory.** What the library erases, and what it cannot, is in the guide of secrets.

## Related

[Export](export.md), [Get Attributes](get-attributes.md), [Locate](locate.md), [Create](create.md), [Encrypt](encrypt.md).

<!-- /generated -->
