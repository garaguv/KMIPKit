# Re-key Key Pair (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

As *Re-key*, for a pair: the request names the private key, and the
answer has the identifiers of the two new keys. Names pass to the new
pair, and links join each key with the one that replaces it.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.re_key_key_pair` |
| Request | `ReKeyKeyPairRequest` |
| Response | `ReKeyKeyPairResponse` |

<!-- /generated -->

## Basic example

This makes a new pair to replace an old one. The request names the old private
key.

```rust
let renewed = client.re_key_key_pair(&private_key).send()?;
println!("new private key: {}", renewed.private_key_unique_identifier);
println!("new public key:  {}", renewed.public_key_unique_identifier);
```

## Advanced example

The new pair may have other attributes. This replaces an RSA pair with a longer
one, activates both keys, and asks for a certificate of the new public key,
because the old certificate is for the old key.

```rust
use kmipkit::client::WithAttributes;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::spec::CertificateType;

let renewed = client
    .re_key_key_pair(&private_key)
    .with(|request| {
        request.common_attributes = Some(vec![Attribute::CryptographicLength(4096)]);
    })
    .send()?;
client.activate(&renewed.private_key_unique_identifier).send()?;
client.activate(&renewed.public_key_unique_identifier).send()?;

let certificate = client
    .certify(&renewed.public_key_unique_identifier)
    .certificate_type(CertificateType::X509)
    .certificate_subject_cn("orders.example.com")
    .send()?
    .unique_identifier;
println!("certificate {certificate}");
```

A server may refuse to change the length: then make a new pair with
[Create Key Pair](create-key-pair.md). To replace a key by a policy, see
[replacing a key](../../agility.md#replacing-a-key).

Keep the old public key and its certificate: they verify what the old private
key signed.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `private_key_unique_identifier` | `Option<Identifier>` | The identifier of the private key of the pair to replace. `None`, only in KMIP 2.x, means the ID Placeholder. |
| `offset` | `Option<u32>` | *Offset*: seconds between the *Initial Date* and the *Activation Date* of the new key pair. |
| `common_attributes` | `Option<Vec<Attribute>>` | *Common Attributes*: for both keys. |
| `private_key_attributes` | `Option<Vec<Attribute>>` | *Private Key Attributes*. |
| `public_key_attributes` | `Option<Vec<Attribute>>` | *Public Key Attributes*. |
| `common_protection_storage_masks` | `Option<Vec<ProtectionStorageMask>>` | *Common Protection Storage Masks*: acceptable storage protections for both keys. |
| `private_protection_storage_masks` | `Option<Vec<ProtectionStorageMask>>` | *Private Protection Storage Masks*. |
| `public_protection_storage_masks` | `Option<Vec<ProtectionStorageMask>>` | *Public Protection Storage Masks*. |

## The response

| Field | Type | What it is |
|---|---|---|
| `private_key_unique_identifier` | `Identifier` | *Private Key Unique Identifier* of the new private key. |
| `public_key_unique_identifier` | `Identifier` | *Public Key Unique Identifier* of the new public key. |

## What can go wrong

- **The certificate is of the old public key**: the new pair needs one of its own (*Certify*).
- **The old public key is still needed** to verify what the old private key signed.
- **The request names the private key**, not the public one.

## Related

[Create Key Pair](create-key-pair.md), [Certify](certify.md), [Re-key](re-key.md), [Re-certify](re-certify.md).

<!-- /generated -->
