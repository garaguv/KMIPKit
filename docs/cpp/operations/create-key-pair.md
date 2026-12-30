# Create Key Pair (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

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

Generate an RSA-2048 key pair using the shortcut. Each key gets a name of its
own: in KMIP a name is of one object only.

```cpp
auto pair = client.create_key_pair(kmipkit::spec::CryptographicAlgorithm::RSA, 2048)
    .name("signing-private", "signing-public")
    .usage(kmipkit::spec::CryptographicUsageMask::Sign,
           kmipkit::spec::CryptographicUsageMask::Verify)
    .send();
```

`create_ec_key_pair` and others like it say the usage by what the key is for,
and `.active()` makes it *Active* in the same request: [keys made for one
thing](../keys.md#keys-made-for-one-thing).

## Advanced example

Generate an ECDSA P-256 key pair with distinct private and public attributes using `CreateKeyPairRequest`:

```cpp
kmipkit::CreateKeyPairRequest req{};
req.common_attributes = kmipkit::Attributes{}
    .cryptographic_algorithm(kmipkit::spec::CryptographicAlgorithm::ECDSA)
    .cryptographic_domain_parameters(kmipkit::spec::RecommendedCurve::P256);
req.private_key_attributes = kmipkit::Attributes{}
    .name("ecdsa-priv")
    .usage(kmipkit::spec::CryptographicUsageMask::Sign)
    .extractable(false);
req.public_key_attributes = kmipkit::Attributes{}
    .name("ecdsa-pub")
    .usage(kmipkit::spec::CryptographicUsageMask::Verify);

auto pair = client.create_key_pair(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `common_attributes` | `std::optional<Attributes>` | *Common Attributes*: for both keys. |
| `private_key_attributes` | `std::optional<Attributes>` | *Private Key Attributes*. |
| `public_key_attributes` | `std::optional<Attributes>` | *Public Key Attributes*. |
| `common_protection_storage_masks` | `std::optional<std::vector<spec::ProtectionStorageMask>>` | *Common Protection Storage Masks*: acceptable storage protections for both keys. |
| `private_protection_storage_masks` | `std::optional<std::vector<spec::ProtectionStorageMask>>` | *Private Protection Storage Masks*. |
| `public_protection_storage_masks` | `std::optional<std::vector<spec::ProtectionStorageMask>>` | *Public Protection Storage Masks*. |
| `seed` | `std::optional<Secret>` | *Seed* to generate the keys from, for algorithms that allow it. KMIP 3.0. |

## The response

| Field | Type | What it is |
|---|---|---|
| `private_key_unique_identifier` | `Id` | *Private Key Unique Identifier* of the new private key. |
| `public_key_unique_identifier` | `Id` | *Public Key Unique Identifier* of the new public key. |

## What can go wrong

- **A mask that asks too much**: a private key that signs and a public key that verifies each have their own *Cryptographic Usage Mask*: one mask for both asks each key for what the other does.
- **An elliptic curve is missing**: with EC keys, give the *Recommended Curve* in the *Cryptographic Domain Parameters*. Eviden KMS (formerly Cosmian KMS) 5.30.0 gives an X25519 key for EC with the length 256 and no curve.
- **Neither key can be used yet**: both are made Pre-Active, and each is activated on its own.

## Related

[Activate](activate.md), [Sign](sign.md), [Signature Verify](signature-verify.md), [Certify](certify.md), [Re-key Key Pair](re-key-key-pair.md).

<!-- /generated -->
