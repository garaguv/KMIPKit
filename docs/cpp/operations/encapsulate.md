# Encapsulate (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

The key agreement of ML-KEM and other key encapsulation mechanisms. With
a public key, the server makes a shared secret and an *encapsulation* of
it. The encapsulation is sent to the holder of the private key, who
recovers the same secret with *Decapsulate*.

It is new in KMIP 3.0.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.encapsulate` |
| Request | `EncapsulateRequest` |
| Response | `EncapsulateResponse` |

<!-- /generated -->

## Basic example

Encapsulate a fresh shared secret for a KEM public key on a KMIP 3.0 server:

```cpp
kmipkit::EncapsulateRequest req{};
req.unique_identifier = kmipkit::Id::of(public_key);
auto res = client.encapsulate(req);
// Send res.data (ciphertext) to the holder of the private key
```

## Advanced example

Encapsulate with ML-KEM parameters (the key decides the parameter set), and give the shared secret
that the server keeps a name and the usage *Derive Key*:

```cpp
kmipkit::EncapsulateRequest req{};
req.unique_identifier = kmipkit::Id::of(public_key);
req.cryptographic_parameters = kmipkit::Structures::cryptographic_parameters(
    kmipkit::CryptographicParameters{.kem_algorithm = kmipkit::spec::KEMAlgorithm::MLKEM});
req.attributes = kmipkit::Attributes{}
    .name("kem-shared-secret")
    .usage(kmipkit::spec::CryptographicUsageMask::DeriveKey);

auto res = client.encapsulate(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | **Required.** *Unique Identifier* of the public key to encapsulate for. |
| `cryptographic_parameters` | `std::optional<Item>` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag::CryptographicParameters`. |
| `attributes` | `std::optional<Attributes>` | *Attributes* of the new secret. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the new secret data. |
| `data` | `Secret` | *Data*: the encapsulated secret, to send to the peer. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The key is not one for encapsulation**: ML-KEM keys are. With RSA, the server has to support RSASVE.
- **The secret is not the encapsulation**: the first one is kept, the second one is sent.

## Related

[Decapsulate](decapsulate.md), [Create Key Pair](create-key-pair.md), [Derive Key](derive-key.md).

<!-- /generated -->
