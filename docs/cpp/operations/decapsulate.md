# Decapsulate (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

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

Decapsulate a shared secret using a KEM private key on a KMIP 3.0 server:

```cpp
kmipkit::DecapsulateRequest req{};
req.unique_identifier = kmipkit::Id::of(private_key);
req.data = kmipkit::Secret(ciphertext);
auto res = client.decapsulate(req);
```

## Advanced example

Decapsulate with explicit ML-KEM parameters and store the resulting shared secret with a name and usage mask:

```cpp
kmipkit::DecapsulateRequest req{};
req.unique_identifier = kmipkit::Id::of(private_key);
req.cryptographic_parameters = kmipkit::Structures::cryptographic_parameters(
    kmipkit::CryptographicParameters{.kem_algorithm = kmipkit::spec::KEMAlgorithm::MLKEM});
req.data = kmipkit::Secret(ciphertext);
req.attributes = kmipkit::Attributes{}
    .name("session-shared-secret")
    .usage(
        kmipkit::spec::CryptographicUsageMask::Encrypt
            | kmipkit::spec::CryptographicUsageMask::Decrypt);

auto res = client.decapsulate(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | **Required.** *Unique Identifier* of the private key. |
| `cryptographic_parameters` | `std::optional<Item>` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag::CryptographicParameters`. |
| `data` | `Secret` | **Required.** *Data*: the encapsulated secret received from the peer. |
| `attributes` | `std::optional<Attributes>` | *Attributes* of the new secret. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the new secret data. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **An encapsulation for another key may give no error**: ML-KEM answers with a secret that is not the same. Confirm it with the other end, with a *MAC* for example.

## Related

[Encapsulate](encapsulate.md), [Create Key Pair](create-key-pair.md), [Derive Key](derive-key.md).

<!-- /generated -->
