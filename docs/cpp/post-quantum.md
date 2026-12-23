# Post-quantum keys in C++

What ML-DSA and ML-KEM do, what a server must have, and what to watch for
are on the [page for every language](../post-quantum.md). **It needs a
KMIP 3.0 server**: with 2.0 or 2.1 the library refuses the request and sends
nothing.

## A key pair

The algorithm fixes the sizes, so the request has no length and
`client.create_key_pair(algorithm, length)` is not used:

```cpp
kmipkit::CreateKeyPairRequest request{};
request.common_attributes = kmipkit::Attributes{}.cryptographic_algorithm(
    kmipkit::spec::CryptographicAlgorithm::MLDSA65);
request.private_key_attributes =
    kmipkit::Attributes{}.usage(kmipkit::spec::CryptographicUsageMask::Sign);
request.public_key_attributes =
    kmipkit::Attributes{}.usage(kmipkit::spec::CryptographicUsageMask::Verify);
auto pair = client.create_key_pair(request);
client.activate(pair.private_key_unique_identifier.text).send();
client.activate(pair.public_key_unique_identifier.text).send();
```

For ML-KEM, give the algorithm ML-KEM-768 and the usage *Key
Agreement* to both keys.

## Sign and verify with ML-DSA

An altered document is an answer, not an error: anything but *Valid* is a
refusal.

```cpp
auto signed_with = client.sign(private_key, data).send().signature_data.value();
auto verified = client.signature_verify(public_key, data, signed_with).send();
bool valid = verified.validity_indicator == kmipkit::spec::ValidityIndicator::Valid;
```

## Share a secret with ML-KEM

```cpp
kmipkit::CryptographicParameters kem{};
kem.kem_algorithm = kmipkit::spec::KEMAlgorithm::MLKEM;
auto to_derive = kmipkit::Attributes{}.usage(kmipkit::spec::CryptographicUsageMask::DeriveKey);

kmipkit::EncapsulateRequest encapsulate{};
encapsulate.unique_identifier = kmipkit::Id::of(public_key);
encapsulate.cryptographic_parameters = kmipkit::Structures::cryptographic_parameters(kem);
encapsulate.attributes = to_derive;
auto sent = client.encapsulate(encapsulate);

// sent.data goes to the receiver, who has the private key.
kmipkit::DecapsulateRequest decapsulate{};
decapsulate.unique_identifier = kmipkit::Id::of(private_key);
decapsulate.cryptographic_parameters = kmipkit::Structures::cryptographic_parameters(kem);
decapsulate.data = sent.data;
decapsulate.attributes = to_derive;
auto received = client.decapsulate(decapsulate);

client.activate(sent.unique_identifier.text).send();
client.activate(received.unique_identifier.text).send();
```

Then each side derives a key from its secret with
[Derive Key](operations/derive-key.md), with the same method and the same
*Derivation Data*. Bytes altered on the way give another secret and no
error: use the key with AES-GCM or a MAC, which notice.

## The whole of it

[`post_quantum.cpp`](../../bindings/cpp/examples/post_quantum.cpp) does all this, up to
a message that one side encrypts and the other decrypts. How to run it, and
its variables, are in the [README of the examples](../../bindings/cpp/examples/README.md).

```sh
bindings/cpp/build/examples/example_post_quantum
```
