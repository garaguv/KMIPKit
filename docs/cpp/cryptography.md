# Cryptography on the server

Part of the [C++ guide](../cpp.md). Complete examples:
[`encrypt.cpp`](../../bindings/cpp/examples/encrypt.cpp) and
[`sign.cpp`](../../bindings/cpp/examples/sign.cpp).

Every operation on this page executes on the KMIP server; private and symmetric
keys do not need to leave the KMS. To encrypt in the program, with a key that a
key of the server protects, use the [envelope](envelope.md).

## Encrypt and decrypt

```cpp
using namespace kmipkit;

CryptographicParameters gcm_params{};
gcm_params.block_cipher_mode = spec::BlockCipherMode::GCM;
gcm_params.random_iv = true; // the server makes the IV, and returns it
gcm_params.iv_length = 96;
gcm_params.tag_length = 16;

auto enc = client.encrypt(key, plaintext)
    .cryptographic_parameters(gcm_params)
    .authenticated_encryption_additional_data(associated_data)
    .send();

// What an answer may leave out is an optional; `value()` throws if it did.
auto dec = client.decrypt(key, enc.data.value().span())
    .cryptographic_parameters(gcm_params)
    .iv(enc.iv_counter_nonce.value())
    .authenticated_encryption_additional_data(associated_data)
    .authenticated_encryption_tag(enc.authenticated_encryption_tag.value())
    .send();
```

`enc.data` and `dec.data` are `std::optional<Secret>` so decrypted plaintext is
erased from memory automatically when `dec` leaves scope.

## Sign and verify

```cpp
// RSASSA-PSS with SHA-256, with its mask and its salt.
kmipkit::CryptographicParameters pss{};
pss.padding_method = kmipkit::spec::PaddingMethod::PSS;
pss.hashing_algorithm = kmipkit::spec::HashingAlgorithm::SHA256;
pss.salt_length = 32; // that of the digest
pss.mask_generator = kmipkit::spec::MaskGenerator::MGF1;
pss.mask_generator_hashing_algorithm = kmipkit::spec::HashingAlgorithm::SHA256;

auto sig = client.sign(private_key, message)
    .cryptographic_parameters(pss)
    .send();

auto check = client.signature_verify(public_key, message, sig.signature_data.value())
    .cryptographic_parameters(pss)
    .send();

bool valid = check.validity_indicator
    && *check.validity_indicator == kmipkit::spec::ValidityIndicator::Valid;
```

Say the mask, its hash and the salt, and not only the padding: KMIP has other
values for what is left out, and most programs do not verify that signature.
A `KmipKey` says them by itself
([keys of the platform](platform-keys.md)).

## MAC, hash and random bytes

```cpp
auto mac_res = client.mac(hmac_key, message).send();
auto verify_res = client.mac_verify(hmac_key, message, mac_res.mac_data.value()).send();

kmipkit::HashRequest hreq{};
hreq.cryptographic_parameters = kmipkit::Structures::cryptographic_parameters(
    kmipkit::CryptographicParameters{.hashing_algorithm = kmipkit::spec::HashingAlgorithm::SHA256});
hreq.data = kmipkit::OperationData::of(message);
auto digest = client.hash(hreq);

kmipkit::RNGRetrieveRequest rreq{};
rreq.data_length = 32;
auto random_bytes = client.rng_retrieve(rreq);
```

For multi-part streaming encryption, decryption, signing, MAC or hashing, set
`correlation_value`, `init_indicator`, and `final_indicator` on `EncryptRequest`,
`DecryptRequest`, `SignRequest`, `MACRequest`, or `HashRequest`.
