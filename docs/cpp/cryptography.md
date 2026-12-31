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

## Parameters ready to use

`kmipkit::parameters` has functions that give the parameters of the algorithms
used most, with every field that KMIP asks of each, and those whose default in
KMIP is not what a program expects: the mask of OAEP and PSS uses SHA-1 if
nobody says another. Any field can still be changed after. They send nothing.

```cpp
// RSA-PSS with SHA-256: its mask too, and a salt as long as the hash.
const auto pss = kmipkit::parameters::rsa_pss(kmipkit::spec::HashingAlgorithm::SHA256, 32);
auto signed_with = client.sign(private_key, data).cryptographic_parameters(pss).send();
```

| | |
|---|---|
| `parameters::aes_gcm(random_iv)` | AES-GCM: an IV of 96 bits, a tag of 16 bytes |
| `parameters::aes_ccm(data_length, iv_length, tag_length, random_iv)` | AES-CCM: refused if data of so many bytes do not fit with a nonce of `iv_length` bits |
| `parameters::aes_cbc_pkcs5(random_iv)` | AES-CBC with the padding of PKCS#5; it does not notice data that somebody changed |
| `parameters::aes_ctr(counter_length, initial_counter_value, random_iv)` | AES-CTR, with the *IV Length* that KMIP requires; it does not notice them either |
| `parameters::aes_key_wrap(with_padding)` | AES Key Wrap to wrap a key: RFC 3394, or RFC 5649 with padding |
| `parameters::chacha20_poly1305(random_iv)` | ChaCha20-Poly1305: a nonce of 96 bits, a tag of 16 bytes |
| `parameters::rsa_oaep(hashing_algorithm, mask_hashing_algorithm, p_source)` | RSA-OAEP, with the hash of its mask and its label |
| `parameters::rsa_pss(hashing_algorithm, salt_length)` | RSA-PSS, with the same hash in its mask and a salt of so many bytes |
| `parameters::rsa_pkcs1_v15(hashing_algorithm)` | RSA PKCS#1 v1.5, to sign |
| `parameters::ecdsa(hashing_algorithm)` | ECDSA |
| `parameters::hmac(hashing_algorithm)` | HMAC |
| `parameters::cmac(algorithm)` | CMAC, with AES or Triple DES |
| `parameters::ml_dsa(algorithm, context, deterministic)` | ML-DSA, with a context of 255 bytes at most. KMIP 3.0 |
| `parameters::hash_ml_dsa(algorithm, context, deterministic)` | ML-DSA of the hash of the message. KMIP 3.0 |
| `parameters::slh_dsa(algorithm, context, deterministic)` | SLH-DSA, of the message or of its hash. KMIP 3.0 |
| `parameters::ml_kem_algorithm(category)` | The ML-KEM of a security category of NIST: 1, 3 or 5 |
| `parameters::ml_dsa_algorithm(category, pre_hash)` | The ML-DSA of one: 2, 3 or 5 |
| `parameters::slh_dsa_algorithm(category, shake, fast, pre_hash)` | The SLH-DSA of one: 1, 3 or 5 |

- `random_iv` asks the server to make the IV, which the answer has: true to
  encrypt, false to decrypt or if the program gives the IV. Of
  ChaCha20-Poly1305, only ask it of a server that never repeats a nonce: 96
  bits at random are too few for many messages with a key.
- `iv_length` and `counter_length` are in bits; the tag, the salt and the data,
  in bytes, as KMIP counts them.
- `initial_counter_value` is where the counter starts, or nothing if the IV
  says it; 1, with a counter of 32 bits, is RFC 3686.
- What the algorithm does not take is an error of the kind `InvalidRequest`: a
  hash that KMIP has no signature for, a tag of 5 bytes, a context of 256.
- What one field says has no function, and `CryptographicParameters` sets it:
  the *KEM Algorithm* of *Encapsulate*, or the *Block Cipher Mode* of
  AES-XTS. An Ed25519 or Ed448 key signs without parameters.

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

## Data in several parts

Data that is not whole in memory goes in several requests that the server joins:
`client.encrypt_parts`, `decrypt_parts`, `sign_parts`, `signature_verify_parts`, `mac_parts`,
`mac_verify_parts` and `hash_parts` take what the operation needs, and give where to add the data,
in pieces of any length. From 2.0.0 on.

```cpp
kmipkit::HashRequest in_parts{};
in_parts.cryptographic_parameters = kmipkit::Structures::cryptographic_parameters(
    kmipkit::CryptographicParameters{.hashing_algorithm = kmipkit::spec::HashingAlgorithm::SHA256});
auto parts = client.hash_parts(in_parts);
parts.add(message);
parts.add(message);
auto digest_of_both = parts.finish().data;
```

- **For a file, or for data that is kept, use an [envelope](envelope.md#files)**: the server sees 32
  bytes of it, and the IV and the tag are not lost. This is for data that the server itself has to
  process.
- *Encrypt* and *Decrypt* need the *Block Cipher Mode* in the parameters, the *Tag Length* with GCM,
  and the IV. Each `add` of an *Encrypt* gives what the server had of the part before, often
  nothing; the rest comes with `finish`.
- **What a *Decrypt* gives before `finish` is not verified**: it is an `Unverified`
  (`unverified_bytes()`). Keep it apart until `finish` ends well, and delete all of it if it does
  not. Without a tag (CBC, CTR) nothing ever says that it is right: have the data authenticated in
  another way.
- What could not be added, for any reason, closes the parts, and the data begins again. So does a
  part that its `stop` cancels, at any moment. No part is sent twice, whatever `RetryPolicy` says.
- Meanwhile the client sends nothing else: it is an `InvalidArgumentError`. A client of an
  asynchronous pool (`AsyncPool::acquire`) has them too, and gives futures.
- `file(path)` adds a whole file, for the operations that give a result at the end. Without blocking
  it is `add_file(path)`, and then `finish`.
- How much comes out is checked: with GCM, CTR and the like it is as much as went in; an *Encrypt*
  with CBC, ECB or PCBC gives no less, and a *Decrypt* at most a block less, if its *Padding Method*
  is said and is not *Zeros*.
- Not every server takes data in parts: a *Query* with `spec::QueryFunction::QueryCapabilities` is
  where one says it. How much data it takes is its own limit too: one may keep all of it until the
  tag, and refuse it at the end.

To write each request by hand there are `init_indicator`, `correlation_value` and `final_indicator`:
the first and the last say so, and each after the first gives the *Correlation Value* of the answer
to the first (KMIP 2.1, section 6.1).
