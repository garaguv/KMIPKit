# Cryptography on the server

Part of the [Rust guide](../rust.md). The program sends data and gets the
result back; the key never leaves the server. That is what a key management
server is for: nothing that runs the program can leak the key, and the
server decides who may use it.

Every operation on this page is a request to the server: the library only sends
it and reads the answer. To encrypt in the program with a key that the server
protects, see [envelope encryption](envelope.md). What algorithms and modes
exist is the server's to say (`client.query(..)`, in [Connecting](connecting.md#what-the-server-supports)).

The fragments use a connected `client` and a `key` that is active
([the life of a key](keys.md#the-life-of-a-key)).

## Encrypt and decrypt

Program: [`encrypt.rs`](../../crates/kmipkit/examples/encrypt.rs): AES-GCM
with additional authenticated data.

```bash
cargo run -p kmipkit --example encrypt
```

```rust
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::{BlockCipherMode, CryptographicAlgorithm};

// How to encrypt: AES in GCM mode, which also authenticates the data.
let gcm = || CryptographicParameters {
    cryptographic_algorithm: Some(CryptographicAlgorithm::Aes.into()),
    block_cipher_mode: Some(BlockCipherMode::Gcm.into()),
    iv_length: Some(96), // in bits
    tag_length: Some(16), // in bytes: GCM needs both
    ..CryptographicParameters::default()
};

let encrypted = client
    .encrypt(&key, b"the invoice of March")
    .parameters(gcm().random_iv(true))   // the server makes the IV
    .additional_data(b"customer 42")     // authenticated, not encrypted
    .send()?;
// Three things come back, and all three are needed to decrypt: store them
// together. None of them is secret.
let ciphertext = encrypted.data.expect("the ciphertext");
let iv = encrypted.iv_counter_nonce.expect("the IV the server chose");
let tag = encrypted.authenticated_encryption_tag.expect("the GCM tag");

let decrypted = client
    .decrypt(&key, ciphertext.to_vec())
    .parameters(gcm())
    .iv(iv)
    .tag(tag)
    .additional_data(b"customer 42")
    .send()?;
let plaintext = decrypted.data.expect("the plaintext");
assert_eq!(&plaintext[..], b"the invoice of March");
```

- **Say the parameters.** Without `.parameters(..)` the server uses those
  stored with the key, or its own defaults, which differ between servers.
  Saying them in each request gives the same result on every server.
- **The data is a `Secret`**, in both directions: erased from memory when
  dropped and never printed by `{:?}`. It reads like a `Vec<u8>`
  (`plaintext.len()`, `&plaintext[..]`); `to_vec()` makes a copy that is
  yours to erase ([secrets.md](../secrets.md#using-a-secret)).
- **The IV.** `random_iv(true)` in the parameters asks the server to make it,
  and the answer has it. Without that, and without an IV in the request, some
  servers choose one and others refuse (Utimaco ESKM 8.54.9 does). `.iv(..)` on
  `encrypt` gives one instead.
- **A wrong tag or other additional data** makes the server refuse the
  decryption: an error of the kind `Server`.
- **Not sent again.** If the connection is lost during an *Encrypt*, the
  library does not repeat it by itself: each use may count against the
  key's usage limits. A program for which repeating is harmless says so
  with `Retry::also`
  ([connections.md](../connections.md#what-is-sent-again-and-what-is-not)).

## Sign and verify

Program: [`sign.rs`](../../crates/kmipkit/examples/sign.rs): an RSA key
pair, RSASSA-PSS with SHA-256.

```bash
cargo run -p kmipkit --example sign
```

```rust
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::{
    CryptographicAlgorithm, HashingAlgorithm, MaskGenerator, PaddingMethod, ValidityIndicator,
};

let pss = || CryptographicParameters {
    cryptographic_algorithm: Some(CryptographicAlgorithm::Rsa.into()),
    padding_method: Some(PaddingMethod::Pss.into()),
    hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
    salt_length: Some(32), // that of the digest
    mask_generator: Some(MaskGenerator::Mgf1.into()),
    mask_generator_hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
    ..CryptographicParameters::default()
};
let document = b"pay 100 to Ana";

let signed = client.sign(&private_key, document).parameters(pss()).send()?;
let signature = signed.signature_data.expect("the signature");

let verified = client
    .signature_verify(&public_key, document, signature)
    .parameters(pss())
    .send()?;
let valid = verified.validity_indicator == Some(ValidityIndicator::Valid.into());
```

Say the mask, its hash and the salt, and not only the padding: KMIP has other
values for what is left out, and most programs do not verify that signature.
A `SigningKey` says them by itself
([keys of the platform](platform-keys.md)).

A signature that does not match is **not an error**: the call succeeds and
`validity_indicator` is `Invalid`. Check it. The private key needs
`CryptographicUsageMask::SIGN` and the public key `VERIFY`
([other key types](keys.md#other-key-types)); the public key can
also be fetched with `get` and used locally.

## MAC, hash and random bytes

```rust
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::{HashingAlgorithm, ValidityIndicator};

// A message authentication code, and its check.
let mac = client.mac(&key, b"a message").send()?.mac_data.expect("the MAC");
let checked = client.mac_verify(&key, b"a message", mac).send()?;
let valid = checked.validity_indicator == Some(ValidityIndicator::Valid.into());

// A digest: no key, the algorithm in the parameters.
let sha256 = CryptographicParameters {
    hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
    ..CryptographicParameters::default()
};
let digest = client.hash(sha256, b"a message").send()?.data.expect("the digest");

// Random bytes from the server's generator.
let random = client.rng_retrieve(32).send()?.data;
```

KMIP 3.0 adds key encapsulation: `client.encapsulate(&public_key)` and
`client.decapsulate(&private_key, encapsulated)`.

## Data in several parts

Data that does not fit in one message, or that arrives in parts, is sent in
several requests that the server joins. The first says so; each answer
carries a *Correlation Value* that the next request gives back:

```rust
let first = client.encrypt(&key, b"part one, ").first_part().send()?;
let correlation = first.correlation_value.expect("the server streams");
let middle = client
    .encrypt(&key, b"part two, ")
    .next_part(correlation.clone())
    .send()?;
let last = client
    .encrypt(&key, b"part three")
    .next_part(correlation)
    .last_part()
    .send()?;
```

Each response has the ciphertext of what the server could process so far.
`decrypt`, `sign`, `signature_verify`, `mac`, `mac_verify` and `hash` have
the same three methods. Not every server streams: a *Query* with
`QueryFunction::QueryCapabilities` answers `streaming_capability`, where the
server says it. The largest message the library reads is a setting, 16 MiB
by default ([configuration.md](../configuration.md#what-is-accepted)).
