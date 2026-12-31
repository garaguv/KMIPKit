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

## Parameters ready to use

`CryptographicParameters` has functions that give the parameters of the
algorithms used most, with every field that KMIP asks of each, and those whose
default in KMIP is not what a program expects: the mask of OAEP and PSS uses
SHA-1 if nobody says another. Any field can still be changed after, with its
method. They send nothing.

```rust
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::HashingAlgorithm;

// RSA-PSS with SHA-256: its mask too, and a salt as long as the hash.
let pss = CryptographicParameters::rsa_pss(HashingAlgorithm::Sha256, 32)
    .map_err(kmipkit::Error::InvalidRequest)?;
let signed = client.sign(&private_key, b"pay 100 to Ana").parameters(pss).send()?;
```

| | |
|---|---|
| `CryptographicParameters::aes_gcm(random_iv)` | AES-GCM: an IV of 96 bits, a tag of 16 bytes |
| `CryptographicParameters::aes_ccm(data_length, iv_length, tag_length, random_iv)` | AES-CCM: refused if data of so many bytes do not fit with a nonce of `iv_length` bits |
| `CryptographicParameters::aes_cbc_pkcs5(random_iv)` | AES-CBC with the padding of PKCS#5; it does not notice data that somebody changed |
| `CryptographicParameters::aes_ctr(counter_length, initial_counter_value, random_iv)` | AES-CTR, with the *IV Length* that KMIP requires; it does not notice them either |
| `CryptographicParameters::aes_key_wrap(with_padding)` | AES Key Wrap to wrap a key: RFC 3394, or RFC 5649 with padding |
| `CryptographicParameters::chacha20_poly1305(random_iv)` | ChaCha20-Poly1305: a nonce of 96 bits, a tag of 16 bytes |
| `CryptographicParameters::rsa_oaep(hashing_algorithm, mask_hashing_algorithm, p_source)` | RSA-OAEP, with the hash of its mask and its label |
| `CryptographicParameters::rsa_pss(hashing_algorithm, salt_length)` | RSA-PSS, with the same hash in its mask and a salt of so many bytes |
| `CryptographicParameters::rsa_pkcs1_v15(hashing_algorithm)` | RSA PKCS#1 v1.5, to sign |
| `CryptographicParameters::ecdsa(hashing_algorithm)` | ECDSA |
| `CryptographicParameters::hmac(hashing_algorithm)` | HMAC |
| `CryptographicParameters::cmac(algorithm)` | CMAC, with AES or Triple DES |
| `CryptographicParameters::ml_dsa(algorithm, context, deterministic)` | ML-DSA, with a context of 255 bytes at most. KMIP 3.0 |
| `CryptographicParameters::hash_ml_dsa(algorithm, context, deterministic)` | ML-DSA of the hash of the message. KMIP 3.0 |
| `CryptographicParameters::slh_dsa(algorithm, context, deterministic)` | SLH-DSA, of the message or of its hash. KMIP 3.0 |
| `CryptographicAlgorithm::ml_kem(category)` | The ML-KEM of a security category of NIST: 1, 3 or 5 |
| `CryptographicAlgorithm::ml_dsa(category, pre_hash)` | The ML-DSA of one: 2, 3 or 5 |
| `CryptographicAlgorithm::slh_dsa(category, shake, fast, pre_hash)` | The SLH-DSA of one: 1, 3 or 5 |

- `random_iv` asks the server to make the IV, which the answer has: true to
  encrypt, false to decrypt or if the program gives the IV. Of
  ChaCha20-Poly1305, only ask it of a server that never repeats a nonce: 96
  bits at random are too few for many messages with a key.
- `iv_length` and `counter_length` are in bits; the tag, the salt and the data,
  in bytes, as KMIP counts them.
- `initial_counter_value` is where the counter starts, or `None` if the IV says
  it; 1, with a counter of 32 bits, is RFC 3686.
- What the algorithm does not take is `protocol::Error::Invalid`: a hash that
  KMIP has no signature for, a tag of 5 bytes, a context of 256.
- What one field says has no function, and `CryptographicParameters::new()`
  sets it: the *KEM Algorithm* of *Encapsulate*, or the *Block Cipher Mode*
  of AES-XTS. An Ed25519 or Ed448 key signs without parameters.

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

Data that is not whole in memory goes in several requests that the server joins: `in_parts`, of the
call of each operation on data (`encrypt`, `decrypt`, `sign`, `signature_verify`, `mac`,
`mac_verify`, `hash`), takes what the operation needs, and gives where to add the data, in pieces of
any length. From 2.0.0 on.

```rust
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::BlockCipherMode;

let gcm = CryptographicParameters::new()
    .block_cipher_mode(BlockCipherMode::Gcm)
    .tag_length(16);
let iv = vec![7; 12]; // another for each message
let mut parts = client
    .encrypt(&key, b"")
    .parameters(gcm)
    .iv(iv)
    .in_parts()?;
let mut ciphertext = parts.add(b"part one, ")?;
ciphertext.extend(parts.add(b"part two")?);
let end = parts.finish()?; // what was left, the IV and the tag
ciphertext.extend_from_slice(&end.data.unwrap_or_default());
```

- **For a file, or for data that is kept, use an [envelope](envelope.md#streams-and-files)**: the
  server sees 32 bytes of it, and the IV and the tag are not lost. This is for data that the server
  itself has to process.
- *Encrypt* and *Decrypt* need the *Block Cipher Mode* in the parameters, the *Tag Length* with GCM,
  and the IV. Each `add` of an *Encrypt* gives what the server had of the part before, often
  nothing; the rest comes with `finish`.
- **What a *Decrypt* gives before `finish` is not verified**: it is `Unverified`
  (`unverified_bytes()`). Keep it apart until `finish` ends well, and delete all of it if it does
  not. Without a tag (CBC, CTR) nothing ever says that it is right: have the data authenticated in
  another way.
- What could not be added, for any reason, closes the parts, and the data begins again. So does a
  part whose future is dropped, also before it begins. No part is sent twice, whatever `Retry` says.
- Meanwhile the parts have the client: that it sends anything else does not compile. The
  asynchronous client has it too.
- `file(path)` adds a whole file, for the operations that give a result at the end.
- How much comes out is checked: with GCM, CTR and the like it is as much as went in; an *Encrypt*
  with CBC, ECB or PCBC gives no less, and a *Decrypt* at most a block less, if its *Padding Method*
  is said and is not *Zeros*.
- Not every server takes data in parts: a *Query* with `QueryFunction::QueryCapabilities` is where
  one says it. How much data it takes is its own limit too: one may keep all of it until the tag,
  and refuse it at the end.

To write each request by hand there are `.first_part()`, `.next_part(value)` and `.last_part()`: the
first and the last say so, and each after the first gives the *Correlation Value* of the answer to
the first (KMIP 2.1, section 6.1). The largest message the library reads is a setting, 16 MiB by
default ([configuration.md](../configuration.md#what-is-accepted)).
