# A key of the KMS for rustls and others, in Rust

From 1.3.0 on. What it signs with, who hashes and what does not work are on the
[page for every language](../platform-keys.md).

## The key

A `SigningKey` is a pair of the KMS. The public key is read once with one *Get*:

```rust
use kmipkit::signing::SigningKey;

let key = SigningKey::read(&mut client, "the-private-key-id", "the-public-key-id")?;
let public_key: &[u8] = key.public_key_der(); // a SubjectPublicKeyInfo
let private_key: &kmipkit::protocol::Identifier = key.private_key(); // "the-private-key-id"
```

`sign` takes the message, and says the signature with the hash and the padding of KMIP:

```rust
use kmipkit::signing::SigningKey;
use kmipkit::spec::{HashingAlgorithm, PaddingMethod};

fn signature(
    client: &mut kmipkit::Client,
    key: &SigningKey,
    message: &[u8],
) -> Result<Vec<u8>, kmipkit::Error> {
    // RSA. An EC key has no padding, and Ed25519 neither of the two.
    key.sign(client, Some(HashingAlgorithm::Sha256), Some(PaddingMethod::Pss), message)
}
```

`sign_digest(client, hash, padding, digest)` is for a library that has hashed already.
Its hash is a `HashingAlgorithm`, not an `Option`, and an Ed25519 key cannot use it. Not
every server signs a digest as it is: [who hashes](../platform-keys.md#who-hashes).

A `SigningKey` is shared by reference among threads, each with a client of the
[pool](concurrency.md). It is synchronous: with `kmipkit::aio`, call it in
`spawn_blocking` with a `Client` of its own.

## Decrypting

An RSA key also decrypts, from 1.4.0 on, with [OAEP only](../platform-keys.md#decrypting):

```rust
use kmipkit::Secret;
use kmipkit::signing::SigningKey;
use kmipkit::spec::HashingAlgorithm;

fn data_key(
    client: &mut kmipkit::Client,
    key: &SigningKey,
    ciphertext: &[u8],
) -> Result<Secret<Vec<u8>>, kmipkit::Error> {
    // None: the mask has the same hash. Some(hash), if whoever encrypted used another.
    key.decrypt(client, HashingAlgorithm::Sha256, None, ciphertext)
}
```

## With rustls

rustls signs through two traits, `SigningKey` and `Signer`.
[The example](../../crates/kmipkit/examples/tls_key.rs) has both over a pool, `KmsKey` and
`KmsSigner`, to copy: some fifty lines, that work with any provider of rustls.
A `CertifiedKey` made with it goes into `ServerConfig` with
`with_cert_resolver`, and into `ClientConfig` with `with_client_cert_resolver`.

```sh
cargo run -p kmipkit --example tls_key
```

KMIPKit does not depend on rustls. A trait of another crate would bind the version of
yours to that of KMIPKit.

rustls calls the signer in the thread that has the connection. In a server with tokio,
that stops the others of that thread for one call to the KMS; if it matters, do
the handshake in `spawn_blocking`.

## With another crate

`x509-cert` and `rcgen` make certificates with a signer of the program: implement their
trait over `sign` in the same way. The crates `openssl` and `native-tls` take no signer:
[PKCS#11](../platform-keys.md#openssl-and-what-uses-it).
