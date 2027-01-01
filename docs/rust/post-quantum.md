# Post-quantum keys in Rust

What ML-DSA and ML-KEM do, what a server must have, and what to watch for
are on the [page for every language](../post-quantum.md). **It needs a
KMIP 3.0 server**: with 2.0 or 2.1 the library refuses the request and sends
nothing.

## A key pair

The algorithm fixes the sizes, so the request has no length and
`client.create_key_pair(algorithm, length, purpose)` is not used:

```rust
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::operations::CreateKeyPairRequest;
use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask};

let pair = client.send(&CreateKeyPairRequest::default().with(|made| {
    made.common_attributes = Some(vec![Attribute::CryptographicAlgorithm(
        CryptographicAlgorithm::MlDsa65.into(),
    )]);
    made.private_key_attributes = Some(vec![Attribute::CryptographicUsageMask(
        CryptographicUsageMask::SIGN,
    )]);
    made.public_key_attributes = Some(vec![Attribute::CryptographicUsageMask(
        CryptographicUsageMask::VERIFY,
    )]);
}))?;
client.activate(&pair.private_key_unique_identifier).send()?;
client.activate(&pair.public_key_unique_identifier).send()?;
```

For ML-KEM, give the algorithm ML-KEM-768 and the usage *Key
Agreement* to both keys.

## Sign and verify with ML-DSA

An altered document is an answer, not an error: anything but *Valid* is a
refusal.

```rust
use kmipkit::spec::ValidityIndicator;

let signature = client.sign(&private_key, &data[..]).send()?.signature_data;
let verified = client
    .signature_verify(&public_key, &data[..], signature.unwrap_or_default())
    .send()?;
let valid = verified.validity_indicator == Some(ValidityIndicator::Valid.into());
```

## Share a secret with ML-KEM

```rust
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters};
use kmipkit::spec::{CryptographicUsageMask, KemAlgorithm};

let kem = CryptographicParameters::new().kem_algorithm(KemAlgorithm::Mlkem);
let to_derive = vec![Attribute::CryptographicUsageMask(
    CryptographicUsageMask::DERIVE_KEY,
)];
let sent = client
    .encapsulate(&public_key)
    .parameters(kem.clone())
    .with(|request| request.attributes = Some(to_derive.clone()))
    .send()?;

// `sent.data` goes to the receiver, who has the private key.
let received = client
    .decapsulate(&private_key, sent.data)
    .parameters(kem)
    .with(|request| request.attributes = Some(to_derive))
    .send()?;

client.activate(&sent.unique_identifier).send()?;
client.activate(&received.unique_identifier).send()?;
```

Then each side derives a key from its secret with
[Derive Key](operations/derive-key.md), with the same method and the same
*Derivation Data*. Bytes altered on the way give another secret and no
error: use the key with AES-GCM or a MAC, which notice.

### An AES key in one call

`client.encapsulate_aes_key` and `client.decapsulate_aes_key` do all of that in one call:
*Encapsulate* or *Decapsulate*, and *Derive Key* with HKDF. Then they ask the server to destroy
the secret, so that only the key stays. From 2.0.0 on.

> [!WARNING]
> **Nobody is authenticated, and altered bytes are not noticed.** Anyone with the public key can
> make a key for its owner: say who sends it in another way, for example with a signature of what is
> sent. If those bytes were altered on the way, each side has another key and there is no error: it
> is seen when the first message does not open.
>
> **The secret may stay in the server, also when the call ends well.** Look at `left` each time, and destroy
> what it has: whoever may use the secret can make the key again.

- **The pair needs the usage *Key Agreement***, as that of [a key pair](#a-key-pair), and KMIP 3.0.
- **The key is to *Encrypt* and *Decrypt***: `.usage(mask)` says another, and an empty one is an error.
- **It was only tried on test servers.**

```rust
let sent = client
    .encapsulate_aes_key(&public_key, 256, b"orders, 2027")
    .send()?;

// `sent.encapsulated` goes to the receiver, who has the private key.
let received = client
    .decapsulate_aes_key(&private_key, sent.encapsulated, 256, b"orders, 2027")
    .send()?;

println!("{} and {} are the same key", sent.key, received.key);
```

- The bits (128, 192 or 256) and the information, which says what the key is for and is no secret,
  have to be the same on both sides, byte for byte: if not, the keys are different, with no error.
- The other side may be another product: the key is HKDF (RFC 5869) with SHA-256 of the ML-KEM
  secret, with no *Salt* and the information as its `info`, which KMIP calls *Derivation Data*.
- A failure half way has `Error::Interrupted`, and says in `left` what could not be destroyed. If
  only the secret stayed, the key is given, and its own `left` says it: destroy it, for whoever may
  use it can make the key again.
- A future of the asynchronous client that is dropped before its end leaves in the server what it
  had made: the secret, from which the key can be made again, and the key. The log says their names,
  which start with `kmipkit-kem-`: look for them with *Locate* and destroy them. The secret ends by
  itself in a day, if the server keeps its *Deactivation Date*.
- The key is not *Extractable*, and has a random name that starts with `kmipkit-kem-`. The
  asynchronous client has both too.

## A seed, and how long a key protects

From 2.0.0 on. What they are, and the warning that goes with a seed, is in
[post-quantum keys](../post-quantum.md#the-seed-of-a-private-key).

| What | How |
|---|---|
| A pair from its seed | `create_key_pair_of(algorithm)?.seed(seed)` |
| A private key given as its seed | `register_private_key_seed(algorithm, seed, usage)?` |
| The same, with its identifier | `import_private_key_seed(id, algorithm, seed, usage)?` |
| The seed of a key of the server | `get_private_key_seed(key)`, `None` if the server gives none |
| For how many years a new key has to protect | `.protected_for(years, ProtectionLevel::High)?`, or `Attribute::protection` |
| What the server kept of it | `get_protection(id)`: a `Protection` (`period`, `level`, `quantum_safe`, `unread`) |

## The whole of it

[`post_quantum.rs`](../../crates/kmipkit/examples/post_quantum.rs) does all this, up to
a message that one side encrypts and the other decrypts. How to run it, and
its variables, are in the [README of the examples](../../crates/kmipkit/examples/README.md).

```sh
cargo run -p kmipkit --example post_quantum
```
