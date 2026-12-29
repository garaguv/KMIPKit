# Signing JSON Web Tokens in Rust

From 1.3.0 on. The algorithms, how a key is changed, how long the JWKS may be
cached and what each token costs are on the
[page for every language](../jwt.md).

## The key

A `JwsKey` is the public key, read once with one *Get*. It gives what goes in the
header of the tokens:

```rust
use kmipkit::jws::JwsKey;

let signer = JwsKey::read(&mut client, "the-public-key-id", None)?;
let header = format!(r#"{{"alg":"{}","typ":"JWT","kid":"{}"}}"#, signer.algorithm(), signer.kid());
```

An RSA key signs with RS256, and an Ed25519 or Ed448 key with EdDSA; for
[another algorithm of the key](../jwt.md#which-algorithm), say which:

```rust
use kmipkit::jws::JwsKey;

let signer = JwsKey::read(&mut client, "the-public-key-id", Some("PS256"))?;
```

## Sign

`sign` takes what JWS signs, `base64url(header) + "." + base64url(claims)`, and
the *Unique Identifier* of the private key. The answer is the third part of the
token, before base64url:

```rust
use kmipkit::jws::JwsKey;

fn signature(
    client: &mut kmipkit::Client,
    signer: &JwsKey,
    signing_input: &str,
) -> Result<Vec<u8>, kmipkit::Error> {
    signer.sign(client, "the-private-key-id", signing_input.as_bytes())
}
```

A `JwsKey` is shared by reference among threads, each with a client of the
[pool](concurrency.md).

## The JWK Set

What the program answers at `/.well-known/jwks.json`: the key that signs, and the
others that are still, or already, published. `key.jwk()` is the JSON Web Key of
one alone.

```rust
use kmipkit::jws::{self, JwsKey};

let current = JwsKey::read(&mut client, "the-public-key-id", None)?;
let previous = JwsKey::read(&mut client, "the-old-public-key-id", None)?;
let jwks: String = jws::jwk_set([&current, &previous]);
```

## When it fails

`Error::Key`, of the kind `Configuration`: the key cannot sign tokens, or not with
the algorithm asked for, or OpenSSL could not check the signature here. The KMS was
asked, and `nothing_was_sent()` is false.
`Error::UnexpectedResponse`: the signature of the server is not right for the
public key; each one is checked before it is given. Any other error is of the
*Get* or the *Sign*.

It is synchronous. With `kmipkit::aio`, call it in `spawn_blocking` with a `Client`
of its own.

## The whole of it

[`jwt.rs`](../../crates/kmipkit/examples/jwt.rs) writes the tokens, verifies them
with the crate `josekit` and changes the key. The library does not depend on
josekit.

```sh
cargo run -p kmipkit --example jwt
```
